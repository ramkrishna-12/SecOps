#!/usr/bin/env bash
# Create or rotate the application secrets for an environment (run by a human admin).
#
#   scripts/seed-app-secret.sh <staging|production>                      first-time seed (refuses if already seeded)
#   scripts/seed-app-secret.sh <env> --rotate jwt             new JWT signing key        -> every session is invalidated
#   scripts/seed-app-secret.sh <env> --rotate admin           new initial-admin password -> applied at next deploy
#   scripts/seed-app-secret.sh <env> --rotate mfa-key         new MFA-at-rest key; the old one is kept as
#                                                             "previous" so no enrolled user is locked out
#   scripts/seed-app-secret.sh <env> --rotate drop-previous   remove the old MFA key once everyone has logged in once
#   optional: --secret-id <arn-or-name>   (default: the secret Terraform created, found by name prefix)
#
# A rotation changes ONLY the field you name. Values come from Python's `secrets` (OS CSPRNG), pass through
# a mode-600 file (never argv, never the terminal) and are uploaded with file:// ; nothing touches Terraform,
# git or CI. After any change: redeploy so the instance picks it up (see docs/secrets-design.md).
set -euo pipefail
umask 077

usage() { sed -n '2,13p' "$0"; exit 2; }
env_name="${1:-}"
[ -n "$env_name" ] || usage
shift
mode="seed"
secret_id=""
while [ $# -gt 0 ]; do
  case "$1" in
    --rotate) mode="${2:-}"; shift 2 || usage ;;
    --secret-id) secret_id="${2:-}"; shift 2 || usage ;;
    *) usage ;;
  esac
done
case "$env_name" in staging | production) ;; *) echo "environment must be staging or production"; exit 2 ;; esac
case "$mode" in seed | jwt | admin | mfa-key | drop-previous) ;; *) echo "unknown rotation: $mode"; exit 2 ;; esac

project="${PROJECT:-secure-devsecops}"
region="${AWS_REGION:-ap-south-1}"

if [ -z "$secret_id" ]; then
  secret_id="$(aws secretsmanager list-secrets --region "$region" \
    --filters Key=name,Values="${project}/${env_name}/app-" --query 'SecretList[0].ARN' --output text)"
fi
if [ -z "$secret_id" ] || [ "$secret_id" = "None" ]; then
  echo "secret for ${env_name} not found (run terraform apply first)"
  exit 1
fi

work="$(mktemp -d -p "${XDG_RUNTIME_DIR:-/dev/shm}" seed.XXXXXX)"
trap 'rm -rf "$work"' EXIT
current="$work/current.json"
updated="$work/updated.json"

# An unseeded secret has no value yet: the call fails and we start from an empty document.
aws secretsmanager get-secret-value --region "$region" --secret-id "$secret_id" \
  --query SecretString --output text > "$current" 2> /dev/null || : > "$current"
[ "$(cat "$current")" != "None" ] || : > "$current"

python3 - "$mode" "$current" "$updated" << 'PY'
import json, secrets, string, sys
mode, cur_path, out_path = sys.argv[1:4]
alphabet = string.ascii_letters + string.digits
rand = lambda n: "".join(secrets.choice(alphabet) for _ in range(n))
raw = open(cur_path).read().strip()
doc = json.loads(raw) if raw else {}
required = ("jwt_secret", "mfa_secret", "admin_password")
seeded = all(k in doc for k in required)

def fail(msg):
    print(msg, file=sys.stderr)
    sys.exit(1)

if mode == "seed":
    if seeded:
        fail("already seeded. Re-seeding would invalidate MFA enrolments; use --rotate <jwt|admin|mfa-key|drop-previous>.")
    doc.setdefault("jwt_secret", rand(64))
    doc.setdefault("mfa_secret", rand(64))
    doc.setdefault("admin_password", rand(28))
else:
    if not seeded:
        fail("not seeded yet: run without --rotate first.")
    if mode == "jwt":
        doc["jwt_secret"] = rand(64)
    elif mode == "admin":
        doc["admin_password"] = rand(28)
    elif mode == "mfa-key":
        if doc.get("mfa_secret_previous"):
            fail("a previous MFA key is still in place: finish the last rotation first (--rotate drop-previous).")
        doc["mfa_secret_previous"] = doc["mfa_secret"]
        doc["mfa_secret"] = rand(64)
    elif mode == "drop-previous":
        if not doc.get("mfa_secret_previous"):
            fail("there is no previous MFA key to drop.")
        del doc["mfa_secret_previous"]
json.dump(doc, open(out_path, "w"), separators=(",", ":"))
PY

aws secretsmanager put-secret-value --region "$region" --secret-id "$secret_id" --secret-string "file://${updated}" > /dev/null
echo "OK (${mode}) for ${env_name}. Redeploy so the instance picks it up."
case "$mode" in
  seed)
    echo "Read the initial admin password once, as an authorised human (the read is audited and alarmed):"
    # shellcheck disable=SC2016  # the python is single-quoted on purpose
    echo "  aws secretsmanager get-secret-value --region ${region} --secret-id '${secret_id}' --query SecretString --output text | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"admin_password\"])'"
    echo "Then log in as admin and enrol MFA (POST /auth/mfa/enroll, /auth/mfa/activate)."
    ;;
  jwt) echo "All existing sessions are now invalid." ;;
  mfa-key) echo "Deploy, let every MFA user log in once (their secret is migrated), then run: $0 ${env_name} --rotate drop-previous" ;;
esac
