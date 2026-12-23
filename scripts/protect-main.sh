#!/usr/bin/env bash
# Applies spec 3.2 branch protection to main. Requires: gh CLI authenticated as a repo admin.
# Usage: scripts/protect-main.sh <owner>/<repo>
set -euo pipefail
repo="${1:?usage: $0 owner/repo}"
gh api -X PUT "repos/${repo}/branches/main/protection" --input - <<JSON
{
  "required_status_checks": { "strict": true, "contexts": ["gate", "tf-gate"] },
  "enforce_admins": true,
  "required_pull_request_reviews": {
    "required_approving_review_count": 1,
    "dismiss_stale_reviews": true,
    "require_code_owner_reviews": true,
    "require_last_push_approval": true
  },
  "restrictions": null,
  "required_linear_history": true,
  "allow_force_pushes": false,
  "allow_deletions": false,
  "required_conversation_resolution": true
}
JSON
echo "main is protected. Verify: gh api repos/${repo}/branches/main/protection | jq"
