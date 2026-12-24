package main

import rego.v1

# Conftest parses a Dockerfile into a list of {Cmd, Value, ...} instructions.

# Collect stage aliases so "FROM builder" is not mistaken for an external image.
stages contains name if {
	some i
	input[i].Cmd == "from"
	count(input[i].Value) == 3
	name := lower(input[i].Value[2])
}

external_froms contains val if {
	some i
	input[i].Cmd == "from"
	val := input[i].Value[0]
	not startswith(val, "--")
	not lower(val) in stages
	val != "scratch"
}

deny contains msg if {
	some val in external_froms
	not contains(val, ":")
	msg := sprintf("base image '%s' has no tag/digest; pin it", [val])
}

deny contains msg if {
	some val in external_froms
	endswith(val, ":latest")
	msg := sprintf("base image '%s' uses the floating 'latest' tag", [val])
}

user_cmds := [v | some i; input[i].Cmd == "user"; v := input[i].Value[0]]

deny contains msg if {
	count(user_cmds) == 0
	msg := "no USER instruction: container would run as root"
}

deny contains msg if {
	count(user_cmds) > 0
	last := user_cmds[count(user_cmds) - 1]
	split(last, ":")[0] in {"root", "0"}
	msg := "final USER is root"
}

deny contains msg if {
	not any_healthcheck
	msg := "no HEALTHCHECK instruction"
}

any_healthcheck if {
	some i
	input[i].Cmd == "healthcheck"
}

deny contains msg if {
	some i
	input[i].Cmd == "add"
	msg := "use COPY instead of ADD (ADD can fetch remote URLs / auto-extract archives)"
}

deny contains msg if {
	some i
	input[i].Cmd == "run"
	regex.match(`(?i)(curl|wget)[^|]*\|\s*(ba)?sh`, concat(" ", input[i].Value))
	msg := "piping a download into a shell is not allowed"
}

deny contains msg if {
	some i
	input[i].Cmd == "env"
	regex.match(`(?i)(password|secret|token|api_?key|private_?key)`, input[i].Value[0])
	msg := sprintf("possible secret baked into ENV: %s", [input[i].Value[0]])
}

warn contains msg if {
	some val in external_froms
	not contains(val, "@sha256:")
	msg := sprintf("base image '%s' is not pinned by digest", [val])
}
