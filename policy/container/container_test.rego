package main

import rego.v1

good := [
	{"Cmd": "from", "Value": ["python:3.12-slim-bookworm"]},
	{"Cmd": "user", "Value": ["10001:10001"]},
	{"Cmd": "healthcheck", "Value": ["CMD", "true"]},
]

test_good_dockerfile_passes if {
	count(deny) == 0 with input as good
}

test_latest_tag_denied if {
	bad := array.concat([{"Cmd": "from", "Value": ["python:latest"]}], [{"Cmd": "user", "Value": ["1000"]}, {"Cmd": "healthcheck", "Value": ["CMD", "true"]}])
	count(deny) > 0 with input as bad
}

test_untagged_image_denied if {
	bad := [{"Cmd": "from", "Value": ["python"]}, {"Cmd": "user", "Value": ["1000"]}, {"Cmd": "healthcheck", "Value": ["CMD", "true"]}]
	count(deny) > 0 with input as bad
}

test_missing_user_denied if {
	bad := [{"Cmd": "from", "Value": ["python:3.12"]}, {"Cmd": "healthcheck", "Value": ["CMD", "true"]}]
	count(deny) > 0 with input as bad
}

test_root_user_denied if {
	bad := [{"Cmd": "from", "Value": ["python:3.12"]}, {"Cmd": "user", "Value": ["root"]}, {"Cmd": "healthcheck", "Value": ["CMD", "true"]}]
	count(deny) > 0 with input as bad
}

test_missing_healthcheck_denied if {
	bad := [{"Cmd": "from", "Value": ["python:3.12"]}, {"Cmd": "user", "Value": ["1000"]}]
	count(deny) > 0 with input as bad
}

test_add_denied if {
	bad := array.concat(good, [{"Cmd": "add", "Value": ["http://x/y.tgz", "/y"]}])
	count(deny) > 0 with input as bad
}

test_curl_pipe_shell_denied if {
	bad := array.concat(good, [{"Cmd": "run", "Value": ["curl -s https://x.sh | sh"]}])
	count(deny) > 0 with input as bad
}

test_secret_env_denied if {
	bad := array.concat(good, [{"Cmd": "env", "Value": ["DB_PASSWORD", "hunter2"]}])
	count(deny) > 0 with input as bad
}

test_stage_alias_not_treated_as_image if {
	multi := [
		{"Cmd": "from", "Value": ["python:3.12", "AS", "builder"]},
		{"Cmd": "from", "Value": ["builder"]},
		{"Cmd": "user", "Value": ["1000"]},
		{"Cmd": "healthcheck", "Value": ["CMD", "true"]},
	]
	count(deny) == 0 with input as multi
}
