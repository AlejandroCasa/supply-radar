package main

import rego.v1

deny contains msg if {
	some instruction in input
	instruction.Cmd == "user"
	some val in instruction.Value
	lower(val) in {"root", "0", "0:0"}
	msg := sprintf("Prohibited root user found in Dockerfile: '%v'", [val])
}

default has_user := false

has_user if {
	some instruction in input
	instruction.Cmd == "user"
}

deny contains msg if {
	not has_user
	msg := "Dockerfile must specify a non-privileged USER instruction (UID >= 10001)"
}

default has_healthcheck := false

has_healthcheck if {
	some instruction in input
	instruction.Cmd == "healthcheck"
}

deny contains msg if {
	not has_healthcheck
	msg := "Dockerfile must define a native HEALTHCHECK instruction"
}

deny contains msg if {
	some instruction in input
	instruction.Cmd == "from"
	some val in instruction.Value
	contains(lower(val), ":latest")
	msg := sprintf("Dockerfile base image must pin an explicit tag instead of ':latest': '%v'", [val])
}

# Supply-chain immutability: every external base image is pinned to a content
# digest. `scratch` and references to earlier build stages are exempt.
build_stages contains lower(instruction.Value[2]) if {
	some instruction in input
	instruction.Cmd == "from"
	count(instruction.Value) >= 3
	lower(instruction.Value[1]) == "as"
}

deny contains msg if {
	some instruction in input
	instruction.Cmd == "from"
	image := instruction.Value[0]
	lower(image) != "scratch"
	not lower(image) in build_stages
	not regex.match(`@sha256:[0-9a-f]{64}$`, image)
	msg := sprintf("Dockerfile base image must be pinned to an immutable '@sha256:' digest: '%v'", [image])
}

deny contains msg if {
	some instruction in input
	instruction.Cmd in {"env", "arg"}
	some val in instruction.Value
	contains(val, "=")
	parts := split(val, "=")
	regex.match("(?i)(password|secret|api[_-]?key|token)", parts[0])
	count(parts) > 1
	trim_space(parts[1]) != ""
	msg := sprintf("Potential hardcoded secret in Dockerfile %s: '%s'", [upper(instruction.Cmd), parts[0]])
}
