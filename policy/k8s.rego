package main

import rego.v1

# SupplyRadar - L3 Kubernetes workload hardening policy.
#
# Evaluated by `conftest test k8s/ --policy policy/k8s.rego` (make k8s-policy)
# against every Pod-bearing workload kind. Non-workload kinds (Service,
# NetworkPolicy, ...) carry no pod spec and are ignored.

workload_kinds := {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}

pod_spec := input.spec if input.kind == "Pod"

pod_spec := input.spec.template.spec if {
	input.kind in {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"}
}

pod_spec := input.spec.jobTemplate.spec.template.spec if input.kind == "CronJob"

containers contains container if {
	input.kind in workload_kinds
	some field in ["containers", "initContainers"]
	some container in pod_spec[field]
}

pod_security := object.get(pod_spec, "securityContext", {})

container_security(container) := object.get(container, "securityContext", {})

# Container-level securityContext overrides the pod-level default.
effective(container, key) := value if {
	value := container_security(container)[key]
} else := value if {
	value := pod_security[key]
}

runs_as_non_root(container) if effective(container, "runAsNonRoot") == true

has_limit(container, resource) if container.resources.limits[resource]

deny contains msg if {
	some container in containers
	not runs_as_non_root(container)
	msg := sprintf("%s/%s: container '%s' must set runAsNonRoot: true", [input.kind, input.metadata.name, container.name])
}

deny contains msg if {
	some container in containers
	effective(container, "runAsUser") == 0
	msg := sprintf("%s/%s: container '%s' must not run as UID 0", [input.kind, input.metadata.name, container.name])
}

deny contains msg if {
	some container in containers
	not container_security(container).readOnlyRootFilesystem == true
	msg := sprintf("%s/%s: container '%s' must set readOnlyRootFilesystem: true", [input.kind, input.metadata.name, container.name])
}

deny contains msg if {
	some container in containers
	not container_security(container).allowPrivilegeEscalation == false
	msg := sprintf("%s/%s: container '%s' must set allowPrivilegeEscalation: false", [input.kind, input.metadata.name, container.name])
}

deny contains msg if {
	some container in containers
	container_security(container).privileged == true
	msg := sprintf("%s/%s: container '%s' must not be privileged", [input.kind, input.metadata.name, container.name])
}

deny contains msg if {
	some container in containers
	dropped := {upper(cap) | some cap in object.get(container_security(container), ["capabilities", "drop"], [])}
	not "ALL" in dropped
	msg := sprintf("%s/%s: container '%s' must drop ALL capabilities", [input.kind, input.metadata.name, container.name])
}

deny contains msg if {
	some container in containers
	some resource in ["cpu", "memory"]
	not has_limit(container, resource)
	msg := sprintf("%s/%s: container '%s' must set resources.limits.%s", [input.kind, input.metadata.name, container.name, resource])
}

deny contains msg if {
	input.kind in workload_kinds
	some container in pod_spec.containers
	some probe in ["livenessProbe", "readinessProbe"]
	not container[probe]
	msg := sprintf("%s/%s: container '%s' must define a %s", [input.kind, input.metadata.name, container.name, probe])
}

deny contains msg if {
	some container in containers
	not pinned_image(container.image)
	msg := sprintf("%s/%s: container '%s' image '%s' must pin an explicit non-latest tag or @sha256: digest", [input.kind, input.metadata.name, container.name, container.image])
}

pinned_image(image) if regex.match(`@sha256:[0-9a-f]{64}$`, image)

pinned_image(image) if {
	not contains(image, "@")
	tag := image_tag(image)
	tag != ""
	lower(tag) != "latest"
}

# Tag is the text after the last ':' that follows the last '/' (registry ports
# such as registry:5000/app are not mistaken for tags).
image_tag(image) := tag if {
	parts := split(image, "/")
	last := parts[count(parts) - 1]
	contains(last, ":")
	segments := split(last, ":")
	tag := segments[count(segments) - 1]
} else := ""
