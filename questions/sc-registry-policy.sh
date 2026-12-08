# shellcheck shell=bash
TITLE="Enforce a registry allowlist with ValidatingAdmissionPolicy"
DOMAIN=SC
POINTS=9
PARAMS=(TAG NS NS2 REG POL)
STUDY=("ValidatingAdmissionPolicy|https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/" "CEL in Kubernetes|https://kubernetes.io/docs/reference/using-api/cel/")

q_available() { k api-resources 2>/dev/null | grep -q validatingadmissionpolicies; }

q_params() {
  hex TAG 4; pick NS prod secure-zone trusted; NS=$NS-$TAG; NS2=staging-$TAG
  pick REG registry.corp.local registry.internal:5000 images.company.io; pick POL registry-allowlist trusted-registry only-corp
}

q_setup() { k create ns "$NS"; k create ns "$NS2"; }
q_cleanup() { k delete validatingadmissionpolicybinding "$POL-binding" "$POL-staging" --ignore-not-found; k delete validatingadmissionpolicy "$POL" --ignore-not-found; k delete ns "$NS2" --wait=false; default_cleanup; }

q_task() {
  cat <<EOF
Use the built-in admission policy API (CEL, no webhooks). One policy, two bindings:

  1. ValidatingAdmissionPolicy $POL (failurePolicy Fail, matching Pods on CREATE and UPDATE)
     with rules that DENY a pod when
       - any container OR initContainer image does not start with "$REG/", or
       - any of those images uses the tag "latest" or has no tag/digest at all.
  2. ValidatingAdmissionPolicyBinding $POL-binding: applies the policy to namespace $NS only,
     action Deny.
  3. ValidatingAdmissionPolicyBinding $POL-staging: applies the same policy to namespace $NS2,
     but only WARNS and AUDITS (no Deny).
Namespaces other than $NS and $NS2 must be unaffected.
EOF
}

_dry() { k -n "$1" run "t-$RANDOM" --image="$2" --dry-run=server; }
_init_pod() { cat <<EOF
apiVersion: v1
kind: Pod
metadata: {name: ti-$RANDOM}
spec:
  initContainers: [{name: i, image: "$1", command: ["true"]}]
  containers: [{name: c, image: "$REG/app:1.0"}]
EOF
}
_policy() { k get validatingadmissionpolicy "$POL" -o json | jq -e '.spec.failurePolicy == "Fail" and (.spec.validations | length) >= 1 and any(.spec.matchConstraints.resourceRules[]; (.resources | index("pods")) and (.operations | index("CREATE")) and (.operations | index("UPDATE")))'; }
_bind() { k get validatingadmissionpolicybinding "$POL-binding" -o json | jq -e --arg p "$POL" --arg n "$NS" '.spec.policyName == $p and (.spec.validationActions | index("Deny")) and ((.spec.matchResources | tostring) | contains($n))'; }
_bind2() { k get validatingadmissionpolicybinding "$POL-staging" -o json | jq -e --arg p "$POL" --arg n "$NS2" '.spec.policyName == $p and (.spec.validationActions | index("Deny") | not) and ((.spec.validationActions | index("Warn")) != null) and ((.spec.validationActions | index("Audit")) != null) and ((.spec.matchResources | tostring) | contains($n))'; }
_denied() { local i; for i in 1 2 3 4 5 6 7 8 9 10 11 12; do _dry "$NS" "$1" >/dev/null 2>&1 || return 0; [[ -n ${CKS_BASELINE:-} ]] || sleep 2; done; return 1; }
_ok() { _dry "$NS" "$REG/app:1.0"; }
_init_bad() { ! _init_pod docker.io/library/busybox:1.36 | k -n "$NS" apply --dry-run=server -f -; }
_init_good() { _init_pod "$REG/init:2.1" | k -n "$NS" apply --dry-run=server -f -; }
_stg() { _dry "$NS2" docker.io/library/nginx:1.25; }
_other() { _dry default docker.io/library/nginx:1.25; }
q_check() {
  chk 1 "policy $POL: Fail, Pods CREATE+UPDATE, validations present" _policy
  chk 1 "$POL-binding: Deny, namespace $NS" _bind
  chk 1 "$POL-staging: Warn+Audit without Deny, namespace $NS2" _bind2
  chk 1 "$NS rejects a docker.io image" _denied docker.io/library/nginx:1.25
  chk 1 "$NS rejects $REG/app:latest" _denied "$REG/app:latest"
  chk 1 "$NS rejects an untagged $REG/app" _denied "$REG/app"
  chk 1 "$NS rejects a pod with a foreign initContainer image" _init_bad
  chk 1 "$NS allows $REG/app:1.0 and a $REG/init:2.1 initContainer" bash -c "$(declare -f _ok _init_good _init_pod _dry k); REG=$REG NS=$NS; _ok && _init_good"
  chk 1 "$NS2 (warn only) and other namespaces still accept docker.io images" bash -c "$(declare -f _stg _other _dry k); NS2=$NS2; _stg && _other"
}

q_solution() {
  cat <<EOF
kubectl apply -f - <<YAML
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {name: $POL}
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
    - {apiGroups: [""], apiVersions: ["v1"], operations: ["CREATE","UPDATE"], resources: ["pods"]}
  variables:
  - name: images
    expression: "object.spec.containers.map(c, c.image) + (has(object.spec.initContainers) ? object.spec.initContainers.map(c, c.image) : [])"
  validations:
  - expression: "variables.images.all(i, i.startsWith('$REG/'))"
    message: "images must come from $REG"
  - expression: "variables.images.all(i, (i.contains('@sha256:') || (i.split('/')[i.split('/').size() - 1].contains(':') && !i.endsWith(':latest'))))"
    message: "images must be pinned to a tag other than latest, or a digest"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {name: $POL-binding}
spec:
  policyName: $POL
  validationActions: [Deny]
  matchResources: {namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $NS}}}
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {name: $POL-staging}
spec:
  policyName: $POL
  validationActions: [Warn, Audit]
  matchResources: {namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $NS2}}}
YAML
kubectl -n $NS run t --image=nginx --dry-run=server     # denied
EOF
}
