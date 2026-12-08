# shellcheck shell=bash
TITLE="Enforce a registry allowlist with ValidatingAdmissionPolicy"
DOMAIN=SC
TOOLS=(kubectl)
TOPICS=(admission registry)
POINTS=9
PARAMS=(TAG NS NS2 REG POL REQ SA)
STUDY=("ValidatingAdmissionPolicy|https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/" "CEL in Kubernetes|https://kubernetes.io/docs/reference/using-api/cel/" "Admission control in Kubernetes|https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/" "Pod Security Standards (privileged containers)|https://kubernetes.io/docs/concepts/security/pod-security-standards/")

q_available() { k api-resources 2>/dev/null | grep -q validatingadmissionpolicies; }

# REQ = which of the optional rules apply this run (the registry rule + Deny binding always apply)
#   tag  = latest / untagged images denied      init = initContainers covered by the rules
#   stg  = second (non-deny) binding for NS2    priv = privileged containers denied
# SA   = actions of the staging binding: warnaudit | auditonly
q_params() {
  hex TAG 4; pick NS prod secure-zone trusted; NS=$NS-$TAG; NS2=staging-$TAG
  pick REG registry.corp.local registry.internal:5000 images.company.io; pick POL registry-allowlist trusted-registry only-corp
  pickset REQ 3 tag init stg priv
  pick SA warnaudit auditonly
}

q_setup() { k create ns "$NS"; k create ns "$NS2"; }
q_cleanup() { k delete validatingadmissionpolicybinding "$POL-binding" "$POL-staging" --ignore-not-found; k delete validatingadmissionpolicy "$POL" --ignore-not-found; k delete ns "$NS2" --wait=false; default_cleanup; }

_t() { if has REQ "$1"; then printf '%s\n' "$2"; fi; }
q_task() {
  local which="any container image" those="that image"
  if has REQ init; then which="any container OR initContainer image"; those="any of those images"; fi
  echo "Use the built-in admission policy API (CEL, no webhooks). Verify your work with kubectl (--dry-run=server)."
  if has REQ stg; then echo "One policy, two bindings:"; else echo "One policy, one binding:"; fi
  echo
  echo "  1. ValidatingAdmissionPolicy $POL (failurePolicy Fail, matching Pods on CREATE and UPDATE)"
  echo "     with rules that DENY a pod when"
  echo "       - $which does not start with \"$REG/\""
  _t tag "       - $those uses the tag \"latest\" or has no tag/digest at all"
  _t priv "       - any container sets securityContext.privileged to true"
  echo "  2. ValidatingAdmissionPolicyBinding $POL-binding: applies the policy to namespace $NS only,"
  echo "     action Deny."
  if has REQ stg; then
    echo "  3. ValidatingAdmissionPolicyBinding $POL-staging: applies the same policy to namespace $NS2,"
    if [[ $SA == warnaudit ]]; then
      echo "     but only WARNS and AUDITS (no Deny)."
    else
      echo "     but only AUDITS (neither Deny nor Warn)."
    fi
    echo "Namespaces other than $NS and $NS2 must be unaffected."
  else
    echo "All other namespaces (including $NS2) must be unaffected."
  fi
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
_priv_pod() { cat <<EOF
apiVersion: v1
kind: Pod
metadata: {name: tp-$RANDOM}
spec:
  containers: [{name: c, image: "$REG/app:1.0", securityContext: {privileged: true}}]
EOF
}
_policy() { k get validatingadmissionpolicy "$POL" -o json | jq -e '.spec.failurePolicy == "Fail" and (.spec.validations | length) >= 1 and any(.spec.matchConstraints.resourceRules[]; (.resources | index("pods")) and (.operations | index("CREATE")) and (.operations | index("UPDATE")))'; }
_bind() { k get validatingadmissionpolicybinding "$POL-binding" -o json | jq -e --arg p "$POL" --arg n "$NS" '.spec.policyName == $p and (.spec.validationActions | index("Deny")) and ((.spec.matchResources | tostring) | contains($n))'; }
_bind2() {
  local w=false; [[ $SA == warnaudit ]] && w=true
  k get validatingadmissionpolicybinding "$POL-staging" -o json | jq -e --arg p "$POL" --arg n "$NS2" --argjson w "$w" '.spec.policyName == $p and ((.spec.validationActions | index("Deny")) == null) and ((.spec.validationActions | index("Audit")) != null) and (((.spec.validationActions | index("Warn")) != null) == $w) and ((.spec.matchResources | tostring) | contains($n))'
}
_ok() { _dry "$NS" "$REG/app:1.0"; }
# every denial check has a positive control (_ok): a missing policy/API error cannot pass it
_denied() { local i; for i in 1 2 3 4 5 6 7 8 9 10 11 12; do if ! _dry "$NS" "$1" >/dev/null 2>&1; then _ok >/dev/null 2>&1; return; fi; [[ -n ${CKS_BASELINE:-} ]] || sleep 2; done; return 1; }
_init_good() { _init_pod "$REG/init:2.1" | k -n "$NS" apply --dry-run=server -f -; }
_init_bad() { _init_good >/dev/null 2>&1 && ! _init_pod docker.io/library/busybox:1.36 | k -n "$NS" apply --dry-run=server -f -; }
_priv_bad() { local i; for i in 1 2 3 4 5 6 7 8 9 10 11 12; do if ! _priv_pod | k -n "$NS" apply --dry-run=server -f - >/dev/null 2>&1; then _ok >/dev/null 2>&1; return; fi; [[ -n ${CKS_BASELINE:-} ]] || sleep 2; done; return 1; }
_allowed() { _ok && { ! has REQ init || _init_good; }; }
_free() { _dry "$NS2" docker.io/library/nginx:1.25 && _dry default docker.io/library/nginx:1.25; }
q_check() {
  chk 1 "policy $POL: Fail, Pods CREATE+UPDATE, validations present" _policy
  chk 1 "$POL-binding: Deny, namespace $NS" _bind
  if has REQ stg; then chk 1 "$POL-staging: audit-only/warn without Deny, namespace $NS2" _bind2; fi
  chk 2 "$NS rejects a docker.io image" _denied docker.io/library/nginx:1.25
  if has REQ tag; then
    chk 1 "$NS rejects $REG/app:latest" _denied "$REG/app:latest"
    chk 1 "$NS rejects an untagged $REG/app" _denied "$REG/app"
  fi
  if has REQ init; then chk 1 "$NS rejects a pod with a foreign initContainer image" _init_bad; fi
  if has REQ priv; then chk 2 "$NS rejects a privileged container (allowed image)" _priv_bad; fi
  chk 1 "$NS allows $REG/app:1.0 (and a $REG/init:2.1 initContainer if initContainers are in scope)" _allowed
  chk 1 "$NS2 and other namespaces without a Deny binding still accept docker.io images" _free
}

q_solution() {
  cat <<EOF
@@ *
# Optional rules in the policy below are marked for THIS run:
#   tag: $(has REQ tag && echo required || echo "not required")   init: $(has REQ init && echo required || echo "not required")   priv: $(has REQ priv && echo required || echo "not required")   staging binding: $(has REQ stg && echo "required ($SA)" || echo "not required")
@@ _policy _bind _bind2 _denied _init_bad _priv_bad _allowed _free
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
  - name: images        # containers (+ initContainers when that requirement applies)
    expression: "object.spec.containers.map(c, c.image) + (has(object.spec.initContainers) ? object.spec.initContainers.map(c, c.image) : [])"
  validations:
  - expression: "variables.images.all(i, i.startsWith('$REG/'))"
    message: "images must come from $REG"
  - expression: "variables.images.all(i, (i.contains('@sha256:') || (i.split('/')[i.split('/').size() - 1].contains(':') && !i.endsWith(':latest'))))"
    message: "images must be pinned to a tag other than latest, or a digest"     # only if 'tag'
  - expression: "object.spec.containers.all(c, !has(c.securityContext) || !has(c.securityContext.privileged) || c.securityContext.privileged == false)"
    message: "privileged containers are not allowed"                              # only if 'priv'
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
kind: ValidatingAdmissionPolicyBinding      # only if 'stg'
metadata: {name: $POL-staging}
spec:
  policyName: $POL
  validationActions: [$([[ $SA == warnaudit ]] && echo "Warn, Audit" || echo "Audit")]
  matchResources: {namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $NS2}}}
YAML
# without 'init' do not count initContainers; without 'tag'/'priv' leave those validations out
kubectl -n $NS run t --image=nginx --dry-run=server     # denied
EOF
}
