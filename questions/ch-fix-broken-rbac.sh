# shellcheck shell=bash
TITLE="Review and fix: a ServiceAccount that gets Forbidden errors (find every broken piece)"
DOMAIN=CH
TOOLS=(kubectl)
TOPICS=(rbac)
POINTS=10
PARAMS=(TAG NS NS2 SA SA2 ROLE RB FX FY FZ REQ)
STUDY=("Using RBAC Authorization|https://kubernetes.io/docs/reference/access-authn-authz/rbac/" "Role and ClusterRole|https://kubernetes.io/docs/reference/access-authn-authz/rbac/#role-and-clusterrole" "RoleBinding and ClusterRoleBinding (roleRef is immutable)|https://kubernetes.io/docs/reference/access-authn-authz/rbac/#rolebinding-and-clusterrolebinding" "Checking API access (kubectl auth can-i)|https://kubernetes.io/docs/reference/access-authn-authz/authorization/#checking-api-access")

# REQ = 3 of 4 things the ServiceAccount must be able to do: dep (get/list/watch deployments, apps) pods (get/list pods) logs (pods/log) cm (get configmaps)
# faults (3 present, drawn from the ones that apply):
#   1 binding subject has the wrong namespace   4 roleRef points to a Role that does not exist (roleRef is immutable)   6 binding subject kind is User instead of ServiceAccount
#   2 deployments rule has the wrong apiGroup (dep)   3 pods rule lacks "list" (pods)   5 pods/log missing (logs)   7 configmaps rule has "list" instead of "get" (cm)
q_params() {
  hex TAG 4; pick NS delivery pipeline tooling; NS=$NS-$TAG; NS2=other-$TAG; pick SA release-bot deployer watcher; SA2=$SA-b; pick ROLE reader app-reader viewer; RB=$ROLE-bind
  pickset REQ 3 dep pods logs cm
  local f=(1 4 6); has REQ dep && f+=(2); has REQ pods && f+=(3); has REQ logs && f+=(5); has REQ cm && f+=(7)
  shuffle f; FX=${f[0]}; FY=${f[1]}; FZ=${f[2]}
}
_has() { [[ $FX == "$1" || $FY == "$1" || $FZ == "$1" ]]; }

q_setup() {
  k create ns "$NS"; k create ns "$NS2"; k -n "$NS" create sa "$SA"; k -n "$NS" create sa "$SA2"
  local rules="" dgrp='"apps"' pverbs='"get", "list"' subns=$NS rref=$ROLE subkind=ServiceAccount cmverbs='"get"' pres=''
  _has 2 && dgrp='""'; _has 3 && pverbs='"get"'; _has 1 && subns=$NS2; _has 4 && rref=$ROLE-v2; _has 6 && subkind=User; _has 7 && cmverbs='"list"'
  has REQ pods && pres='"pods"'; has REQ logs && ! _has 5 && pres+="${pres:+, }\"pods/log\""; [[ -n $pres ]] || pres='"pods"'
  has REQ dep && rules+="- {apiGroups: [$dgrp], resources: [\"deployments\"], verbs: [\"get\", \"list\", \"watch\"]}"$'\n'
  { has REQ pods || has REQ logs; } && rules+="- {apiGroups: [\"\"], resources: [$pres], verbs: [$pverbs]}"$'\n'
  has REQ cm && rules+="- {apiGroups: [\"\"], resources: [\"configmaps\"], verbs: [$cmverbs]}"$'\n'
  cat <<EOF | k apply -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: $ROLE, namespace: $NS}
rules:
$rules
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: $RB, namespace: $NS}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: $rref}
subjects: [{kind: $subkind, name: $SA, namespace: $subns}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: $RB-b, namespace: $NS}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: $ROLE}
subjects: [{kind: ServiceAccount, name: $SA2, namespace: $NS}]
EOF
}

q_task() {
  local out=""
  has REQ dep && out+="  - get, list and watch Deployments (apps API group)"$'\n'
  has REQ pods && out+="  - get and list Pods"$'\n'
  has REQ logs && out+="  - read pod logs (get the pods/log subresource)"$'\n'
  has REQ cm && out+="  - get ConfigMaps"$'\n'
  cat <<EOF
Namespace: $NS. The ServiceAccount "$SA" belongs to a release pipeline that only needs to
LOOK at the namespace:
$out
Its jobs fail with "Forbidden". Several independent things are wrong with the Role, the RoleBinding
or both. Review them (kubectl get role,rolebinding -o yaml; kubectl auth can-i --list
--as=system:serviceaccount:$NS:$SA -n $NS) and repair the setup with the MINIMUM change - the
ServiceAccount must not get any permission beyond the list above (no delete, no update, no secrets,
nothing in $NS2). ServiceAccount "$SA2" uses the same Role through its own binding and must keep working.
EOF
}

_ci() { [[ $(k auth can-i "$2" "$3" -n "$4" --as="system:serviceaccount:$NS:$1" 2>/dev/null) == yes ]]; }
_no() { ! _ci "$@"; }
_dep() { _ci "$SA" get deployments.apps "$NS" && _ci "$SA" list deployments.apps "$NS" && _ci "$SA" watch deployments.apps "$NS"; }
_pods() { _ci "$SA" get pods "$NS" && _ci "$SA" list pods "$NS"; }
_logs() { _ci "$SA" get pods/log "$NS"; }
_cm() { _ci "$SA" get configmaps "$NS"; }
_first() { local it; for it in dep pods logs cm; do has REQ "$it" && { case $it in dep) echo "get deployments.apps" ;; pods) echo "get pods" ;; logs) echo "get pods/log" ;; cm) echo "get configmaps" ;; esac; return; }; done; }
_least() { local v r; read -r v r <<< "$(_first)"; _ci "$SA" "$v" "$r" "$NS" && _no "$SA" delete pods "$NS" && _no "$SA" delete deployments.apps "$NS" && _no "$SA" get secrets "$NS" && _no "$SA" create pods "$NS" && _no "$SA" update deployments.apps "$NS" && _no "$SA" update configmaps "$NS"; }
_ns2() { local v r; read -r v r <<< "$(_first)"; _ci "$SA" "$v" "$r" "$NS" && _no "$SA" get pods "$NS2" && _no "$SA" list deployments.apps "$NS2"; }
_sa2() { local v r; read -r v r <<< "$(_first)"; _ci "$SA2" "$v" "$r" "$NS"; }
q_check() {
  has REQ dep && chk 3 "$SA: get/list/watch deployments in the apps group" _dep
  has REQ pods && chk 2 "$SA: get and list pods" _pods
  has REQ logs && chk 2 "$SA: read pod logs" _logs
  has REQ cm && chk 2 "$SA: get configmaps" _cm
  chk 2 "$SA: nothing beyond the list (no delete/update/create/secrets)" _least
  chk 1 "$SA: no access in $NS2" _ns2
  chk 1 "$SA2 keeps its access" _sa2
}

q_solution() {
  cat <<EOF
kubectl -n $NS get role,rolebinding -o yaml          # compare roleRef, subjects (kind AND namespace), apiGroups, verbs, resources
kubectl auth can-i --list --as=system:serviceaccount:$NS:$SA -n $NS
# Faults in THIS exam: $FX, $FY, $FZ   (needs: $REQ)
@@ _dep _pods _logs _cm _least _ns2 _sa2
#  1 binding subject namespace wrong   -> subjects[0].namespace: $NS
@@ _dep _least _ns2 _sa2
#  2 deployments rule apiGroups [""]   -> ["apps"]
@@ _pods _least _ns2 _sa2
#  3 pods rule has no "list"           -> verbs: ["get","list"]
@@ _dep _pods _logs _cm _least _ns2 _sa2
#  4 roleRef names a missing Role      -> roleRef is IMMUTABLE: delete the RoleBinding and recreate it with roleRef $ROLE
@@ _logs _least _ns2 _sa2
#  5 pods/log missing                  -> resources: ["pods","pods/log"]
@@ _dep _pods _logs _cm _least _ns2 _sa2
#  6 subject kind User                 -> kind: ServiceAccount
@@ _cm _least _ns2 _sa2
#  7 configmaps rule has "list"        -> verbs: ["get"]
EOF
}
