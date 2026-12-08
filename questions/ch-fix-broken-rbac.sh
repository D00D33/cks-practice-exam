# shellcheck shell=bash
TITLE="Review and fix: a ServiceAccount that gets Forbidden errors (find every broken piece)"
DOMAIN=CH
POINTS=10
PARAMS=(TAG NS NS2 SA SA2 ROLE RB FX FY FZ)
STUDY=("Using RBAC Authorization|https://kubernetes.io/docs/reference/access-authn-authz/rbac/" "Role and ClusterRole|https://kubernetes.io/docs/reference/access-authn-authz/rbac/#role-and-clusterrole" "RoleBinding and ClusterRoleBinding (roleRef is immutable)|https://kubernetes.io/docs/reference/access-authn-authz/rbac/#rolebinding-and-clusterrolebinding" "Checking API access (kubectl auth can-i)|https://kubernetes.io/docs/reference/access-authn-authz/authorization/#checking-api-access")

# faults (3 of 5 are present): 1 binding subject has the wrong namespace   2 deployments rule has the wrong apiGroup
#   3 pods rule lacks "list"   4 roleRef points to a Role that does not exist (roleRef is immutable)   5 pods/log missing
q_params() {
  hex TAG 4; pick NS delivery pipeline tooling; NS=$NS-$TAG; NS2=other-$TAG; pick SA release-bot deployer watcher; SA2=$SA-b; pick ROLE reader app-reader viewer; RB=$ROLE-bind
  local f=(1 2 3 4 5); shuffle f; FX=${f[0]}; FY=${f[1]}; FZ=${f[2]}
}
_has() { [[ $FX == "$1" || $FY == "$1" || $FZ == "$1" ]]; }

q_setup() {
  k create ns "$NS"; k create ns "$NS2"; k -n "$NS" create sa "$SA"; k -n "$NS" create sa "$SA2"
  local dgrp='"apps"' pverbs='"get", "list"' pres='"pods", "pods/log"' subns=$NS rref=$ROLE
  _has 2 && dgrp='""'; _has 3 && pverbs='"get"'; _has 5 && pres='"pods"'; _has 1 && subns=$NS2; _has 4 && rref=$ROLE-v2
  cat <<EOF | k apply -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: $ROLE, namespace: $NS}
rules:
- {apiGroups: [$dgrp], resources: ["deployments"], verbs: ["get", "list", "watch"]}
- {apiGroups: [""], resources: [$pres], verbs: [$pverbs]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: $RB, namespace: $NS}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: $rref}
subjects: [{kind: ServiceAccount, name: $SA, namespace: $subns}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: $RB-b, namespace: $NS}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: $ROLE}
subjects: [{kind: ServiceAccount, name: $SA2, namespace: $NS}]
EOF
}

q_task() {
  cat <<EOF
Namespace: $NS. The ServiceAccount "$SA" belongs to a release pipeline that only needs to
LOOK at the namespace:
  - get, list and watch Deployments (apps API group)
  - get and list Pods, and read pod logs
Its jobs fail with "Forbidden". Several independent things are wrong with the Role, the RoleBinding
or both. Review them and repair the setup with the MINIMUM change - the ServiceAccount must not get
any permission beyond the list above (no delete, no secrets, nothing in $NS2).
ServiceAccount "$SA2" uses the same Role through its own binding and must keep working.
(kubectl auth can-i --list --as=system:serviceaccount:$NS:$SA -n $NS )
EOF
}

_ci() { [[ $(k auth can-i "$2" "$3" -n "$4" --as="system:serviceaccount:$NS:$1" 2>/dev/null) == yes ]]; }
_no() { ! _ci "$@"; }
_alive() { _ci "$SA" get deployments.apps "$NS"; }
_dep() { _ci "$SA" get deployments.apps "$NS" && _ci "$SA" list deployments.apps "$NS" && _ci "$SA" watch deployments.apps "$NS"; }
_pods() { _ci "$SA" get pods "$NS" && _ci "$SA" list pods "$NS"; }
_logs() { _ci "$SA" get pods/log "$NS"; }
_least() { _alive && _no "$SA" delete pods "$NS" && _no "$SA" delete deployments.apps "$NS" && _no "$SA" get secrets "$NS" && _no "$SA" create pods "$NS" && _no "$SA" update deployments.apps "$NS"; }
_ns2() { _alive && _no "$SA" get pods "$NS2" && _no "$SA" list deployments.apps "$NS2"; }
_sa2() { _ci "$SA2" get pods "$NS" && _ci "$SA2" list deployments.apps "$NS"; }
q_check() {
  chk 3 "$SA: get/list/watch deployments in apps group" _dep
  chk 2 "$SA: get and list pods" _pods
  chk 1 "$SA: read pod logs" _logs
  chk 2 "$SA: nothing beyond the list (no delete/update/create/secrets)" _least
  chk 1 "$SA: no access in $NS2" _ns2
  chk 1 "$SA2 keeps its access" _sa2
}

q_solution() {
  cat <<EOF
kubectl -n $NS get role,rolebinding -o yaml          # compare roleRef, subjects (namespace!), apiGroups, verbs, resources
kubectl auth can-i --list --as=system:serviceaccount:$NS:$SA -n $NS
# Faults in THIS exam (3 of 5 possible):
#  1 binding subject namespace wrong   -> subjects[0].namespace: $NS
#  2 deployments rule apiGroups [""]   -> ["apps"]
#  3 pods rule has no "list"           -> verbs: ["get","list"]
#  4 roleRef names a missing Role      -> roleRef is IMMUTABLE: delete the RoleBinding and recreate it with roleRef $ROLE
#  5 pods/log missing                  -> resources: ["pods","pods/log"]
# this seed: faults $FX, $FY, $FZ
EOF
}
