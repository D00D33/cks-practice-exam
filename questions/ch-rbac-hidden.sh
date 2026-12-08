# shellcheck shell=bash
TITLE="Hidden permissions: strip a ServiceAccount down without hurting the one that shares a role"
DOMAIN=CH
TOOLS=(kubectl)
TOPICS=(rbac)
POINTS=12
PARAMS=(TAG NS SA SA2 CR CR2 REQ ALLOW)
STUDY=("Using RBAC Authorization|https://kubernetes.io/docs/reference/access-authn-authz/rbac/" "Checking API access (kubectl auth can-i)|https://kubernetes.io/docs/reference/access-authn-authz/authorization/#checking-api-access" "RBAC: privilege escalation prevention and bootstrapping|https://kubernetes.io/docs/reference/access-authn-authz/rbac/#privilege-escalation-prevention-and-bootstrapping" "User-facing roles (edit, view)|https://kubernetes.io/docs/reference/access-authn-authz/rbac/#user-facing-roles")

# REQ = 4 of 5 hidden sources of excess power: exec (Role: pods/exec)  create (Role: create pods)  edit (shared RoleBinding to edit)
#       secrets (shared ClusterRoleBinding to a secrets ClusterRole)  rbw (own ClusterRoleBinding that may create rolebindings)
# ALLOW = 2 of 3 things the account is still supposed to do: pods (get/list/watch + logs)  cm (get configmaps)  dep (list deployments)
q_params() {
  hex TAG 4; pick NS tools build support; NS=$NS-$TAG; pick SA deployer ci-agent helper; SA2=$SA-admin; pick CR secret-reader cluster-audit vault-view; CR=$CR-$TAG; CR2=rb-writer-$TAG
  pickset REQ 4 exec create edit secrets rbw; pickset ALLOW 2 pods cm dep
}

q_setup() {
  k create ns "$NS"; k -n "$NS" create sa "$SA"; k -n "$NS" create sa "$SA2"
  local rules=""
  has ALLOW pods && rules+="- {apiGroups: [\"\"], resources: [\"pods\", \"pods/log\"], verbs: [\"get\", \"list\", \"watch\"]}"$'\n'
  has ALLOW cm && rules+="- {apiGroups: [\"\"], resources: [\"configmaps\"], verbs: [\"get\"]}"$'\n'
  has ALLOW dep && rules+="- {apiGroups: [\"apps\"], resources: [\"deployments\"], verbs: [\"list\"]}"$'\n'
  has REQ create && rules+="- {apiGroups: [\"\"], resources: [\"pods\"], verbs: [\"create\"]}"$'\n'
  has REQ exec && rules+="- {apiGroups: [\"\"], resources: [\"pods/exec\"], verbs: [\"create\"]}"$'\n'
  cat <<EOF | k apply -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: ops, namespace: $NS}
rules:
$rules
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: ops-bind, namespace: $NS}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: ops}
subjects: [{kind: ServiceAccount, name: $SA, namespace: $NS}]
EOF
  has REQ edit && cat <<EOF | k apply -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: team-edit, namespace: $NS}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: edit}
subjects: [{kind: ServiceAccount, name: $SA, namespace: $NS}, {kind: ServiceAccount, name: $SA2, namespace: $NS}]
EOF
  has REQ secrets && cat <<EOF | k apply -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: $CR}
rules: [{apiGroups: [""], resources: ["secrets"], verbs: ["get", "list", "watch"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: $CR-bind}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: $CR}
subjects: [{kind: ServiceAccount, name: $SA, namespace: $NS}, {kind: ServiceAccount, name: $SA2, namespace: $NS}]
EOF
  has REQ rbw && cat <<EOF | k apply -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: $CR2}
rules: [{apiGroups: ["rbac.authorization.k8s.io"], resources: ["rolebindings", "roles"], verbs: ["create", "get", "list"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: $CR2-bind}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: $CR2}
subjects: [{kind: ServiceAccount, name: $SA, namespace: $NS}]
EOF
  return 0
}
q_cleanup() { k delete clusterrolebinding "$CR-bind" "$CR2-bind" --ignore-not-found; k delete clusterrole "$CR" "$CR2" --ignore-not-found; default_cleanup; }

q_task() {
  local allowed="" bad=""
  has ALLOW pods && allowed+="  - get, list and watch pods; read pod logs"$'\n'
  has ALLOW cm && allowed+="  - get configmaps"$'\n'
  has ALLOW dep && allowed+="  - list deployments"$'\n'
  has REQ secrets && bad+="read Secrets anywhere in the cluster, "
  has REQ exec && bad+="run commands in pods, "
  has REQ create && bad+="create or delete pods, "
  has REQ rbw && bad+="create RoleBindings or Roles, "
  has REQ edit && bad+="modify any workload or configmap, "
  local shared=""
  has REQ secrets && shared+="it needs to read secrets cluster-wide (e.g. in kube-system)"
  has REQ edit && shared+="${shared:+ and }it needs to edit configmaps and create deployments in $NS"
  cat <<EOF
Namespace: $NS. ServiceAccount "$SA" is only supposed to LOOK at things in $NS:
$allowed
It currently has far more power. Take away everything else - in particular it must not be able to
${bad%, } - using whatever mix of RBAC changes you find necessary.
ServiceAccount "$SA2" in $NS is a different team's account that shares some of these bindings and
roles. It must keep working: $shared. Do not delete anything that $SA2 depends on.
(Check your work with: kubectl auth can-i --list --as=system:serviceaccount:$NS:$SA -n $NS)
EOF
}

_ci() { [[ $(k auth can-i "$2" "$3" -n "$4" --as="system:serviceaccount:$NS:$1" 2>/dev/null) == yes ]]; }
_no() { ! _ci "$@"; }
_first() { has ALLOW pods && { echo "get pods"; return; }; has ALLOW cm && { echo "get configmaps"; return; }; echo "list deployments.apps"; }
_alive() { local v r; read -r v r <<< "$(_first)"; _ci "$SA" "$v" "$r" "$NS"; }   # positive control: the account must still work at all
_can() { { ! has ALLOW pods || { _ci "$SA" get pods "$NS" && _ci "$SA" list pods "$NS" && _ci "$SA" watch pods "$NS" && _ci "$SA" get pods/log "$NS"; }; } &&
  { ! has ALLOW cm || _ci "$SA" get configmaps "$NS"; } && { ! has ALLOW dep || _ci "$SA" list deployments.apps "$NS"; }; }
_sec() { _alive && _no "$SA" get secrets "$NS" && _no "$SA" list secrets "$NS" && _no "$SA" get secrets kube-system && _no "$SA" list secrets kube-system && _no "$SA" watch secrets "$NS"; }
_exec() { _alive && _no "$SA" create pods/exec "$NS"; }
_pods() { _alive && _no "$SA" create pods "$NS" && _no "$SA" delete pods "$NS"; }
_rb() { _alive && _no "$SA" create rolebindings.rbac.authorization.k8s.io "$NS" && _no "$SA" create roles.rbac.authorization.k8s.io "$NS"; }
_wr() { _alive && _no "$SA" update configmaps "$NS" && _no "$SA" create deployments.apps "$NS" && _no "$SA" delete deployments.apps "$NS"; }
_sa2() { { ! has REQ secrets || { _ci "$SA2" list secrets kube-system && _ci "$SA2" get secrets "$NS"; }; } && { ! has REQ edit || { _ci "$SA2" update configmaps "$NS" && _ci "$SA2" create deployments.apps "$NS"; }; }; }
q_check() {
  chk 2 "$SA still can what it needs" _can
  has REQ secrets && chk 2 "$SA cannot read secrets (any namespace)" _sec
  has REQ exec && chk 2 "$SA cannot exec into pods" _exec
  has REQ create && chk 1 "$SA cannot create or delete pods" _pods
  has REQ rbw && chk 1 "$SA cannot create RoleBindings/Roles" _rb
  has REQ edit && chk 2 "$SA cannot modify configmaps or workloads (edit role gone)" _wr
  chk 4 "$SA2 keeps what it needs" _sa2
}

q_solution() {
  cat <<EOF
kubectl auth can-i --list --as=system:serviceaccount:$NS:$SA -n $NS     # shows the excess; this run's hidden sources: $REQ
@@ _exec
$( has REQ exec && echo "# Role ops: pods/exec create rule  -> remove that rule (kubectl -n $NS edit role ops)" )
@@ _pods
$( has REQ create && echo "# Role ops: pods create rule       -> remove that rule" )
@@ _wr _sa2
$( has REQ edit && echo "kubectl -n $NS patch rolebinding team-edit --type=json -p '[{\"op\":\"remove\",\"path\":\"/subjects/0\"}]'      # remove ONLY $SA, $SA2 still needs it" )
@@ _sec _sa2
$( has REQ secrets && echo "kubectl patch clusterrolebinding $CR-bind --type=json -p '[{\"op\":\"remove\",\"path\":\"/subjects/0\"}]'      # same here: shared with $SA2" )
@@ _rb
$( has REQ rbw && echo "kubectl delete clusterrolebinding $CR2-bind                                                         # only $SA is bound: delete the binding" )
@@ _can _sa2
# TRAP: deleting team-edit, $CR-bind or the ClusterRole $CR breaks $SA2. The same permission can come from a Role, the built-in edit role and a ClusterRole at once.
@@ *
kubectl auth can-i --list --as=system:serviceaccount:$NS:$SA -n $NS
EOF
}
