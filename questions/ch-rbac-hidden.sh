# shellcheck shell=bash
TITLE="Hidden permissions: strip a ServiceAccount down without hurting the one that shares a role"
DOMAIN=CH
POINTS=12
PARAMS=(TAG NS SA SA2 CR)
STUDY=("Using RBAC Authorization|https://kubernetes.io/docs/reference/access-authn-authz/rbac/" "Checking API access (kubectl auth can-i)|https://kubernetes.io/docs/reference/access-authn-authz/authorization/#checking-api-access" "RBAC: privilege escalation prevention and bootstrapping|https://kubernetes.io/docs/reference/access-authn-authz/rbac/#privilege-escalation-prevention-and-bootstrapping" "User-facing roles (edit, view)|https://kubernetes.io/docs/reference/access-authn-authz/rbac/#user-facing-roles")

q_params() { hex TAG 4; pick NS tools build support; NS=$NS-$TAG; pick SA deployer ci-agent helper; SA2=$SA-admin; pick CR secret-reader cluster-audit vault-view; CR=$CR-$TAG; }

q_setup() {
  k create ns "$NS"; k -n "$NS" create sa "$SA"; k -n "$NS" create sa "$SA2"
  cat <<EOF | k apply -f -
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: ops, namespace: $NS}
rules:
- {apiGroups: [""], resources: ["pods", "pods/log"], verbs: ["get", "list", "watch"]}
- {apiGroups: [""], resources: ["pods"], verbs: ["create"]}
- {apiGroups: [""], resources: ["pods/exec"], verbs: ["create"]}
- {apiGroups: [""], resources: ["configmaps"], verbs: ["get", "list"]}
- {apiGroups: ["apps"], resources: ["deployments"], verbs: ["get", "list"]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: ops-bind, namespace: $NS}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: ops}
subjects: [{kind: ServiceAccount, name: $SA, namespace: $NS}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: team-edit, namespace: $NS}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: edit}
subjects: [{kind: ServiceAccount, name: $SA, namespace: $NS}, {kind: ServiceAccount, name: $SA2, namespace: $NS}]
---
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
}
q_cleanup() { k delete clusterrolebinding "$CR-bind" --ignore-not-found; k delete clusterrole "$CR" --ignore-not-found; default_cleanup; }

q_task() {
  cat <<EOF
Namespace: $NS. ServiceAccount "$SA" is only supposed to LOOK at things in $NS:
  - get, list and watch pods; read pod logs
  - get configmaps
  - list deployments
It currently has far more power. Take away everything else - in particular it must not be able to
read Secrets anywhere in the cluster, run commands in pods, create pods, or create RoleBindings -
using whatever mix of RBAC changes you find necessary.
ServiceAccount "$SA2" in $NS is a different team's account that shares some of these bindings and
roles. It must keep working: it needs to read secrets cluster-wide (e.g. in kube-system) and edit
configmaps in $NS. Do not delete anything that $SA2 depends on.
(Check your work with: kubectl auth can-i --list --as=system:serviceaccount:$NS:$SA -n $NS)
EOF
}

_ci() { [[ $(k auth can-i "$2" "$3" -n "$4" --as="system:serviceaccount:$NS:$1" 2>/dev/null) == yes ]]; }
_no() { ! _ci "$@"; }
_alive() { _ci "$SA" get pods "$NS"; }   # positive control: the account must still work at all
_can() { _ci "$SA" get pods "$NS" && _ci "$SA" list pods "$NS" && _ci "$SA" watch pods "$NS" && _ci "$SA" get pods/log "$NS" && _ci "$SA" get configmaps "$NS" && _ci "$SA" list deployments.apps "$NS"; }
_sec() { _alive && _no "$SA" get secrets "$NS" && _no "$SA" list secrets "$NS" && _no "$SA" get secrets kube-system && _no "$SA" list secrets kube-system && _no "$SA" watch secrets "$NS"; }
_exec() { _alive && _no "$SA" create pods/exec "$NS"; }
_pods() { _alive && _no "$SA" create pods "$NS" && _no "$SA" delete pods "$NS"; }
_rb() { _alive && _no "$SA" create rolebindings.rbac.authorization.k8s.io "$NS" && _no "$SA" create roles.rbac.authorization.k8s.io "$NS" && _no "$SA" update configmaps "$NS"; }
_sa2() { _ci "$SA2" list secrets kube-system && _ci "$SA2" get secrets "$NS" && _ci "$SA2" update configmaps "$NS" && _ci "$SA2" create deployments.apps "$NS"; }
q_check() {
  chk 2 "$SA still can: pods (get/list/watch/log), configmaps get, deployments list" _can
  chk 2 "$SA cannot read secrets (any namespace)" _sec
  chk 2 "$SA cannot exec into pods" _exec
  chk 1 "$SA cannot create or delete pods" _pods
  chk 1 "$SA cannot create RoleBindings/Roles or edit configmaps" _rb
  chk 4 "$SA2 keeps cluster-wide secret read and edit rights in $NS" _sa2
}

q_solution() {
  cat <<EOF
kubectl auth can-i --list --as=system:serviceaccount:$NS:$SA -n $NS     # shows pods/exec, secrets, everything of "edit" ...
# four different sources: Role ops (pods create + pods/exec), RoleBinding team-edit (edit), ClusterRoleBinding $CR-bind (secrets)
kubectl -n $NS patch role ops --type=json -p '[{"op":"remove","path":"/rules/2"},{"op":"remove","path":"/rules/1"}]'   # careful: indexes shift - verify with: kubectl -n $NS get role ops -o yaml
kubectl -n $NS patch rolebinding team-edit --type=json -p '[{"op":"remove","path":"/subjects/0"}]'          # remove ONLY $SA, $SA2 still needs it
kubectl patch clusterrolebinding $CR-bind --type=json -p '[{"op":"remove","path":"/subjects/0"}]'          # same here
# TRAP: deleting team-edit, $CR-bind or the ClusterRole $CR breaks $SA2. "secrets" is hidden in the edit role and a ClusterRole,
# the pods/exec and pods create rules sit in the namespaced Role.
kubectl auth can-i --list --as=system:serviceaccount:$NS:$SA -n $NS
EOF
}
