# shellcheck shell=bash
TITLE="ServiceAccount tokens: remove them where unneeded, grant them where needed"
DOMAIN=CH
POINTS=10
PARAMS=(TAG NS SA1 SA2 DEP1 DEP2 ROLE)
STUDY=("ServiceAccounts|https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/" "Opt out of API credential automounting|https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#opt-out-of-api-credential-automounting")

q_params() {
  hex TAG 4; pick NS app web site portal; NS=$NS-$TAG
  pick SA1 frontend backend worker svc-acct; pick SA2 watcher inspector pod-lister
  pick DEP1 "$SA1-app" "$SA1-deploy"; pick DEP2 status-board pod-monitor health-view; pick ROLE pod-reader lister view-pods
}

q_setup() {
  k create ns "$NS"
  k -n "$NS" create sa "$SA1"
  k -n "$NS" create deploy "$DEP1" --image=nginx:1.25-alpine --replicas=2
  k -n "$NS" set serviceaccount "deploy/$DEP1" "$SA1"
  k -n "$NS" create deploy "$DEP2" --image=busybox:1.36 -- sleep 1d
}

q_task() {
  cat <<EOF
Namespace: $NS.
  - Deployment $DEP1 (2 replicas) runs as ServiceAccount $SA1 and never talks to the API.
  - Deployment $DEP2 currently runs as the default ServiceAccount and must be able to
    LIST pods in $NS from inside its container.

  1. No API token may be mounted for $DEP1: disable automounting on ServiceAccount
     $SA1 AND in the $DEP1 pod template. $DEP1 keeps using $SA1 and stays fully available.
  2. Stop the namespace default ServiceAccount from auto-mounting tokens as well.
  3. Create ServiceAccount $SA2 and a Role $ROLE that allows ONLY get and list on pods
     in $NS; bind them with a RoleBinding.
  4. Make $DEP2 run as $SA2 (its token must stay mounted) and roll out successfully.
EOF
}

_sa_off() { [[ $(k -n "$NS" get sa "$1" -o jsonpath='{.automountServiceAccountToken}') == false ]]; }
_tpl_off() { [[ $(k -n "$NS" get deploy "$DEP1" -o jsonpath='{.spec.template.spec.automountServiceAccountToken}') == false &&
  $(k -n "$NS" get deploy "$DEP1" -o jsonpath='{.spec.template.spec.serviceAccountName}') == "$SA1" ]]; }
_no_vol() { k -n "$NS" get pod -l "app=$DEP1" -o json | jq -e '[.items[] | select(.metadata.deletionTimestamp == null) | .spec.volumes[]? | select(.name | startswith("kube-api-access"))] | length == 0'; }
_dep2_sa() { [[ $(k -n "$NS" get deploy "$DEP2" -o jsonpath='{.spec.template.spec.serviceAccountName}') == "$SA2" &&
  $(k -n "$NS" get deploy "$DEP2" -o jsonpath='{.spec.template.spec.automountServiceAccountToken}') != false ]]; }
_dep2_tok() { k -n "$NS" get pod -l "app=$DEP2" -o json | jq -e '[.items[] | select(.metadata.deletionTimestamp == null) | .spec.volumes[]? | select(.name | startswith("kube-api-access"))] | length >= 1'; }
q_check() {
  chk 1 "ServiceAccount $SA1: automountServiceAccountToken false" _sa_off "$SA1"
  chk 2 "$DEP1 template: automount false and still ServiceAccount $SA1" _tpl_off
  chk 1 "running $DEP1 pods have no token volume" _no_vol
  chk 1 "$DEP1 rolled out, 2/2 available" dep_ready "$NS" "$DEP1"
  chk 1 "default ServiceAccount: automount false" _sa_off default
  chk 1 "$SA2 can get + list pods, nothing else" bash -c "$(declare -f can_i cannot_i k); can_i $SA2 $NS get pods && can_i $SA2 $NS list pods && cannot_i $SA2 $NS delete pods && cannot_i $SA2 $NS list secrets && cannot_i $SA2 $NS watch pods"
  chk 1 "$DEP2 uses $SA2 with token automount enabled" _dep2_sa
  chk 1 "$DEP2 pods have the token volume and rollout is complete" bash -c "$(declare -f dep_ready wait_for k _dep2_tok); NS=$NS DEP2=$DEP2; _dep2_tok && dep_ready $NS $DEP2"
  chk 1 "role is namespaced (Role + RoleBinding, no ClusterRoleBinding to $SA2)" bash -c "kubectl get rolebinding -n $NS -o json | jq -e --arg s $SA2 'any(.items[]; .roleRef.kind == \"Role\" and any(.subjects[]?; .name == \$s))' && ! kubectl get clusterrolebinding -o json | jq -e --arg s $SA2 'any(.items[]; any(.subjects[]?; .name == \$s))'"
}

q_solution() {
  cat <<EOF
kubectl -n $NS patch sa $SA1 -p '{"automountServiceAccountToken": false}'
kubectl -n $NS patch sa default -p '{"automountServiceAccountToken": false}'
kubectl -n $NS patch deploy $DEP1 -p '{"spec":{"template":{"spec":{"automountServiceAccountToken": false}}}}'
kubectl -n $NS create sa $SA2
kubectl -n $NS create role $ROLE --verb=get,list --resource=pods
kubectl -n $NS create rolebinding $ROLE --role=$ROLE --serviceaccount=$NS:$SA2
kubectl -n $NS set serviceaccount deploy/$DEP2 $SA2
# trap: step 2 turns tokens off for the default SA; $DEP2 only works because it now has its own SA with a mounted token
kubectl -n $NS exec deploy/$DEP2 -- sh -c 'ls /var/run/secrets/kubernetes.io/serviceaccount'
EOF
}
