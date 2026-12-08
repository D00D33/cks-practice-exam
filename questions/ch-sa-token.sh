# shellcheck shell=bash
TITLE="ServiceAccount tokens: remove them where unneeded, grant them where needed"
DOMAIN=CH
TOOLS=(kubectl)
TOPICS=(serviceaccount)
POINTS=10
PARAMS=(TAG NS SA1 SA2 DEP1 DEP2 ROLE REQ RES2 POD BND)
STUDY=("ServiceAccounts|https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/" "Opt out of API credential automounting|https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#opt-out-of-api-credential-automounting" "RoleBinding and ClusterRoleBinding|https://kubernetes.io/docs/reference/access-authn-authz/rbac/#rolebinding-and-clusterrolebinding" "Pod lifecycle (spec is immutable)|https://kubernetes.io/docs/concepts/workloads/pods/")

# REQ = 3-4 of: nomount (Deployment without token)  defsa (default SA no automount)  lister (new SA + Role + Deployment switch)
#                stray (bare Pod must be recreated without token)  cleanup (RoleBinding that gives edit to the default SA)
q_params() {
  local cnt
  hex TAG 4; pick NS app web site portal; NS=$NS-$TAG
  pick SA1 frontend backend worker svc-acct; pick SA2 watcher inspector pod-lister
  pick DEP1 "$SA1-app" "$SA1-deploy"; pick DEP2 status-board pod-monitor health-view; pick ROLE pod-reader lister view-pods
  pick RES2 pods configmaps services; pick POD legacy-probe old-agent batch-helper; pick BND default-edit shared-edit "legacy-$TAG"
  rint cnt 3 4; pickset REQ "$cnt" nomount defsa lister stray cleanup
}

q_setup() {
  k create ns "$NS"
  k -n "$NS" create sa "$SA1"
  if has REQ nomount; then
    k -n "$NS" create deploy "$DEP1" --image=nginx:1.25-alpine --replicas=2
    k -n "$NS" set serviceaccount "deploy/$DEP1" "$SA1"
  fi
  has REQ lister && k -n "$NS" create deploy "$DEP2" --image=busybox:1.36 -- sleep 1d
  if has REQ stray; then
    cat <<EOF | k apply -f -
apiVersion: v1
kind: Pod
metadata: {name: $POD, namespace: $NS, labels: {app: $POD}}
spec:
  serviceAccountName: $SA1
  containers: [{name: main, image: "busybox:1.36", command: ["sleep","1d"]}]
EOF
  fi
  has REQ cleanup && k -n "$NS" create rolebinding "$BND" --clusterrole=edit --serviceaccount="$NS:default"
  return 0
}

q_task() {
  local n=0
  echo "Namespace: $NS (ServiceAccount $SA1 exists)."
  has REQ nomount && echo "  - Deployment $DEP1 (2 replicas) runs as ServiceAccount $SA1 and never talks to the API."
  has REQ lister && echo "  - Deployment $DEP2 currently runs as the default ServiceAccount and must be able to LIST $RES2 in $NS from inside its container."
  has REQ stray && echo "  - Pod $POD (not part of a Deployment) runs as ServiceAccount $SA1 and never talks to the API."
  has REQ cleanup && echo "  - A RoleBinding named $BND exists in the namespace."
  echo
  if has REQ nomount; then n=$((n + 1)); cat <<EOF
  $n. No API token may be mounted for $DEP1: disable automounting on ServiceAccount
     $SA1 AND in the $DEP1 pod template. $DEP1 keeps using $SA1 and stays fully available.
EOF
  fi
  if has REQ defsa; then n=$((n + 1)); echo "  $n. Stop the namespace default ServiceAccount from auto-mounting tokens."; fi
  if has REQ stray; then n=$((n + 1)); cat <<EOF
  $n. Pod $POD must not have an API token any more, but must still exist, run as $SA1 and be Running
     (the container spec is not otherwise changed).
EOF
  fi
  if has REQ cleanup; then n=$((n + 1)); cat <<EOF
  $n. Find out what RoleBinding $BND grants and to whom; the namespace default ServiceAccount must not
     be able to create pods or read secrets in $NS any more (check with kubectl auth can-i --as=...).
EOF
  fi
  if has REQ lister; then n=$((n + 1)); cat <<EOF
  $n. Create ServiceAccount $SA2 and a Role $ROLE that allows ONLY get and list on $RES2
     in $NS; bind them with a RoleBinding.
  $((n + 1)). Make $DEP2 run as $SA2 (its token must stay mounted) and roll out successfully.
EOF
  fi
}

_sa_off() { [[ $(k -n "$NS" get sa "$1" -o jsonpath='{.automountServiceAccountToken}') == false ]]; }
_tpl_off() { [[ $(k -n "$NS" get deploy "$DEP1" -o jsonpath='{.spec.template.spec.automountServiceAccountToken}') == false &&
  $(k -n "$NS" get deploy "$DEP1" -o jsonpath='{.spec.template.spec.serviceAccountName}') == "$SA1" ]]; }
_no_vol() { k -n "$NS" get pod -l "app=$DEP1" -o json | jq -e '[.items[] | select(.metadata.deletionTimestamp == null)] as $p | ($p | length) >= 1 and all($p[]; [.spec.volumes[]? | select(.name | startswith("kube-api-access"))] | length == 0)'; }
_dep2_sa() { [[ $(k -n "$NS" get deploy "$DEP2" -o jsonpath='{.spec.template.spec.serviceAccountName}') == "$SA2" &&
  $(k -n "$NS" get deploy "$DEP2" -o jsonpath='{.spec.template.spec.automountServiceAccountToken}') != false ]]; }
_dep2_tok() { k -n "$NS" get pod -l "app=$DEP2" -o json | jq -e '[.items[] | select(.metadata.deletionTimestamp == null) | .spec.volumes[]? | select(.name | startswith("kube-api-access"))] | length >= 1'; }
_dep2_roll() { _dep2_tok && dep_ready "$NS" "$DEP2"; }
_sa2_perm() { can_i "$SA2" "$NS" get "$RES2" && can_i "$SA2" "$NS" list "$RES2" && ! can_i "$SA2" "$NS" delete "$RES2" && ! can_i "$SA2" "$NS" list secrets && ! can_i "$SA2" "$NS" watch "$RES2"; }
_role_ns() { k -n "$NS" get rolebinding -o json | jq -e --arg s "$SA2" 'any(.items[]; .roleRef.kind == "Role" and any(.subjects[]?; .name == $s))' && ! k get clusterrolebinding -o json | jq -e --arg s "$SA2" 'any(.items[]; any(.subjects[]?; .name == $s))'; }
_stray_ok() { k -n "$NS" get pod "$POD" -o json | jq -e --arg sa "$SA1" '.metadata.deletionTimestamp == null and .status.phase == "Running" and .spec.serviceAccountName == $sa and ([.spec.volumes[]? | select(.name | startswith("kube-api-access"))] | length == 0)'; }
_clean() { k -n "$NS" get rolebinding -o json | jq -e --arg b "$BND" '[.items[] | select(.metadata.name == $b)] | length == 0' &&
  ! can_i default "$NS" create pods && ! can_i default "$NS" get secrets; }

q_check() {
  if has REQ nomount; then
    chk 1 "ServiceAccount $SA1: automountServiceAccountToken false" _sa_off "$SA1"
    chk 2 "$DEP1 template: automount false and still ServiceAccount $SA1" _tpl_off
    chk 1 "running $DEP1 pods have no token volume" _no_vol
    chk 1 "$DEP1 rolled out, 2/2 available" dep_ready "$NS" "$DEP1"
  fi
  has REQ defsa && chk 1 "default ServiceAccount: automount false" _sa_off default
  if has REQ stray; then
    chk 2 "Pod $POD recreated: Running, ServiceAccount $SA1, no token volume" _stray_ok
  fi
  has REQ cleanup && chk 2 "RoleBinding $BND gone and default SA can no longer create pods / read secrets" _clean
  if has REQ lister; then
    chk 1 "$SA2 can get + list $RES2, nothing else" _sa2_perm
    chk 1 "$DEP2 uses $SA2 with token automount enabled" _dep2_sa
    chk 1 "$DEP2 pods have the token volume and rollout is complete" _dep2_roll
    chk 1 "role is namespaced (Role + RoleBinding, no ClusterRoleBinding to $SA2)" _role_ns
  fi
}

q_solution() {
  cat <<EOF
This run: $REQ   (only the matching lines apply)
@@ _sa_off _tpl_off _no_vol dep_ready
# nomount
kubectl -n $NS patch sa $SA1 -p '{"automountServiceAccountToken": false}'
kubectl -n $NS patch deploy $DEP1 -p '{"spec":{"template":{"spec":{"automountServiceAccountToken": false}}}}'
@@ _sa_off
# defsa
kubectl -n $NS patch sa default -p '{"automountServiceAccountToken": false}'
@@ _stray_ok
# stray: pod specs are immutable, so the pod has to be recreated. Opt out at pod level (or on $SA1 first):
kubectl -n $NS get pod $POD -o yaml > p.yaml   # add spec.automountServiceAccountToken: false, drop status/uid etc.
kubectl -n $NS delete pod $POD --wait && kubectl -n $NS apply -f p.yaml
@@ _clean
# cleanup
kubectl -n $NS get rolebinding $BND -o wide ; kubectl -n $NS delete rolebinding $BND
kubectl -n $NS auth can-i create pods --as=system:serviceaccount:$NS:default      # no
@@ _sa2_perm _dep2_sa _dep2_roll _role_ns
# lister
kubectl -n $NS create sa $SA2
kubectl -n $NS create role $ROLE --verb=get,list --resource=$RES2
kubectl -n $NS create rolebinding $ROLE --role=$ROLE --serviceaccount=$NS:$SA2
kubectl -n $NS set serviceaccount deploy/$DEP2 $SA2
@@ _dep2_sa _dep2_roll
# trap: when defsa applies, $DEP2 only works because it now has its own SA with a mounted token
kubectl -n $NS exec deploy/$DEP2 -- sh -c 'ls /var/run/secrets/kubernetes.io/serviceaccount'
EOF
}
