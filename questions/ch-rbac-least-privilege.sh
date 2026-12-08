# shellcheck shell=bash
TITLE="Replace three over-privileged bindings with least-privilege RBAC"
DOMAIN=CH
POINTS=12
PARAMS=(TAG NS S1 S2 S3 RB1 RB2 CRB RES1 SECNAME)
STUDY=("RBAC authorization|https://kubernetes.io/docs/reference/access-authn-authz/rbac/" "resourceNames in Roles|https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources" "kubectl auth can-i|https://kubernetes.io/docs/reference/access-authn-authz/authorization/#checking-api-access")

q_params() {
  hex TAG 4; pick NS team data ops platform; NS=$NS-$TAG
  local sas=(reporter scraper auditor sync-bot exporter ci-bot); shuffle sas; S1=${sas[0]}; S2=${sas[1]}; S3=${sas[2]}
  RB1=$S1-access; RB2=legacy-$S2; CRB=$S3-global-$TAG
  pick RES1 pods configmaps services; pick SECNAME db-creds api-key tls-material
}

q_setup() {
  k create ns "$NS"
  local s; for s in "$S1" "$S2" "$S3"; do k -n "$NS" create sa "$s"; done
  k -n "$NS" create secret generic "$SECNAME" --from-literal=k=v
  k -n "$NS" create secret generic other-secret --from-literal=k=v
  k -n "$NS" create rolebinding "$RB1" --clusterrole=edit --serviceaccount="$NS:$S1"
  k -n "$NS" create rolebinding "$RB2" --clusterrole=admin --serviceaccount="$NS:$S2"
  k create clusterrolebinding "$CRB" --clusterrole=cluster-admin --serviceaccount="$NS:$S3"
}
q_cleanup() { k delete clusterrolebinding "$CRB" --ignore-not-found; default_cleanup; }

q_task() {
  cat <<EOF
Namespace $NS has three ServiceAccounts, all far too privileged:
  $S1  via RoleBinding $RB1 (ClusterRole edit)
  $S2  via RoleBinding $RB2 (ClusterRole admin)
  $S3  via ClusterRoleBinding $CRB (cluster-admin)

Rebuild their access using the least privilege that satisfies the requirements:
  1. Delete the three bindings above.
  2. $S1 may only read $RES1 in $NS: get, list and watch. Nothing else.
  3. $S2 may get, list, create, update and patch ConfigMaps in $NS, and may read
     (get only) the single Secret named "$SECNAME" in $NS - no other Secret, and
     it must not be able to list Secrets.
  4. $S3 may only get and list Nodes (cluster-wide) and has no rights inside $NS.
Use Roles/RoleBindings where the access is namespaced, a ClusterRole/ClusterRoleBinding only where needed.
Role and binding names are up to you.
EOF
}

_gone() { ! k "$@"; }
q_check() {
  chk 1 "RoleBinding $RB1 deleted" _gone -n "$NS" get rolebinding "$RB1"
  chk 1 "RoleBinding $RB2 deleted" _gone -n "$NS" get rolebinding "$RB2"
  chk 1 "ClusterRoleBinding $CRB deleted" _gone get clusterrolebinding "$CRB"
  chk 1 "$S1: get/list/watch $RES1" bash -c "$(declare -f can_i k); for v in get list watch; do can_i $S1 $NS \$v $RES1 || exit 1; done"
  chk 1 "$S1: no delete/create on $RES1, cannot read secrets" bash -c "$(declare -f cannot_i can_i k); cannot_i $S1 $NS delete $RES1 && cannot_i $S1 $NS create $RES1 && cannot_i $S1 $NS get secrets"
  chk 1 "$S2: create + update + patch configmaps, get/list" bash -c "$(declare -f can_i k); for v in get list create update patch; do can_i $S2 $NS \$v configmaps || exit 1; done"
  chk 1 "$S2: cannot delete configmaps or touch pods" bash -c "$(declare -f cannot_i can_i k); cannot_i $S2 $NS delete configmaps && cannot_i $S2 $NS get pods"
  chk 1 "$S2: can get secret/$SECNAME" bash -c "$(declare -f can_i k); can_i $S2 $NS get secret/$SECNAME"
  chk 1 "$S2: cannot list secrets or get other-secret" bash -c "$(declare -f cannot_i can_i k); cannot_i $S2 $NS list secrets && cannot_i $S2 $NS get secret/other-secret"
  chk 1 "$S3: get + list nodes" bash -c "$(declare -f can_i k); can_i $S3 $NS get nodes && can_i $S3 $NS list nodes"
  chk 1 "$S3: nothing in $NS (pods, secrets)" bash -c "$(declare -f cannot_i can_i k); cannot_i $S3 $NS get pods && cannot_i $S3 $NS get secrets"
  chk 1 "$S3: cannot modify nodes" bash -c "$(declare -f cannot_i can_i k); cannot_i $S3 $NS delete nodes && cannot_i $S3 $NS patch nodes"
}

q_solution() {
  cat <<EOF
kubectl -n $NS delete rolebinding $RB1 $RB2
kubectl delete clusterrolebinding $CRB
kubectl -n $NS create role r1 --verb=get,list,watch --resource=$RES1
kubectl -n $NS create rolebinding r1 --role=r1 --serviceaccount=$NS:$S1
kubectl -n $NS create role r2-cm --verb=get,list,create,update,patch --resource=configmaps
kubectl -n $NS create role r2-secret --verb=get --resource=secrets --resource-name=$SECNAME
kubectl -n $NS create rolebinding r2-cm --role=r2-cm --serviceaccount=$NS:$S2
kubectl -n $NS create rolebinding r2-secret --role=r2-secret --serviceaccount=$NS:$S2
kubectl create clusterrole r3-nodes --verb=get,list --resource=nodes
kubectl create clusterrolebinding r3-nodes-$TAG --clusterrole=r3-nodes --serviceaccount=$NS:$S3
kubectl auth can-i get secret/$SECNAME -n $NS --as=system:serviceaccount:$NS:$S2     # yes
kubectl auth can-i list secrets -n $NS --as=system:serviceaccount:$NS:$S2           # no
EOF
}
