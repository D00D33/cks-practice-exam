# shellcheck shell=bash
TITLE="Replace three over-privileged bindings with least-privilege RBAC"
DOMAIN=CH
TOOLS=(kubectl)
TOPICS=(rbac)
POINTS=12
PARAMS=(TAG NS S1 S2 S3 RB1 RB2 CRB RES1 SECNAME S1R S2R S3R)
STUDY=("RBAC authorization|https://kubernetes.io/docs/reference/access-authn-authz/rbac/" "resourceNames in Roles|https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources" "kubectl auth can-i|https://kubernetes.io/docs/reference/access-authn-authz/authorization/#checking-api-access" "Subresources (pods/log, deployments/scale)|https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-subresources")

# what each ServiceAccount needs this run:
#   S1R: readres | podlogs | both     S2R: any mix of cfgw secone scale     S3R: nodes | pvs | both
q_params() {
  hex TAG 4; pick NS team data ops platform; NS=$NS-$TAG
  local sas=(reporter scraper auditor sync-bot exporter ci-bot); shuffle sas; S1=${sas[0]}; S2=${sas[1]}; S3=${sas[2]}
  RB1=$S1-access; RB2=legacy-$S2; CRB=$S3-global-$TAG
  pick RES1 pods configmaps services; pick SECNAME db-creds api-key tls-material
  pick S1R "readres" "podlogs" "readres podlogs"
  pick S2R "cfgw" "secone" "scale" "cfgw secone" "secone scale" "cfgw scale" "cfgw secone scale"
  pick S3R "nodes" "pvs" "nodes pvs"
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
  - Delete the three bindings above.
  - $S1 may do exactly this, nothing else:
EOF
  has S1R readres && echo "      * read $RES1 in $NS: get, list and watch."
  has S1R podlogs && echo "      * read pod logs in $NS (get on the pods/log subresource) - but not read the pods themselves."
  echo "  - $S2 may do exactly this, nothing else:"
  has S2R cfgw && echo "      * get, list, create, update and patch ConfigMaps in $NS (no delete)."
  has S2R secone && echo "      * read (get only) the single Secret named \"$SECNAME\" in $NS - no other Secret, and it must not be able to list Secrets."
  has S2R scale && echo "      * get and list Deployments in $NS and change their replica count ONLY through the scale subresource (get, update, patch on deployments/scale); it must not be able to patch or delete the Deployments themselves."
  echo "  - $S3 may do exactly this (cluster-wide), nothing else, and has no rights inside $NS:"
  has S3R nodes && echo "      * get and list Nodes."
  has S3R pvs && echo "      * get and list PersistentVolumes."
  cat <<EOF
Use Roles/RoleBindings where the access is namespaced, a ClusterRole/ClusterRoleBinding only where needed.
Role and binding names are up to you. Verify with kubectl auth can-i --as=system:serviceaccount:$NS:<name>.
EOF
}

_gone_rb() { k get ns "$NS" && ! k -n "$NS" get rolebinding "$RB1" && ! k -n "$NS" get rolebinding "$RB2"; }
_gone_crb() { k get ns "$NS" && ! k get clusterrolebinding "$CRB"; }
_can() { local v; for v in $2; do can_i "$1" "$NS" "$v" "$3" || return 1; done; }
_cannot() { local v; for v in $2; do can_i "$1" "$NS" "$v" "$3" && return 1; done; return 0; }

_s1_grant() {
  if has S1R readres; then _can "$S1" "get list watch" "$RES1" || return 1; fi
  if has S1R podlogs; then _can "$S1" get pods/log || return 1; fi
  return 0
}
_s1_tight() {
  _s1_grant || return 1
  _cannot "$S1" get secrets || return 1
  if has S1R readres; then _cannot "$S1" "create delete" "$RES1" || return 1; fi
  has S1R readres || _cannot "$S1" "get list" pods || return 1
  has S1R podlogs || _cannot "$S1" get pods/log || return 1
  return 0
}
_s2_cfg() { _can "$S2" "get list create update patch" configmaps && _cannot "$S2" delete configmaps; }
_s2_sec() { _can "$S2" get "secret/$SECNAME" && _cannot "$S2" list secrets && _cannot "$S2" get secret/other-secret; }
_s2_scale() { _can "$S2" "get list" deployments && _can "$S2" "get update patch" deployments/scale && _cannot "$S2" "create update patch delete" deployments; }
_s2_pos() {
  if has S2R cfgw; then _can "$S2" "get list create update patch" configmaps || return 1; fi
  if has S2R secone; then _can "$S2" get "secret/$SECNAME" || return 1; fi
  if has S2R scale; then _can "$S2" "get update patch" deployments/scale || return 1; fi
  return 0
}
_s2_tight() {
  _s2_pos || return 1
  _cannot "$S2" "get list" pods || return 1
  has S2R secone || _cannot "$S2" "get list" secrets || return 1
  has S2R cfgw || _cannot "$S2" "get create" configmaps || return 1
  has S2R scale || _cannot "$S2" "get patch" deployments/scale || return 1
  return 0
}
_s3_nodes() { _can "$S3" "get list" nodes && _cannot "$S3" "delete patch" nodes; }
_s3_pvs() { _can "$S3" "get list" persistentvolumes && _cannot "$S3" "delete patch" persistentvolumes; }
_s3_tight() {
  if has S3R nodes; then _can "$S3" "get list" nodes || return 1; fi
  if has S3R pvs; then _can "$S3" "get list" persistentvolumes || return 1; fi
  _cannot "$S3" "get list" pods || return 1
  _cannot "$S3" get secrets || return 1
  has S3R nodes || _cannot "$S3" "get list" nodes || return 1
  has S3R pvs || _cannot "$S3" "get list" persistentvolumes || return 1
  return 0
}

q_check() {
  chk 1 "RoleBindings $RB1 and $RB2 deleted" _gone_rb
  chk 1 "ClusterRoleBinding $CRB deleted" _gone_crb
  chk 2 "$S1: granted access works ($S1R)" _s1_grant
  chk 1 "$S1: nothing beyond that (no create/delete, no secrets)" _s1_tight
  has S2R cfgw && chk 2 "$S2: configmaps get/list/create/update/patch, but no delete" _s2_cfg
  has S2R secone && chk 2 "$S2: can get secret/$SECNAME only (no list, not other-secret)" _s2_sec
  has S2R scale && chk 2 "$S2: deployments get/list + scale subresource, deployments themselves untouchable" _s2_scale
  chk 1 "$S2: no other access (pods, other secrets/configmaps/scale)" _s2_tight
  has S3R nodes && chk 2 "$S3: get + list nodes, cannot modify them" _s3_nodes
  has S3R pvs && chk 2 "$S3: get + list persistentvolumes, cannot modify them" _s3_pvs
  chk 1 "$S3: nothing else, nothing inside $NS" _s3_tight
}

q_solution() {
  cat <<EOF
This run: $S1 needs [$S1R], $S2 needs [$S2R], $S3 needs [$S3R]. Only create what applies.
@@ _gone_rb
kubectl -n $NS delete rolebinding $RB1 $RB2
@@ _gone_crb
kubectl delete clusterrolebinding $CRB
@@ _s1_grant _s1_tight
# S1 (readres): kubectl -n $NS create role r1 --verb=get,list,watch --resource=$RES1 ; rolebinding r1 -> $S1
# S1 (podlogs): kubectl -n $NS create role r1-logs --verb=get --resource=pods/log ; rolebinding -> $S1   (pods/log is its own resource: 'pods' does not include it)
@@ _s2_cfg _s2_tight
# S2 (cfgw):    kubectl -n $NS create role r2-cm --verb=get,list,create,update,patch --resource=configmaps
@@ _s2_sec _s2_tight
# S2 (secone):  kubectl -n $NS create role r2-secret --verb=get --resource=secrets --resource-name=$SECNAME    # resourceNames cannot restrict list
@@ _s2_scale _s2_tight
# S2 (scale):   kubectl -n $NS create role r2-scale --verb=get,list --resource=deployments ; plus a rule get,update,patch on deployments/scale
#               (do NOT give patch on 'deployments': deployments/scale is a different resource)
@@ _s2_cfg _s2_sec _s2_scale _s2_tight
#               each role: kubectl -n $NS create rolebinding <name> --role=<name> --serviceaccount=$NS:$S2
@@ _s3_nodes _s3_pvs _s3_tight
# S3 (nodes / pvs): kubectl create clusterrole r3 --verb=get,list --resource=nodes,persistentvolumes     # only the ones asked for
kubectl create clusterrolebinding r3-$TAG --clusterrole=r3 --serviceaccount=$NS:$S3
@@ _s2_sec _s2_tight
kubectl auth can-i get secret/$SECNAME -n $NS --as=system:serviceaccount:$NS:$S2     # yes only if secone applies
kubectl auth can-i list secrets -n $NS --as=system:serviceaccount:$NS:$S2           # no
EOF
}
