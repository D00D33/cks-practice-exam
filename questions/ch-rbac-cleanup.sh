# shellcheck shell=bash
TITLE="Audit ClusterRoleBindings: remove, trim and keep the right ones"
DOMAIN=CH
TOOLS=(kubectl jq)
TOPICS=(rbac)
POINTS=10
PARAMS=(TAG NS ROLE_T BAD1 BAD2 BAD3 OK1 CRBA CRBA2 CRBB CRBC CRBD CRBE CRBF REQ)
STUDY=("ClusterRoleBinding|https://kubernetes.io/docs/reference/access-authn-authz/rbac/#rolebinding-and-clusterrolebinding" "Service account groups|https://kubernetes.io/docs/reference/access-authn-authz/rbac/#service-account-permissions" "Default roles and role bindings (cluster-admin, edit, view)|https://kubernetes.io/docs/reference/access-authn-authz/rbac/#default-roles-and-role-bindings" "kubectl: edit and patch a binding|https://kubernetes.io/docs/reference/kubectl/generated/kubectl_patch/")

# always: two bindings of a single ServiceAccount of NS (a) are deleted. 4 of 6 more kinds are present:
#  b group binding system:serviceaccounts:NS (delete)   c mixed subjects NS + other namespace (trim)   d user subject (keep)
#  e same-named SA in another namespace (keep)   f the SAME ServiceAccount bound to a harmless role (keep)   g namespaced RoleBinding with the same role (keep)
q_params() {
  local sas=(deployer ci-runner migrator exporter helper cron-job) opt
  hex TAG 4; pick NS build tools infra ci; NS=$NS-$TAG; pick ROLE_T cluster-admin edit
  shuffle sas; BAD1=${sas[0]}; BAD2=${sas[1]}; BAD3=${sas[2]}; OK1=${sas[3]}
  local n=(ops-access platform-team release-mgr bootstrap legacy-admin support-tools break-glass infra-root); shuffle n
  CRBA=${n[0]}-$TAG; CRBA2=${n[1]}-$TAG; CRBB=${n[2]}-$TAG; CRBC=${n[3]}-$TAG; CRBD=${n[4]}-$TAG; CRBE=${n[5]}-$TAG; CRBF=${n[6]}-$TAG
  pickset opt 4 b c d e f g; REQ="a $opt"
}

q_setup() {
  mkdir -p "$W"; k create ns "$NS"; k create ns "other-$TAG"
  local s; for s in "$BAD1" "$BAD2" "$BAD3" "$OK1"; do k -n "$NS" create sa "$s"; done
  k -n "other-$TAG" create sa "$BAD1"
  k create clusterrolebinding "$CRBA" --clusterrole="$ROLE_T" --serviceaccount="$NS:$BAD1"
  k create clusterrolebinding "$CRBA2" --clusterrole="$ROLE_T" --serviceaccount="$NS:$BAD2"
  has REQ b && k create clusterrolebinding "$CRBB" --clusterrole="$ROLE_T" --group="system:serviceaccounts:$NS"
  has REQ c && k create clusterrolebinding "$CRBC" --clusterrole="$ROLE_T" --serviceaccount="$NS:$BAD3" --serviceaccount="other-$TAG:$BAD1"
  has REQ d && k create clusterrolebinding "$CRBD" --clusterrole="$ROLE_T" --user="oncall-$TAG@example.com"
  has REQ e && k create clusterrolebinding "$CRBE" --clusterrole="$ROLE_T" --serviceaccount="other-$TAG:$BAD1"
  has REQ f && k create clusterrolebinding "$CRBF" --clusterrole=view --serviceaccount="$NS:$BAD1"
  has REQ g && k -n "$NS" create rolebinding "rb-$TAG" --clusterrole="$ROLE_T" --serviceaccount="$NS:$OK1"
  return 0
}
q_cleanup() { k delete clusterrolebinding "$CRBA" "$CRBA2" "$CRBB" "$CRBC" "$CRBD" "$CRBE" "$CRBF" --ignore-not-found; k delete ns "other-$TAG" "$NS" --wait=false; }

q_task() {
  local n=1 out=""
  out+="  $n. Delete every ClusterRoleBinding whose ONLY subjects come from namespace $NS"$'\n'"     (single ServiceAccounts or the whole group)."$'\n'
  has REQ c && { n=$((n + 1)); out+="  $n. If a binding mixes subjects from $NS with subjects from OTHER namespaces, keep the"$'\n'"     binding but remove just the subjects that belong to $NS."$'\n'; }
  n=$((n + 1)); out+="  $n. Leave everything else exactly as it is (other roles, user subjects, same-named"$'\n'"     ServiceAccounts in other namespaces, namespaced RoleBindings, system bindings)."$'\n'
  n=$((n + 1)); out+="  $n. Write the names of the ClusterRoleBindings you DELETED (not edited), one per line,"$'\n'"     sorted alphabetically, to $W/removed.txt"$'\n'
  cat <<EOF
Namespace $NS hosts CI ServiceAccounts. Somebody granted the ClusterRole $ROLE_T cluster-wide in
more than one way. Review ALL ClusterRoleBindings that reference $ROLE_T (list them with kubectl and
jq, e.g. kubectl get clusterrolebinding -o json | jq ...) and clean up so that nothing in namespace
$NS (ServiceAccounts of $NS, or the whole "system:serviceaccounts:$NS" group) keeps $ROLE_T cluster-wide:

$out
EOF
}

_here() { k get clusterrolebinding "$1"; }
_gone() { k get ns "$NS" >/dev/null && ! k get clusterrolebinding "$1"; }
_crbc() { k get clusterrolebinding "$CRBC" -o json | jq -e --arg o "other-$TAG" --arg s "$BAD1" --arg r "$ROLE_T" '
  .roleRef.name == $r and (.subjects | length) == 1 and .subjects[0].name == $s and .subjects[0].namespace == $o'; }
_rb() { k -n "$NS" get rolebinding "rb-$TAG"; }
_removed() { local want; want="$CRBA\n$CRBA2"; has REQ b && want+="\n$CRBB"; [[ -s $W/removed.txt ]] && [[ $(sort "$W/removed.txt" | tr -d '\r' | sed '/^$/d') == "$(printf "$want\n" | sort)" ]]; }
q_check() {
  chk 1 "binding for $BAD1 ($CRBA) deleted" _gone "$CRBA"
  chk 1 "binding for $BAD2 ($CRBA2) deleted" _gone "$CRBA2"
  has REQ b && chk 1 "group binding system:serviceaccounts:$NS deleted" _gone "$CRBB"
  has REQ c && chk 2 "mixed binding kept, only the other-namespace subject remains" _crbc
  has REQ d && chk 1 "human $ROLE_T binding kept" _here "$CRBD"
  has REQ e && chk 1 "same-named SA in another namespace keeps its binding" _here "$CRBE"
  has REQ f && chk 1 "the harmless view binding of $BAD1 kept" _here "$CRBF"
  has REQ g && chk 1 "namespaced RoleBinding kept" _rb
  chk 2 "removed.txt lists exactly the deleted bindings, sorted" _removed
}

q_solution() {
  cat <<EOF
@@ *
kubectl get clusterrolebinding -o wide | grep $ROLE_T            # ROLE column + users/groups/serviceaccounts of each binding
kubectl get clusterrolebinding -o json | jq -c '.items[]|select(.roleRef.name=="$ROLE_T")|[.metadata.name,.subjects]'      # the same with jq
@@ _gone
kubectl delete clusterrolebinding $CRBA $CRBA2 $( has REQ b && echo "$CRBB" )
@@ _crbc
$( has REQ c && echo "kubectl edit clusterrolebinding $CRBC      # remove the subject ServiceAccount $BAD3 in $NS only" )
@@ _removed
printf '%s\n' $CRBA $CRBA2 $( has REQ b && echo "$CRBB" ) | sort > $W/removed.txt
@@ _here _rb _gone _crbc
# this run: $REQ.  traps: $( has REQ b && echo "$CRBB is a GROUP subject; " )$( has REQ e && echo "$CRBE is a $BAD1 in another namespace; " )$( has REQ f && echo "$CRBF binds the same SA to view (not $ROLE_T); " )$( has REQ g && echo "a RoleBinding is not a ClusterRoleBinding; " )$( has REQ d && echo "$CRBD is a human" )
EOF
}
