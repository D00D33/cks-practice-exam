# shellcheck shell=bash
TITLE="Audit ClusterRoleBindings: remove, trim and keep the right ones"
DOMAIN=CH
POINTS=9
PARAMS=(TAG NS BAD1 BAD2 BAD3 OK1 CRB1 CRB2 CRB3 CRB4 CRB5 CRB6 CRB7)
STUDY=("ClusterRoleBinding|https://kubernetes.io/docs/reference/access-authn-authz/rbac/#rolebinding-and-clusterrolebinding" "Service account groups|https://kubernetes.io/docs/reference/access-authn-authz/rbac/#service-account-permissions")

q_params() {
  local sas=(deployer ci-runner migrator exporter helper cron-job)
  hex TAG 4; pick NS build tools infra ci; NS=$NS-$TAG
  shuffle sas; BAD1=${sas[0]}; BAD2=${sas[1]}; BAD3=${sas[2]}; OK1=${sas[3]}
  local n=(ops-access platform-team release-mgr bootstrap legacy-admin support-tools break-glass infra-root); shuffle n
  CRB1=${n[0]}-$TAG; CRB2=${n[1]}-$TAG; CRB3=${n[2]}-$TAG; CRB4=${n[3]}-$TAG; CRB5=${n[4]}-$TAG; CRB6=${n[5]}-$TAG; CRB7=${n[6]}-$TAG
}

q_setup() {
  mkdir -p "$W"; k create ns "$NS"; k create ns "other-$TAG"
  local s; for s in "$BAD1" "$BAD2" "$BAD3" "$OK1"; do k -n "$NS" create sa "$s"; done
  k -n "other-$TAG" create sa "$BAD1"
  k create clusterrolebinding "$CRB1" --clusterrole=cluster-admin --serviceaccount="$NS:$BAD1"
  k create clusterrolebinding "$CRB2" --clusterrole=cluster-admin --serviceaccount="$NS:$BAD2"
  k create clusterrolebinding "$CRB3" --clusterrole=view --serviceaccount="$NS:$OK1"
  k create clusterrolebinding "$CRB4" --clusterrole=cluster-admin --user="oncall-$TAG@example.com"
  k create clusterrolebinding "$CRB5" --clusterrole=cluster-admin --group="system:serviceaccounts:$NS"
  k create clusterrolebinding "$CRB6" --clusterrole=cluster-admin --serviceaccount="$NS:$BAD3" --serviceaccount="other-$TAG:$BAD1"
  k create clusterrolebinding "$CRB7" --clusterrole=cluster-admin --serviceaccount="other-$TAG:$BAD1"
}
q_cleanup() { k delete clusterrolebinding "$CRB1" "$CRB2" "$CRB3" "$CRB4" "$CRB5" "$CRB6" "$CRB7" --ignore-not-found; k delete ns "other-$TAG" "$NS" --wait=false; }

q_task() {
  cat <<EOF
Namespace $NS hosts CI ServiceAccounts. Somebody granted cluster-wide admin rights in
more than one way. Review ALL ClusterRoleBindings that grant the ClusterRole
cluster-admin and clean up so that nothing in namespace $NS (ServiceAccounts of $NS,
or the whole "system:serviceaccounts:$NS" group) keeps cluster-admin:

  1. Delete every ClusterRoleBinding whose ONLY subjects come from namespace $NS.
  2. If a binding mixes subjects from $NS with subjects from OTHER namespaces, keep the
     binding but remove just the subjects that belong to $NS.
  3. Leave everything else exactly as it is (other roles, user subjects, same-named
     ServiceAccounts in other namespaces, system bindings).
  4. Write the names of the ClusterRoleBindings you DELETED (not edited), one per line,
     sorted alphabetically, to $W/removed.txt
EOF
}

_here() { k get clusterrolebinding "$1"; }
_gone() { ! k get clusterrolebinding "$1"; }
_crb6() { k get clusterrolebinding "$CRB6" -o json | jq -e --arg ns "$NS" --arg o "other-$TAG" --arg s "$BAD1" '
  .roleRef.name == "cluster-admin" and (.subjects | length) == 1 and .subjects[0].name == $s and .subjects[0].namespace == $o'; }
_removed() { [[ $(sort "$W/removed.txt" | tr -d '\r' | sed '/^$/d') == "$(printf '%s\n' "$CRB1" "$CRB2" "$CRB5" | sort)" ]]; }
q_check() {
  chk 1 "binding for $BAD1 deleted" _gone "$CRB1"
  chk 1 "binding for $BAD2 deleted" _gone "$CRB2"
  chk 1 "group binding system:serviceaccounts:$NS deleted" _gone "$CRB5"
  chk 2 "mixed binding kept, only the other-namespace subject remains" _crb6
  chk 1 "view binding for $OK1 kept" _here "$CRB3"
  chk 1 "human cluster-admin binding kept" _here "$CRB4"
  chk 1 "same-named SA in another namespace keeps its binding" _here "$CRB7"
  chk 1 "removed.txt lists exactly the three deleted bindings, sorted" _removed
}

q_solution() {
  cat <<EOF
kubectl get clusterrolebinding -o json | jq -r '.items[] | select(.roleRef.name=="cluster-admin")
  | [.metadata.name, ([.subjects[]? | "\(.kind):\(.namespace // "-"):\(.name)"] | join(" "))] | @tsv'
kubectl delete clusterrolebinding $CRB1 $CRB2 $CRB5
kubectl edit clusterrolebinding $CRB6      # remove the subject ServiceAccount $BAD3 in $NS only
printf '%s\n' $CRB1 $CRB2 $CRB5 | sort > $W/removed.txt
# traps: $CRB5 is a GROUP subject; $CRB7 is a $BAD1 in another namespace; $CRB4 is a human
EOF
}
