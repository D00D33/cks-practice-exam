# shellcheck shell=bash
TITLE="Harden kube-apiserver and document its configuration"
DOMAIN=CH
TOOLS=(kubectl crictl)
TOPICS=(apiserver kubelet-api)
POINTS=9
PARAMS=(TAG TLSMIN ITEMS NITEMS INFO EVID)
STUDY=("kube-apiserver reference|https://kubernetes.io/docs/reference/command-line-tools-reference/kube-apiserver/" "Admission controllers (NodeRestriction)|https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/#noderestriction" "Debugging Kubernetes nodes with crictl|https://kubernetes.io/docs/tasks/debug/debug-cluster/crictl/")
APISERVER=/etc/kubernetes/manifests/kube-apiserver.yaml

# ITEMS = 2-4 of the 4 possible weak settings: nr (NodeRestriction), prof (profiling), tls (min TLS version), sal (service-account-lookup)
# INFO  = 3 of 5 flags whose values must be written to info.txt (in manifest order)
# EVID  = crictl (also record the running apiserver container id) | none
q_params() {
  hex TAG 4; pick TLSMIN VersionTLS12 VersionTLS13
  rint NITEMS 2 4; pickset ITEMS "$NITEMS" nr prof tls sal
  pickset INFO 3 authorization-mode service-cluster-ip-range etcd-servers secure-port client-ca-file
  pick EVID crictl none
}

q_setup() {
  mkdir -p "$W"; backup_file "$APISERVER"
  sed -i -e '/--enable-admission-plugins=/d' -e '/--profiling=/d' -e '/--tls-min-version=/d' -e '/--service-account-lookup=/d' "$APISERVER"
  # settings that are not in ITEMS are put back to a secure value so only ITEMS are wrong
  has ITEMS nr   || sed -i '/^    - kube-apiserver$/a\    - --enable-admission-plugins=NodeRestriction' "$APISERVER"
  has ITEMS prof || sed -i '/^    - kube-apiserver$/a\    - --profiling=false' "$APISERVER"
  has ITEMS tls  || sed -i "/^    - kube-apiserver\$/a\\    - --tls-min-version=$TLSMIN" "$APISERVER"
  has ITEMS sal  && sed -i '/^    - kube-apiserver$/a\    - --service-account-lookup=false' "$APISERVER"
  wait_apiserver 25
}

q_task() {
  local n=0 i; for i in nr prof tls sal; do has ITEMS $i && n=$((n+1)); done
  echo "The API server on this control-plane node ($(NODE_NAME)) was flagged by a scan. Only some of"
  echo "the items in step 1 are actually wrong - check each one in the manifest."
  echo
  echo "  1. Edit the static pod manifest $APISERVER so that"
  echo "       - the NodeRestriction admission plugin is enabled"
  echo "       - profiling is disabled"
  echo "       - the minimum TLS version is $TLSMIN"
  echo "       - service account lookup is NOT disabled"
  echo "     Do not change any other flag."
  echo "  2. Wait until the API server is healthy again."
  echo "  3. Write into $W/info.txt, one value per line, in this order:"
  local l=0 f
  for f in $INFO; do l=$((l+1)); echo "       line $l: the value of --$f"; done
  echo "     (values only, exactly as configured in the manifest)"
  if [[ $EVID == crictl ]]; then
    echo "  4. Use crictl to find the RUNNING kube-apiserver container and write its full container ID"
    echo "     (one line, nothing else) to $W/container-id.txt - it must be the new container that carries your changes."
  fi
}

_flag() { grep -oE -- "--$1=[^ ]+" "$APISERVER" | head -1 | cut -d= -f2-; }
_ap_nr() { grep -Eq -- '--enable-admission-plugins=.*NodeRestriction' "$APISERVER"; }
_ap_prof() { grep -q -- '--profiling=false' "$APISERVER"; }
_ap_tls() { grep -q -- "--tls-min-version=$TLSMIN" "$APISERVER"; }
_ap_sal() { ! grep -q -- '--service-account-lookup=false' "$APISERVER"; }
_ap_live() {
  local c; c=$(pgrep -af kube-apiserver)
  grep -q -- '--profiling=false' <<< "$c" && grep -q -- "--tls-min-version=$TLSMIN" <<< "$c" &&
    grep -Eq -- '--enable-admission-plugins=.*NodeRestriction' <<< "$c" && ! grep -q -- '--service-account-lookup=false' <<< "$c"
}
_ap_info() {
  local l=0 f v
  for f in $INFO; do
    l=$((l+1)); v=$(_flag "$f")
    [[ -n $v && $(sed -n "${l}p" "$W/info.txt" | tr -d '[:space:]') == "$v" ]] || return 1
  done
}
_ap_cid() {
  local id; id=$(tr -d '[:space:]' < "$W/container-id.txt")
  [[ ${#id} -ge 32 ]] || return 1
  crictl ps --name kube-apiserver --state running -q --no-trunc 2>/dev/null | grep -qx "$id"
}
_ap_rest() { diff <(grep -vE 'enable-admission-plugins|profiling|tls-min-version|service-account-lookup' "$APISERVER") \
  <(grep -vE 'enable-admission-plugins|profiling|tls-min-version|service-account-lookup' "$STATE/backup/$(echo "$APISERVER" | tr / _)") >/dev/null; }
q_check() {
  wait_for 120 api_ready
  chk 1 "NodeRestriction enabled" _ap_nr
  chk 1 "--profiling=false" _ap_prof
  chk 1 "--tls-min-version=$TLSMIN" _ap_tls
  chk 1 "service-account-lookup not false" _ap_sal
  chk 1 "running kube-apiserver carries the changes (restarted cleanly)" _ap_live
  chk 1 "other flags untouched" _ap_rest
  chk 1 "API server healthy (/readyz)" api_ready
  chk 2 "info.txt: $INFO" _ap_info
  [[ $EVID == crictl ]] && chk 1 "container-id.txt holds the running kube-apiserver container id" _ap_cid
  return 0
}

q_solution() {
  cat <<EOF
cp $APISERVER /root/apiserver.bak       # outside the manifests dir!
vim $APISERVER   # under spec.containers[0].command:
@@ _ap_nr
    - --enable-admission-plugins=NodeRestriction
@@ _ap_prof
    - --profiling=false
@@ _ap_tls
    - --tls-min-version=$TLSMIN
@@ _ap_sal
    # and remove "- --service-account-lookup=false"
@@ _ap_live _ap_rest api_ready
watch crictl ps | grep kube-apiserver     # static pod is recreated
@@ _ap_info
grep -E '$(echo $INFO | tr ' ' '|')' $APISERVER
@@ _ap_cid
crictl ps --name kube-apiserver --state running -q --no-trunc    # only if step 4 is in your task
@@ *
# broken in this exam: $ITEMS (the others were already correct - do not "fix" them into something else)
# info flags this exam: $INFO ; evidence step: $EVID
EOF
}
