# shellcheck shell=bash
TITLE="Harden kube-apiserver and document its configuration"
DOMAIN=CH
POINTS=9
PARAMS=(TAG TLSMIN ITEMS)
STUDY=("kube-apiserver reference|https://kubernetes.io/docs/reference/command-line-tools-reference/kube-apiserver/" "Admission controllers (NodeRestriction)|https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/#noderestriction")
APISERVER=/etc/kubernetes/manifests/kube-apiserver.yaml

# ITEMS = 3 of the 4 possible weak settings: nr (NodeRestriction), prof (profiling), tls (min TLS version), sal (service-account-lookup)
q_params() {
  local all=(nr prof tls sal)
  hex TAG 4; pick TLSMIN VersionTLS12 VersionTLS13
  shuffle all; ITEMS="${all[0]},${all[1]},${all[2]}"
}

q_setup() {
  mkdir -p "$W"; backup_file "$APISERVER"
  sed -i -e '/--enable-admission-plugins=/d' -e '/--profiling=/d' -e '/--tls-min-version=/d' -e '/--service-account-lookup=/d' "$APISERVER"
  # settings that are not in ITEMS are put back to a secure value so only ITEMS are wrong
  [[ $ITEMS != *nr* ]]   && sed -i '/^    - kube-apiserver$/a\    - --enable-admission-plugins=NodeRestriction' "$APISERVER"
  [[ $ITEMS != *prof* ]] && sed -i '/^    - kube-apiserver$/a\    - --profiling=false' "$APISERVER"
  [[ $ITEMS != *tls* ]]  && sed -i '/^    - kube-apiserver$/a\    - --tls-min-version=VersionTLS12' "$APISERVER"
  [[ $ITEMS == *sal* ]]  && sed -i '/^    - kube-apiserver$/a\    - --service-account-lookup=false' "$APISERVER"
  wait_apiserver 25
}

q_task() {
  cat <<EOF
The API server on this control-plane node ($(NODE_NAME)) was flagged by a scan. Three of
the four items in step 1 are wrong - check each one.

  1. Edit the static pod manifest $APISERVER so that
       - the NodeRestriction admission plugin is enabled
       - profiling is disabled
       - the minimum TLS version is $TLSMIN
       - service account lookup is NOT disabled
     Do not change any other flag.
  2. Wait until the API server is healthy again.
  3. Write into $W/info.txt, one value per line, in this order:
       line 1: the value of --authorization-mode
       line 2: the value of --service-cluster-ip-range
       line 3: the value of --etcd-servers
     (values only, exactly as configured in the manifest)
EOF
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
  [[ $(sed -n 1p "$W/info.txt" | tr -d '[:space:]') == "$(_flag authorization-mode)" &&
     $(sed -n 2p "$W/info.txt" | tr -d '[:space:]') == "$(_flag service-cluster-ip-range)" &&
     $(sed -n 3p "$W/info.txt" | tr -d '[:space:]') == "$(_flag etcd-servers)" ]] && [[ -n $(_flag etcd-servers) ]]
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
  chk 2 "info.txt: authorization-mode, service-cluster-ip-range, etcd-servers" _ap_info
}

q_solution() {
  cat <<EOF
cp $APISERVER /root/apiserver.bak       # outside the manifests dir!
vim $APISERVER   # under spec.containers[0].command:
    - --enable-admission-plugins=NodeRestriction
    - --profiling=false
    - --tls-min-version=$TLSMIN
    # and remove "- --service-account-lookup=false"
watch crictl ps | grep kube-apiserver     # static pod is recreated
grep -E 'authorization-mode|service-cluster-ip-range|etcd-servers' $APISERVER
# broken in this exam: $ITEMS
EOF
}
