# shellcheck shell=bash
TITLE="Audit and fix the kubelet with kube-bench"
DOMAIN=CS
TOOLS=(kube-bench)
TOPICS=(kubelet kube-bench)
POINTS=9
PARAMS=(TAG FAULTS)
STUDY=("Kubelet authn/authz|https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/" "kube-bench|https://github.com/aquasecurity/kube-bench")
KCFG=/var/lib/kubelet/config.yaml

q_available() { command -v kube-bench >/dev/null && [[ -f $KCFG ]]; }

q_params() {
  local opts=(anon authz ro anon,authz anon,ro authz,ro anon,authz,ro)
  hex TAG 4; pick FAULTS "${opts[@]}"
}

q_setup() {
  mkdir -p "$W"; backup_file "$KCFG"
  [[ $FAULTS == *anon* ]] && sed -i '/^authentication:/,/^authorization:/{/anonymous:/,/enabled:/s/enabled: false/enabled: true/}' "$KCFG"
  [[ $FAULTS == *authz* ]] && sed -i 's/^\(  mode:\) Webhook/\1 AlwaysAllow/' "$KCFG"
  if [[ $FAULTS == *ro* ]]; then
    if grep -q '^readOnlyPort' "$KCFG"; then sed -i 's/^readOnlyPort:.*/readOnlyPort: 10255/' "$KCFG"; else echo 'readOnlyPort: 10255' >> "$KCFG"; fi
  fi
  systemctl restart kubelet
  sleep 5
}

q_task() {
  cat <<EOF
Node $(NODE_NAME): audit the kubelet against the CIS benchmark.

  1. Run kube-bench for the node target, ONLY for checks 4.2.1, 4.2.2 and 4.2.4
     (anonymous auth, authorization mode, read-only port), and save the output to
     $W/before.txt
  2. Fix every kubelet setting that fails, in $KCFG, and restart the kubelet.
     Required end state: anonymous auth disabled, authorization mode Webhook,
     read-only port disabled (0). Do not touch anything else in that file.
  3. Run the same three checks again and save the output to $W/after.txt
  4. The node must be Ready afterwards.
Not every setting is necessarily broken - the kube-bench output tells you.
EOF
}

_kc_before() { [[ -s $W/before.txt ]] && grep -q '4\.2\.1' "$W/before.txt" && grep -q '4\.2\.2' "$W/before.txt" && grep -q '4\.2\.4' "$W/before.txt" && ! grep -q '4\.2\.3' "$W/before.txt" &&
  [[ $(grep -c '^\[FAIL\]' "$W/before.txt") == "$(tr ',' '\n' <<< "$FAULTS" | wc -l)" ]]; }
_kc_after() { [[ -s $W/after.txt ]] && grep -q '4\.2\.1' "$W/after.txt" && grep -q '4\.2\.2' "$W/after.txt" && grep -q '4\.2\.4' "$W/after.txt" && ! grep -q '^\[FAIL\]' "$W/after.txt" && grep -q '^\[PASS\]' "$W/after.txt"; }
_kc_anon() { grep -A1 '^  anonymous:' "$KCFG" | grep -q 'enabled: false' && [[ $(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:10250/pods) == 401 ]]; }
_kc_authz() { grep -A1 '^authorization:' "$KCFG" | grep -q 'mode: Webhook'; }
_kc_ro() { ! grep -Eq '^readOnlyPort: *[1-9]' "$KCFG" && ! ss -ltn 2>/dev/null | grep -q ':10255 '; }
_kc_ready() {
  local b; b=$STATE/backup/$(echo "$KCFG" | tr / _)
  systemctl is-active --quiet kubelet && k get nodes --no-headers | awk '{print $2}' | grep -qx Ready &&
    diff <(grep -vE 'enabled:|mode:|readOnlyPort' "$KCFG") <(grep -vE 'enabled:|mode:|readOnlyPort' "$b") >/dev/null
}
q_check() {
  chk 2 "before.txt: only checks 4.2.1/4.2.2/4.2.4, exactly the broken ones ($FAULTS) as [FAIL]" _kc_before
  chk 2 "anonymous auth disabled (config and live: anonymous request gets 401)" _kc_anon
  chk 1 "authorization mode Webhook" _kc_authz
  chk 1 "read-only port disabled and not listening" _kc_ro
  chk 2 "after.txt: the three checks run again, no [FAIL]" _kc_after
  chk 1 "kubelet active, node Ready, rest of config untouched" _kc_ready
}

q_solution() {
  cat <<EOF
@@ _kc_before
kube-bench run --targets node --check 4.2.1,4.2.2,4.2.4 | tee $W/before.txt     # broken here: $FAULTS
@@ *
vim $KCFG
@@ _kc_anon
  authentication: {anonymous: {enabled: false}, webhook: {enabled: true}}
@@ _kc_authz
  authorization: {mode: Webhook}
@@ _kc_ro
  readOnlyPort: 0
@@ _kc_anon _kc_authz _kc_ro _kc_ready
systemctl restart kubelet
@@ _kc_after
kube-bench run --targets node --check 4.2.1,4.2.2,4.2.4 | tee $W/after.txt
@@ _kc_ready
kubectl get nodes
EOF
}
