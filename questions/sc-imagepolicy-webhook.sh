# shellcheck shell=bash
TITLE="Admission control: ImagePolicyWebhook against a remote image policy service"
DOMAIN=SC
TOOLS=(kubectl curl openssl)
TOPICS=(imagepolicy admission apiserver)
POINTS=10
PARAMS=(TAG NS PORT BADPORT REQ RULE DEF AT DT RB AREG FAULTS BADF)
HILITE=(ImagePolicyWebhook NodeRestriction kubeConfigFile allowTTL denyTTL retryBackoff defaultAllow admission_config.json kubeconfig.yml)
STUDY=("Admission controllers: ImagePolicyWebhook|https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/#imagepolicywebhook" "AdmissionConfiguration / ImagePolicyWebhook config API|https://kubernetes.io/docs/reference/config-api/apiserver-webhookadmission.v1/" "kube-apiserver flags (--enable-admission-plugins, --admission-control-config-file)|https://kubernetes.io/docs/reference/command-line-tools-reference/kube-apiserver/" "Static Pods (editing the manifest)|https://kubernetes.io/docs/tasks/configure-pod-container/static-pod/")
APISERVER=/etc/kubernetes/manifests/kube-apiserver.yaml
WHDIR=/etc/kubernetes/policywebhook
CFG=$WHDIR/admission_config.json
KC=$WHDIR/kubeconfig.yml

q_available() { command -v python3 >/dev/null && command -v openssl >/dev/null && command -v curl >/dev/null && { command -v systemd-run >/dev/null || command -v setsid >/dev/null; }; }

# REQ    = 3 of 5 extra requirements (enabling the plugin is always asked). What is NOT asked is already done in the initial state:
#          cfg (kubeConfigFile + TTLs + retryBackoff)  kube (the webhook kubeconfig is broken)  mount (policywebhook dir mounted into the pod)
#          dallow (defaultAllow value)  evid (denial message saved to denied.txt)
# RULE   = latest (deny :latest / untagged)  reg (additionally deny registries outside AREG)
# FAULTS = planted faults in kubeconfig.yml when REQ has kube: port (wrong port, BADPORT)  path (a cert path is wrong, BADF = ca|client)  http (http:// instead of https://)
q_params() {
  hex TAG 4; pick NS shop mail web; NS=$NS-$TAG
  rint PORT 18000 18899; BADPORT=$((PORT + 1))
  pickset REQ 3 cfg kube mount dallow evid
  pick RULE latest reg; pick DEF true false
  pick AT 60 90 120 150 180 240; pick DT 10 20 30 45; pick RB 200 250 300 400 600
  pick AREG "docker.io registry.k8s.io" "docker.io quay.io" "docker.io ghcr.io"
  if has REQ kube; then rint NFLT 1 3; pickset FAULTS "$NFLT" port path http; else FAULTS=none; fi
  pick BADF ca client
}

q_setup() {
  mkdir -p "$W/webhook" "$WHDIR"; backup_file "$APISERVER"
  local d=$WHDIR w=$W/webhook
  # ---- certificates: a private CA, a server cert for 127.0.0.1 and a client cert for the API server
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$w/ca.key" -out "$d/ca.crt" -subj "/CN=imgpolicy-ca-$TAG" -days 30 >/dev/null 2>&1
  printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\n' > "$w/san.cnf"
  openssl req -newkey rsa:2048 -nodes -keyout "$d/server.key" -out "$w/server.csr" -subj "/CN=imagepolicy-$TAG" >/dev/null 2>&1
  openssl x509 -req -in "$w/server.csr" -CA "$d/ca.crt" -CAkey "$w/ca.key" -CAcreateserial -out "$d/server.crt" -days 30 -extfile "$w/san.cnf" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes -keyout "$d/client.key" -out "$w/client.csr" -subj "/CN=kube-apiserver" >/dev/null 2>&1
  openssl x509 -req -in "$w/client.csr" -CA "$d/ca.crt" -CAkey "$w/ca.key" -CAcreateserial -out "$d/client.crt" -days 30 >/dev/null 2>&1
  # ---- the webhook kubeconfig (with the planted faults)
  local srv="https://127.0.0.1:$PORT/image_policy" ca="$d/ca.crt" cc="$d/client.crt"
  has FAULTS port && srv="https://127.0.0.1:$BADPORT/image_policy"
  has FAULTS http && srv=${srv/https:/http:}
  if has FAULTS path; then [[ $BADF == ca ]] && ca="$d/ca.pem" || cc="$d/apiserver-client.crt"; fi
  cat > "$KC" <<EOF
apiVersion: v1
kind: Config
clusters:
- name: imagepolicy-$TAG
  cluster:
    certificate-authority: $ca
    server: $srv
users:
- name: kube-apiserver
  user:
    client-certificate: $cc
    client-key: $d/client.key
current-context: webhook
contexts:
- context:
    cluster: imagepolicy-$TAG
    user: kube-apiserver
  name: webhook
EOF
  # ---- the admission configuration skeleton: only what is asked is left wrong
  local kcf='<path-to-kubeconfig-file>' da=true
  has REQ cfg || kcf=$KC
  if has REQ dallow; then [[ $DEF == true ]] && da=false; fi
  cat > "$CFG" <<EOF
{
  "apiVersion": "apiserver.config.k8s.io/v1",
  "kind": "AdmissionConfiguration",
  "plugins": [
    {
      "name": "ImagePolicyWebhook",
      "configuration": {
        "imagePolicy": {
          "kubeConfigFile": "$kcf",
          "allowTTL": 50,
          "denyTTL": 50,
          "retryBackoff": 500,
          "defaultAllow": $da
        }
      }
    }
  ]
}
EOF
  # ---- the fake image policy service (HTTPS, stdlib only). It only polices namespace $NS (everything else is admitted) so other questions and the control plane stay unaffected.
  cat > "$w/server.py" <<'PY'
import json, ssl, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

port, cert, key, tag, mode, regs, scope = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6].split(","), sys.argv[7]

def registry(img):
    first = img.split("/")[0]
    if "/" in img and ("." in first or ":" in first or first == "localhost"):
        return first
    return "docker.io"

def tag_of(img):
    if "@" in img:
        return "digest"
    last = img.rsplit("/", 1)[-1]
    return last.split(":", 1)[1] if ":" in last else ""

def verdict(ns, images):
    if ns != scope:   # only the exam namespace is policed: the control plane and the other questions are never affected
        return True, ""
    for img in images:
        if tag_of(img) in ("", "latest"):
            return False, "IMGPOL-%s: image %s rejected - the tag latest (or no tag) is not allowed" % (tag, img)
        if mode == "reg" and registry(img) not in regs:
            return False, "IMGPOL-%s: image %s rejected - registry %s is not allowed" % (tag, img, registry(img))
    return True, ""

class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, {"status": "ok"}) if self.path == "/healthz" else self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path.split("?")[0] != "/image_policy":
            return self._send(404, {"error": "not found"})
        try:
            req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        except ValueError:
            return self._send(400, {"error": "bad json"})
        spec = req.get("spec", {})
        ok, reason = verdict(spec.get("namespace", ""), [c.get("image", "") for c in spec.get("containers", [])])
        status = {"allowed": ok}
        if not ok:
            status["reason"] = reason
        self._send(200, {"apiVersion": req.get("apiVersion", "imagepolicy.k8s.io/v1alpha1"), "kind": "ImageReview", "spec": spec, "status": status})

    def log_message(self, fmt, *a):
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % a))

srv = ThreadingHTTPServer(("127.0.0.1", port), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PY
  local py mode=latest; py=$(command -v python3); [[ $RULE == reg ]] && mode=reg
  local sargs=("$py" "$w/server.py" "$PORT" "$d/server.crt" "$d/server.key" "$TAG" "$mode" "${AREG// /,}" "$NS")
  if command -v systemd-run >/dev/null 2>&1 && systemd-run --quiet --collect --unit "cks-imgpolicy-$TAG" "${sargs[@]}" >/dev/null 2>&1; then :
  elif command -v setsid >/dev/null 2>&1; then setsid nohup "${sargs[@]}" > "$w/server.log" 2>&1 < /dev/null & echo $! > "$w/pid"
  else nohup "${sargs[@]}" > "$w/server.log" 2>&1 < /dev/null & echo $! > "$w/pid"
  fi
  local i; for ((i = 0; i < 40; i++)); do curl -sk --fail --max-time 2 -o /dev/null "https://127.0.0.1:$PORT/healthz" && break; sleep 0.5; done
  k create ns "$NS"
  # a requirement that is not asked is already done: mount the directory so the API server could read it
  if ! has REQ mount; then
    sed -i -e "/^    volumeMounts:\$/a\\    - mountPath: $WHDIR" -e "/^    volumeMounts:\$/a\\      name: policywebhook" -e "/^    volumeMounts:\$/a\\      readOnly: true" \
      -e "/^  volumes:\$/a\\  - hostPath:" -e "/^  volumes:\$/a\\      path: $WHDIR" -e "/^  volumes:\$/a\\      type: DirectoryOrCreate" -e "/^  volumes:\$/a\\    name: policywebhook" "$APISERVER"
    wait_apiserver 25
  fi
  return 0
}

q_cleanup() {
  systemctl stop "cks-imgpolicy-$TAG" >/dev/null 2>&1
  [[ -s $W/webhook/pid ]] && kill "$(cat "$W/webhook/pid")" >/dev/null 2>&1
  pkill -f "$W/webhook/server.py" >/dev/null 2>&1
  rm -rf "$WHDIR"; default_cleanup
}

q_task() {
  local n=1 rule extra=""
  if [[ $RULE == latest ]]; then rule="rejects every Pod in namespace $NS that uses an image with the tag latest or with no tag at all"
  else rule="rejects every Pod in namespace $NS that uses an image with the tag latest (or no tag), or an image from a registry other than ${AREG// /, } (an image name without a registry host means docker.io)"; fi
  rule+="; Pods in all other namespaces are always admitted"
  has REQ cfg && { n=$((n + 1)); extra+="  $n. In $CFG the plugin configuration must use $KC as kubeConfigFile,
     allowTTL $AT, denyTTL $DT and retryBackoff $RB (allowTTL/denyTTL in seconds, retryBackoff in milliseconds)."$'\n'; }
  has REQ dallow && {
    n=$((n + 1))
    if [[ $DEF == true ]]; then extra+="  $n. If the API server cannot get an answer from the policy service, Pods must still be admitted (fail open)."$'\n'
    else extra+="  $n. If the API server cannot get an answer from the policy service, Pods must be rejected (fail closed)."$'\n'; fi; }
  has REQ kube && { n=$((n + 1)); extra+="  $n. The webhook client configuration $KC must lead the API server to the service above
     over HTTPS, verifying the service certificate with the CA in $WHDIR."$'\n'; }
  has REQ mount && { n=$((n + 1)); extra+="  $n. The directory $WHDIR must be available inside the kube-apiserver pod."$'\n'; }
  has REQ evid && { n=$((n + 1)); extra+="  $n. When everything works, create a Pod with the image nginx:latest in namespace $NS (kubectl run) and
     write the error message the API server returns to $W/denied.txt."$'\n'; }
  cat <<EOF
An image policy service runs on this node: https://127.0.0.1:$PORT/image_policy (a private CA signed
its certificate). It answers ImageReview requests and $rule.
Everything needed to wire it up is in $WHDIR (admission_config.json, kubeconfig.yml, certificates).
Use curl and openssl to test the service and inspect its certificates.

Configure the kube-apiserver (static pod manifest $APISERVER) so that it asks this service
before it creates Pods, using the ImagePolicyWebhook admission plugin:

  1. Enable the ImagePolicyWebhook admission plugin (NodeRestriction must stay enabled) and make the API server
     load $CFG as its admission control configuration.
$extra
Wait until the API server is healthy again.
EOF
}

# ---- helpers ----
_ip_val() {   # value of KEY inside imagePolicy of the admission config (JSON; plain YAML as fallback)
  local v; v=$(jq -r --arg k "$1" '[.plugins[]? | select(.name == "ImagePolicyWebhook") | .configuration.imagePolicy[$k]][0] | if . == null then "" else tostring end' < "$CFG" 2>/dev/null | tr -d '\r')
  [[ -n $v ]] || v=$(grep -E "^[[:space:]]*\"?$1\"?:" "$CFG" 2>/dev/null | head -1 | sed 's/^[^:]*:[[:space:]]*//; s/[",]//g; s/[[:space:]]*$//' | tr -d '\r')
  printf '%s' "$v"
}
_kc_val() { grep -oE "(^|[^a-zA-Z-])$1: *[^ ,}]+" "$KC" 2>/dev/null | head -1 | sed 's/^[^:]*: *//' | tr -d "\"'\r"; }
_ip_review() { printf '{"apiVersion":"imagepolicy.k8s.io/v1alpha1","kind":"ImageReview","spec":{"containers":[{"image":"%s"}],"namespace":"%s"}}' "$1" "$NS"; }

_ip_plugin() { grep -E -- '^[[:space:]]*- --enable-admission-plugins=' "$APISERVER" | grep ImagePolicyWebhook | grep -q NodeRestriction; }
_ip_cfgflag() { grep -Eq -- "^[[:space:]]*- --admission-control-config-file=$CFG[[:space:]]*\$" "$APISERVER" && grep -q ImagePolicyWebhook "$CFG"; }
_ip_mount() { grep -Eq "^[[:space:]]*- mountPath: *[\"']?$WHDIR/?[\"']?[[:space:]]*\$" "$APISERVER" && grep -Eq "^[[:space:]]*path: *[\"']?$WHDIR/?[\"']?[[:space:]]*\$" "$APISERVER"; }
_ip_kcf() { [[ $(_ip_val kubeConfigFile) == "$KC" ]]; }
_ip_ttl() { [[ $(_ip_val allowTTL) == "$AT" && $(_ip_val denyTTL) == "$DT" && $(_ip_val retryBackoff) == "$RB" ]]; }
_ip_def() { [[ $(_ip_val defaultAllow) == "$DEF" ]]; }
_ip_kfiles() {   # the certificate files the kubeconfig names exist, the CA really is the CA of the service, TLS is verified
  local ca cc ck; ca=$(_kc_val certificate-authority); cc=$(_kc_val client-certificate); ck=$(_kc_val client-key)
  if [[ -z $ca ]]; then grep -q 'certificate-authority-data:' "$KC" || return 1
  else [[ -s $ca ]] && openssl verify -CAfile "$ca" "$WHDIR/server.crt" 2>/dev/null | grep -q ': OK' || return 1; fi
  [[ -z $cc || -s $cc ]] && [[ -z $ck || -s $ck ]] || return 1
  ! grep -q 'insecure-skip-tls-verify: *true' "$KC"
}
_ip_klive() {     # the server URL in the kubeconfig really is the running service (https, right port and path)
  local u; u=$(_kc_val server)
  [[ $u == https://* ]] || return 1
  curl -sk --max-time 8 -X POST -H 'Content-Type: application/json' -d "$(_ip_review nginx:latest)" "$u" | jq -e ".status.allowed == false and (.status.reason | contains(\"IMGPOL-$TAG\"))"
}
_ip_kube() { _ip_kfiles && _ip_klive; }
_ip_healthy() { _ip_plugin && _ip_cfgflag && api_ready; }
_ip_dry() { k -n "$NS" run "$1" --image="$2" --dry-run=server 2>&1; }   # server-side dry run: admission runs, nothing is stored
_ip_deny() {      # refused, and the refusal carries the webhook's own reason (not a connection error or a blanket default)
  _ip_plugin || return 1; local o; o=$(_ip_dry "chk-$TAG" nginx:latest) && return 1
  grep -q "IMGPOL-$TAG" <<< "$o"
}
_ip_deny_reg() { _ip_plugin || return 1; local o; o=$(_ip_dry "chk-reg-$TAG" "untrusted-registry.example.com/app:1.0") && return 1; grep -q "IMGPOL-$TAG" <<< "$o"; }
_ip_allow() { _ip_plugin && _ip_cfgflag && _ip_dry "chk-ok-$TAG" nginx:1.25.3 >/dev/null; }
_ip_evid() { [[ -s $W/denied.txt ]] && grep -q "IMGPOL-$TAG" "$W/denied.txt" && grep -qi 'nginx:latest' "$W/denied.txt"; }

q_check() {
  wait_for 120 api_ready
  chk 2 "ImagePolicyWebhook enabled in --enable-admission-plugins, NodeRestriction kept" _ip_plugin
  chk 1 "--admission-control-config-file=$CFG (file names the ImagePolicyWebhook plugin)" _ip_cfgflag
  has REQ cfg && chk 1 "kubeConfigFile is $KC" _ip_kcf
  has REQ cfg && chk 1 "allowTTL $AT, denyTTL $DT, retryBackoff $RB" _ip_ttl
  has REQ dallow && chk 1 "defaultAllow is $DEF" _ip_def
  has REQ kube && chk 3 "kubeconfig.yml works: right URL (https, port, path), existing certificate files, CA verifies the service" _ip_kube
  has REQ mount && chk 1 "$WHDIR mounted into the kube-apiserver pod (volume + volumeMount)" _ip_mount
  chk 1 "API server healthy with the plugin active" _ip_healthy
  chk 2 "Pod with nginx:latest is refused with the policy service's reason (server-side dry run)" _ip_deny
  [[ $RULE == reg ]] && chk 1 "Pod from a registry that is not allowed is refused" _ip_deny_reg
  chk 1 "Pod with nginx:1.25.3 is still accepted" _ip_allow
  has REQ evid && chk 1 "denied.txt holds the API server's denial message" _ip_evid
  return 0
}

q_solution() {
  cat <<EOF
@@ *
ls $WHDIR; cat $CFG $KC           # read what is there first
@@ _ip_kube
vim $KC            # server: https://127.0.0.1:$PORT/image_policy ; certificate-authority / client-certificate must point at files that exist in $WHDIR
curl -sk -X POST https://127.0.0.1:$PORT/image_policy -d '{"spec":{"containers":[{"image":"nginx:latest"}]}}'   # the service answers
@@ _ip_kcf _ip_ttl _ip_def
vim $CFG           # imagePolicy: kubeConfigFile: $KC , allowTTL: $AT , denyTTL: $DT , retryBackoff: $RB , defaultAllow: $DEF
@@ _ip_mount
vim $APISERVER     # volumeMounts: - {mountPath: $WHDIR, name: policywebhook, readOnly: true}
#                  # volumes:      - {name: policywebhook, hostPath: {path: $WHDIR, type: DirectoryOrCreate}}
@@ _ip_plugin _ip_cfgflag
vim $APISERVER     # command: --enable-admission-plugins=NodeRestriction,ImagePolicyWebhook   (append, keep NodeRestriction)
#                  #          --admission-control-config-file=$CFG
@@ _ip_healthy _ip_deny _ip_deny_reg _ip_allow
watch crictl ps -a | grep kube-apiserver         # if the API server does not come back:
crictl logs \$(crictl ps -a --name kube-apiserver -q | head -1)     # shows the admission/kubeconfig error; fix and wait
kubectl -n $NS run test --image=nginx:latest --dry-run=server      # must be Forbidden with IMGPOL-$TAG in the message
@@ _ip_evid
kubectl -n $NS run test --image=nginx:latest 2> $W/denied.txt
@@ *
# this run: extra requirements $REQ ; rule $RULE ; defaultAllow $DEF ; planted faults in kubeconfig.yml: $FAULTS
# the plugin only starts if the config file is readable inside the pod (mount) and kubeconfig.yml loads (cert paths), so the order is: mount, files, flags.
EOF
}
