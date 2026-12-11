# shellcheck shell=bash
TITLE="Audit logging with a webhook backend: remote receiver, policy and delivery settings"
DOMAIN=MLR
TOOLS=(kubectl curl jq)
TOPICS=(audit apiserver)
POINTS=12
EXCL=audit
PARAMS=(TAG NS PORT BADPORT LOG REQ MODE WAIT BO NOISY ACT FAULTS)
HILITE=(RequestResponse Metadata RequestReceived ResponseComplete healthz livez readyz audit-policy.yaml kubeconfig.yaml ca.crt)
STUDY=("Auditing (policy, levels, stages, webhook backend)|https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/" "Audit policy and Event API reference|https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/" "kube-apiserver flags (--audit-webhook-*)|https://kubernetes.io/docs/reference/command-line-tools-reference/kube-apiserver/" "Static Pods (editing the manifest)|https://kubernetes.io/docs/tasks/configure-pod-container/static-pod/")
APISERVER=/etc/kubernetes/manifests/kube-apiserver.yaml
AUD=/etc/kubernetes/auditwebhook
POLICY=$AUD/audit-policy.yaml
KC=$AUD/kubeconfig.yaml

q_available() { command -v python3 >/dev/null && command -v openssl >/dev/null && command -v curl >/dev/null && command -v jq >/dev/null && { command -v systemd-run >/dev/null || command -v setsid >/dev/null; }; }

# REQ    = 4 of 7 extra requirements (the wiring - flags, mount, working kubeconfig, a valid v1 policy, Metadata for everything else - is always asked)
#          sec (secrets in $NS at RequestResponse, other namespaces stay Metadata)  stage (omit RequestReceived)  noisy (get/list/watch on $NOISY not logged)
#          health (no /healthz /livez /readyz)  mode (--audit-webhook-mode $MODE)  tune (initial backoff $BO s, batch max wait $WAIT s - the wait only in batch mode)  evid (event of a created $ACT saved to event.json)
# FAULTS = 1-2 planted faults in kubeconfig.yaml: port (wrong port)  cert (CA path does not exist)  http (http:// instead of https://)  uri (wrong URL path). The draft policy is always wrong too
#          (old audit.k8s.io/v1beta1 apiVersion, catch-all Metadata rule first, secrets at RequestResponse in every namespace).
q_params() {
  hex TAG 4; pick NS shop mail web; NS=$NS-$TAG
  rint PORT 19000 19899; BADPORT=$((PORT + 1)); LOG=/var/log/cks-audit-recv-$TAG.jsonl
  pickset REQ 4 sec stage noisy health mode tune evid
  pick MODE batch blocking; pick WAIT 5 10 15 20; pick BO 2 3 5 8
  pick NOISY configmaps services serviceaccounts; pick ACT secret configmap
  rint NFLT 1 2; pickset FAULTS "$NFLT" port cert http uri
}

q_setup() {
  mkdir -p "$W/recv" "$AUD"; backup_file "$APISERVER"
  local d=$AUD w=$W/recv
  # ---- certificates: a private CA and a server certificate for 127.0.0.1 (the receiver's key stays outside $AUD)
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$w/ca.key" -out "$d/ca.crt" -subj "/CN=audit-recv-ca-$TAG" -days 30 >/dev/null 2>&1
  printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\n' > "$w/san.cnf"
  openssl req -newkey rsa:2048 -nodes -keyout "$w/server.key" -out "$w/server.csr" -subj "/CN=audit-recv-$TAG" >/dev/null 2>&1
  openssl x509 -req -in "$w/server.csr" -CA "$d/ca.crt" -CAkey "$w/ca.key" -CAcreateserial -out "$w/server.crt" -days 30 -extfile "$w/san.cnf" >/dev/null 2>&1
  # ---- the webhook kubeconfig (with the planted faults)
  local srv="https://127.0.0.1:$PORT/audit" ca="$d/ca.crt"
  has FAULTS port && srv="https://127.0.0.1:$BADPORT/audit"
  has FAULTS uri && srv=${srv%/audit}/audit-events
  has FAULTS http && srv=${srv/https:/http:}
  has FAULTS cert && ca="$d/ca.pem"
  cat > "$KC" <<EOF
apiVersion: v1
kind: Config
clusters:
- name: audit-receiver
  cluster:
    certificate-authority: $ca
    server: $srv
users:
- name: kube-apiserver
  user:
    token: audit-token-$TAG
current-context: webhook
contexts:
- context:
    cluster: audit-receiver
    user: kube-apiserver
  name: webhook
EOF
  # ---- the policy draft: copied from an old blog post and never reviewed
  cat > "$POLICY" <<'EOF'
# audit policy draft (copied from an old blog post, not reviewed)
apiVersion: audit.k8s.io/v1beta1
kind: Policy
rules:
# log everything at metadata level
- level: Metadata
# secrets are important, log them completely
- level: RequestResponse
  resources:
  - group: ""
    resources: ["secrets"]
EOF
  # ---- the fake receiver: HTTPS POST /audit with an audit.k8s.io/v1 EventList -> every event is appended to the log as one JSON line, answer 200
  cat > "$w/server.py" <<'PY'
import json, ssl, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

port, cert, key, logf, tag = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
lock = threading.Lock()

class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] in ("/audit", "/healthz"):
            self._send(200, {"receiver": "cks-audit-recv-" + tag, "status": "ok"})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path.split("?")[0] != "/audit":
            return self._send(404, {"error": "not found"})
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        except ValueError:
            return self._send(400, {"error": "bad json"})
        items = body.get("items") if isinstance(body, dict) else None
        if isinstance(body, dict) and body.get("kind") == "Event":
            items = [body]
        if not isinstance(items, list):
            return self._send(400, {"error": "expected an audit.k8s.io/v1 EventList"})
        lines = "".join(json.dumps(i, separators=(",", ":")) + "\n" for i in items if isinstance(i, dict))
        with lock:
            with open(logf, "a") as f:
                f.write(lines)
            with open(logf + ".batches", "a") as f:
                f.write("%d %d\n" % (time.time(), len(items)))
        self._send(200, {"status": "ok", "received": len(items)})

    def log_message(self, fmt, *a):
        sys.stderr.write("%s %s\n" % (self.address_string(), fmt % a))

srv = ThreadingHTTPServer(("127.0.0.1", port), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PY
  : > "$LOG"; chmod 644 "$LOG"
  local py; py=$(command -v python3)
  local sargs=("$py" "$w/server.py" "$PORT" "$w/server.crt" "$w/server.key" "$LOG" "$TAG")
  if command -v systemd-run >/dev/null 2>&1 && systemd-run --quiet --collect --unit "cks-auditrecv-$TAG" "${sargs[@]}" >/dev/null 2>&1; then :
  elif command -v setsid >/dev/null 2>&1; then setsid nohup "${sargs[@]}" > "$w/server.log" 2>&1 < /dev/null & echo $! > "$w/pid"
  else nohup "${sargs[@]}" > "$w/server.log" 2>&1 < /dev/null & echo $! > "$w/pid"
  fi
  local i; for ((i = 0; i < 40; i++)); do curl -sk --fail --max-time 2 "https://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && break; sleep 0.5; done
  k create ns "$NS"
  return 0
}

q_cleanup() {
  k delete ns "$NS" --wait=false >/dev/null 2>&1   # while the API server may still wait for the receiver (blocking mode)
  systemctl stop "cks-auditrecv-$TAG" >/dev/null 2>&1
  [[ -s $W/recv/pid ]] && kill "$(cat "$W/recv/pid")" >/dev/null 2>&1
  pkill -f "$W/recv/server.py" >/dev/null 2>&1
  rm -rf "$AUD"; rm -f "$LOG" "$LOG.batches"; default_cleanup
}

q_task() {
  local n=1 body="" pol="" i=0 cmd
  pol+="       - every request is logged at level Metadata unless one of the points below says otherwise"$'\n'
  has REQ sec && pol+="       - Secrets in namespace $NS: level RequestResponse. Secrets in every other namespace stay at Metadata (their content must not be logged there)"$'\n'
  has REQ noisy && pol+="       - requests with the verbs get, list and watch on $NOISY (any namespace, any user) are not logged at all; creating, updating and deleting them still is"$'\n'
  has REQ health && pol+="       - requests to the non-resource URLs /healthz, /livez and /readyz (and everything below them) are not logged"$'\n'
  has REQ stage && pol+="       - the RequestReceived stage is not logged for any request"$'\n'
  body+="  2. Rewrite the policy $POLICY so that (rules are evaluated top down, the first match wins; review the draft carefully):"$'\n'"$pol"
  n=2
  if has REQ mode || has REQ tune; then
    n=$((n + 1)); body+="  $n. Webhook delivery:"$'\n'
    if has REQ mode; then
      if [[ $MODE == batch ]]; then body+="       - the webhook backend works in $MODE mode (events are buffered and sent to the receiver in batches)"$'\n'
      else body+="       - the webhook backend works in $MODE mode (every API request waits until its event has been delivered)"$'\n'; fi
    fi
    if has REQ tune; then
      body+="       - after a failed delivery the first retry is delayed by $BO seconds (initial backoff)"$'\n'
      if ! { has REQ mode && [[ $MODE == blocking ]]; }; then body+="       - a batch is sent to the receiver after $WAIT seconds at the latest (batch max wait)"$'\n'; fi
    fi
  fi
  if has REQ evid; then
    if [[ $ACT == secret ]]; then cmd="kubectl -n $NS create secret generic probe-$TAG --from-literal=k=v"; else cmd="kubectl -n $NS create configmap probe-$TAG --from-literal=k=v"; fi
    n=$((n + 1)); body+="  $n. Once everything works run  $cmd"$'\n'"     and save the audit event the receiver stored for this successful create request (stage ResponseComplete) to $W/event.json."$'\n'
  fi
  cat <<EOF
A remote audit receiver runs on this node: https://127.0.0.1:$PORT/audit (its certificate was signed by the
private CA $AUD/ca.crt - test it with curl --cacert). It takes the API server's audit batches
(an audit.k8s.io/v1 EventList) and appends every event it receives as one JSON line to $LOG (read it with jq).
The directory $AUD holds the webhook client configuration (kubeconfig.yaml), the CA and an audit
policy draft (audit-policy.yaml) somebody wrote a while ago.

Configure the kube-apiserver (static pod manifest $APISERVER) to send its audit events to this receiver
with the webhook backend:

  1. Use $POLICY as the audit policy and $KC as the webhook configuration. Both files and the CA
     must be readable by the API server at exactly these paths, and the events must really reach the receiver over HTTPS.
$body
Wait until the API server is healthy again and events arrive at the receiver.
EOF
}

# ---- helpers ----
_aw_flag() { grep -E -- "^[[:space:]]*-[[:space:]]+[\"']?--$1=" "$APISERVER" 2>/dev/null | head -1 | sed 's/^[^=]*=//' | tr -d "\"'\r "; }
_aw_kv() { grep -oE "(^|[^a-zA-Z-])$1: *[^ ,}]+" "$KC" 2>/dev/null | head -1 | sed 's/^[^:]*: *//' | tr -d "\"'\r"; }
_aw_dur() { local v; v=$(_aw_flag "$1"); [[ $v == "${2}s" || $v == "${2}000ms" ]]; }
_aw_wait_asked() { ! { has REQ mode && [[ $MODE == blocking ]]; }; }

_aw_flags() { [[ $(_aw_flag audit-policy-file) == "$POLICY" && $(_aw_flag audit-webhook-config-file) == "$KC" ]]; }
_aw_mount() { grep -Eq "^[[:space:]]*-?[[:space:]]*mountPath: *[\"']?$AUD/?[\"']?[[:space:]]*\$" "$APISERVER" && grep -Eq "^[[:space:]]*path: *[\"']?$AUD/?[\"']?[[:space:]]*\$" "$APISERVER"; }
_aw_policy() { [[ -s $POLICY ]] && grep -Eq '^apiVersion: *audit.k8s.io/v1[[:space:]]*$' "$POLICY" && grep -Eq '^kind: *Policy' "$POLICY"; }
_aw_kube() {      # the kubeconfig points at the live receiver: https, right port and path, a CA file that exists and verifies the certificate
  local u ca; u=$(_aw_kv server); ca=$(_aw_kv certificate-authority)
  [[ $u == https://* ]] || return 1
  ! grep -q 'insecure-skip-tls-verify: *true' "$KC" || return 1
  if [[ -z $ca ]]; then
    ca=$(mktemp); grep -m1 'certificate-authority-data:' "$KC" | sed 's/^[^:]*: *//' | tr -d "\"'\r" | base64 -d > "$ca" 2>/dev/null
  fi
  [[ -s $ca ]] && curl -s --ssl-no-revoke --max-time 8 --cacert "$ca" "$u" | grep -q "cks-audit-recv-$TAG"
}
_aw_mode() {
  _aw_flags || return 1; local v; v=$(_aw_flag audit-webhook-mode)
  if [[ $MODE == batch ]]; then [[ -z $v || $v == batch ]]; else [[ $v == blocking ]]; fi
}
_aw_tune() { _aw_flags && _aw_dur audit-webhook-initial-backoff "$BO" && { ! _aw_wait_asked || _aw_dur audit-webhook-batch-max-wait "$WAIT"; }; }
_aw_healthy() { api_ready && _aw_flags; }

# receiver log helpers: events of requests made after the grading started
_aw_events() { [[ -n ${PS:-} && -n ${PST:-} && -s $LOG ]] || return 1; tail -n 300000 "$LOG" | jq -cR --arg m "$PST" 'fromjson? | select((.requestReceivedTimestamp // "") > $m)'; }
_aw_has() { _aw_events | jq -e "select($1)" >/dev/null; }
_aw_arrived() { _aw_has ".verb==\"create\" and .stage==\"ResponseComplete\" and .objectRef.resource==\"secrets\" and .objectRef.name==\"$PS\""; }
_aw_mk() { case $1 in configmaps) k -n "$NS" create configmap "$2" --from-literal=a=b;; serviceaccounts) k -n "$NS" create serviceaccount "$2";; services) k -n "$NS" create service clusterip "$2" --tcp=80:80;; esac; }
_aw_probe() {     # the grader's own requests; the last one is the marker that proves the receiver has everything before it
  local r=$RANDOM other=configmaps; [[ $NOISY == configmaps ]] && other=serviceaccounts
  PX=gp-xsec-$r; PN=gp-noisy-$r; PO=gp-other-$r; PS=gp-sec-$r
  PST=$(date -u -d '1 second' +%Y-%m-%dT%H:%M:%S); sleep 1
  k get --raw /healthz >/dev/null 2>&1; k get --raw /livez >/dev/null 2>&1; k get --raw /readyz >/dev/null 2>&1
  _aw_mk "$NOISY" "$PN" >/dev/null 2>&1; k -n "$NS" get "$NOISY" "$PN" >/dev/null 2>&1; k -n "$NS" get "$NOISY" >/dev/null 2>&1
  timeout 4 kubectl -n "$NS" get "$NOISY" "$PN" --watch >/dev/null 2>&1
  _aw_mk "$other" "$PO" >/dev/null 2>&1
  k -n default create secret generic "$PX" --from-literal=a=b >/dev/null 2>&1
  k -n "$NS" create secret generic "$PS" --from-literal=a=b >/dev/null 2>&1
  wait_for 60 _aw_arrived; [[ -n ${CKS_FAST:-} ]] || sleep 4
  k -n default delete secret "$PX" --wait=false >/dev/null 2>&1
}

_aw_arrive() { _aw_arrived; }
_aw_sec_ns() {    # secret in $NS: RequestResponse with bodies when asked, otherwise plain Metadata (never log secret content by accident)
  local l=Metadata; has REQ sec && l=RequestResponse
  _aw_has ".verb==\"create\" and .stage==\"ResponseComplete\" and .objectRef.resource==\"secrets\" and .objectRef.name==\"$PS\" and .level==\"$l\" and ((.requestObject != null) == (\"$l\" == \"RequestResponse\"))"
}
_aw_sec_other() { _aw_has ".verb==\"create\" and .stage==\"ResponseComplete\" and .objectRef.resource==\"secrets\" and .objectRef.name==\"$PX\" and .level==\"Metadata\" and .requestObject == null"; }
_aw_meta() { _aw_has ".verb==\"create\" and .stage==\"ResponseComplete\" and .objectRef.name==\"$PO\" and .level==\"Metadata\" and .requestObject == null"; }
_aw_stage() { _aw_arrived && ! _aw_has '.stage=="RequestReceived"'; }
_aw_noisy() { _aw_has ".verb==\"create\" and .stage==\"ResponseComplete\" and .objectRef.resource==\"$NOISY\" and .objectRef.name==\"$PN\"" && ! _aw_has "(.verb==\"get\" or .verb==\"list\" or .verb==\"watch\") and .objectRef.resource==\"$NOISY\""; }
_aw_health() { _aw_arrived && ! _aw_has '(.requestURI // "") | test("^/(healthz|livez|readyz)")'; }
_aw_evid() {      # event.json holds a real event of the successful create that the receiver got, at the level the policy dictates
  local f=$W/event.json l=Metadata r=configmaps ids id
  [[ $ACT == secret ]] && { r=secrets; has REQ sec && l=RequestResponse; }
  [[ -s $f && -s $LOG ]] || return 1
  ids=$(jq -r --arg n "probe-$TAG" --arg ns "$NS" --arg r "$r" --arg l "$l" '(if type == "array" then .[] else . end) | select(.verb == "create" and .stage == "ResponseComplete" and .objectRef.name == $n and .objectRef.namespace == $ns and .objectRef.resource == $r and .responseStatus.code == 201 and .level == $l and ((.requestObject != null) == ($l == "RequestResponse"))) | .auditID' < "$f" 2>/dev/null | tr -d '\r')
  [[ -n $ids ]] || return 1
  for id in $ids; do grep -a "\"auditID\":\"$id\"" "$LOG" | jq -e --arg n "probe-$TAG" 'select(.stage == "ResponseComplete" and .objectRef.name == $n)' >/dev/null || return 1; done
}

q_check() {
  wait_for 120 api_ready
  PS=""; PST=""
  api_ready && _aw_flags && _aw_probe
  chk 1 "--audit-policy-file=$POLICY and --audit-webhook-config-file=$KC" _aw_flags
  chk 1 "$AUD mounted into the kube-apiserver pod (volume + volumeMount)" _aw_mount
  chk 3 "kubeconfig.yaml leads to the live receiver: https, right port and path, an existing CA that verifies it" _aw_kube
  chk 1 "audit-policy.yaml is an audit.k8s.io/v1 Policy" _aw_policy
  chk 1 "API server healthy with the webhook backend configured" _aw_healthy
  chk 3 "audit events of new requests really arrive at the receiver" _aw_arrive
  chk 2 "secret create in $NS is logged at $(has REQ sec && echo RequestResponse || echo Metadata) ($(has REQ sec && echo with || echo without) request body)" _aw_sec_ns
  has REQ sec && chk 1 "secret create in another namespace stays at Metadata (no body)" _aw_sec_other
  chk 1 "everything else (a create in $NS) is logged at Metadata, no bodies" _aw_meta
  has REQ stage && chk 1 "no RequestReceived events arrive" _aw_stage
  has REQ noisy && chk 2 "get/list/watch on $NOISY are not logged, create still is" _aw_noisy
  has REQ health && chk 2 "no events for /healthz, /livez, /readyz" _aw_health
  has REQ mode && chk 1 "--audit-webhook-mode is $MODE" _aw_mode
  has REQ tune && chk 1 "--audit-webhook-initial-backoff=${BO}s$(_aw_wait_asked && echo " and --audit-webhook-batch-max-wait=${WAIT}s")" _aw_tune
  has REQ evid && chk 2 "event.json: the received ResponseComplete event of the create of probe-$TAG" _aw_evid
  return 0
}

q_solution() {
  local EVC="kubectl -n $NS create configmap probe-$TAG --from-literal=k=v"
  [[ $ACT == secret ]] && EVC="kubectl -n $NS create secret generic probe-$TAG --from-literal=k=v"
  cat <<EOF
@@ *
ls $AUD; cat $KC $POLICY            # read what is there first
@@ _aw_kube
curl --cacert $AUD/ca.crt https://127.0.0.1:$PORT/audit    # the receiver answers: this is the URL and CA the kubeconfig must use
vim $KC            # server: https://127.0.0.1:$PORT/audit (https, port, path)  and  certificate-authority: $AUD/ca.crt (a file that exists)
@@ _aw_policy _aw_sec_ns _aw_sec_other _aw_meta _aw_stage _aw_noisy _aw_health
vim $POLICY        # apiVersion: audit.k8s.io/v1 (v1beta1 is gone); the catch-all Metadata rule goes LAST, specific rules first:
#   apiVersion: audit.k8s.io/v1
#   kind: Policy
#   omitStages: ["RequestReceived"]                                         # only if asked (stage)
#   rules:
#   - level: None                                                           # only if asked (health)
#     nonResourceURLs: ["/healthz*", "/livez*", "/readyz*"]
#   - level: None                                                           # only if asked (noisy: $NOISY, group "" )
#     verbs: ["get", "list", "watch"]
#     resources: [{group: "", resources: ["$NOISY"]}]
#   - level: RequestResponse                                                # only if asked (sec): ONLY in $NS
#     namespaces: ["$NS"]
#     resources: [{group: "", resources: ["secrets"]}]
#   - level: Metadata                                                       # everything else, incl. secrets elsewhere
@@ _aw_flags _aw_mount _aw_healthy
vim $APISERVER     # command:  - --audit-policy-file=$POLICY
#                  #           - --audit-webhook-config-file=$KC
#                  # volumeMounts: - {name: auditwebhook, mountPath: $AUD, readOnly: true}
#                  # volumes:      - {name: auditwebhook, hostPath: {path: $AUD, type: Directory}}
@@ _aw_mode
vim $APISERVER     # - --audit-webhook-mode=$MODE        (only if asked; batch is the default, blocking = every request waits for its event)
@@ _aw_tune
vim $APISERVER     # - --audit-webhook-initial-backoff=${BO}s        (only if asked)
#                  # - --audit-webhook-batch-max-wait=${WAIT}s       (only if asked and the mode is batch: ignored in blocking mode)
@@ _aw_healthy _aw_arrive
watch crictl ps -a | grep kube-apiserver       # if the API server does not come back:
crictl logs \$(crictl ps -a --name kube-apiserver -q | head -1)     # shows the audit policy / webhook kubeconfig error
tail -f $LOG | jq -c '[.level, .stage, .verb, .objectRef.resource]'     # events arrive (batch mode: after the max wait)
@@ _aw_evid
$EVC
grep probe-$TAG $LOG | grep ResponseComplete > $W/event.json      # the line of the finished create (only if asked)
@@ *
# this run: extra requirements $REQ ; webhook mode $MODE ; backoff ${BO}s ; batch max wait ${WAIT}s ; noisy resource $NOISY ; evidence $ACT
# planted faults in kubeconfig.yaml: $FAULTS (port = wrong port, cert = CA path does not exist, http = http:// scheme, uri = wrong URL path)
# plus in the draft policy: old v1beta1 apiVersion, catch-all Metadata rule first (it shadows everything below), secrets at RequestResponse in every namespace.
# order of work: kubeconfig and policy first (a missing CA file or a v1beta1 policy makes the API server crash), then the manifest.
EOF
}
