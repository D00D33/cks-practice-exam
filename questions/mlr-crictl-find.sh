# shellcheck shell=bash
TITLE="Find a container on the node with crictl: ID, host PID, sandbox and more"
DOMAIN=MLR
TOOLS=(crictl jq)
TOPICS=(crictl runtime)
POINTS=9
PARAMS=(TAG NS NS2 POD CN SC TC TSLP DECOY REQ)
STUDY=("Debugging Kubernetes nodes with crictl|https://kubernetes.io/docs/tasks/debug/debug-cluster/crictl/" "crictl: container runtime CLI|https://github.com/kubernetes-sigs/cri-tools/blob/master/docs/crictl.md" "Container Runtime Interface (CRI)|https://kubernetes.io/docs/concepts/architecture/cri/" "jq manual|https://jqlang.github.io/jq/manual/")

# DECOY: copy = a second pod "<POD>-copy" in the same namespace | ns = a pod with the SAME name in another namespace
# TC   : which container (CN or SC) is the target; REQ: 3 of 5 outputs (cid pid sb img log)
q_available() { command -v crictl >/dev/null && crictl ps >/dev/null 2>&1; }

q_params() {
  hex TAG 4; pick NS infra batch media; NS=$NS-$TAG; NS2=$NS-alt; pick POD encoder uploader indexer; pick CN worker agent main; SC=helper
  pick DECOY copy ns; pick TC "$CN" "$SC"; TSLP=86401; [[ $TC == "$CN" ]] && TSLP=86400
  pickset REQ 3 cid pid sb img log
}

q_setup() {
  mkdir -p "$W"; k create ns "$NS"
  local pairs=("$NS:$POD" "$NS:$POD-copy") pr
  [[ $DECOY == ns ]] && { k create ns "$NS2"; pairs=("$NS:$POD" "$NS2:$POD"); }
  for pr in "${pairs[@]}"; do cat <<EOF | k apply -f -
apiVersion: v1
kind: Pod
metadata: {name: ${pr#*:}, namespace: ${pr%%:*}}
spec:
  nodeName: $(NODE_NAME)
  containers:
  - {name: $CN, image: "busybox:1.36", command: ["sleep","86400"]}
  - {name: $SC, image: "busybox:1.36", command: ["sleep","86401"]}
EOF
  done
}
q_cleanup() { [[ $DECOY == ns ]] && k delete ns "$NS2" --wait=false >/dev/null 2>&1; default_cleanup; }

q_task() {
  cat <<EOF
Pretend the Kubernetes API is not available: work on THIS node with crictl (no kubectl).
EOF
  if [[ $DECOY == copy ]]; then
    echo "In namespace $NS two pods run, \"$POD\" and \"$POD-copy\", both with containers named \"$CN\" and \"$SC\"."
    echo "Find the container \"$TC\" of pod \"$POD\" (not the copy!) and write"
  else
    echo "Pods named \"$POD\" run in two namespaces, $NS and $NS2, both with containers named \"$CN\" and \"$SC\"."
    echo "Find the container \"$TC\" of pod \"$POD\" in namespace $NS (not the one in $NS2!) and write"
  fi
  echo
  has REQ cid && echo "  $W/cid.txt      its full container ID (64 hex characters)"
  has REQ pid && echo "  $W/pid.txt      the PID of the container's main process as seen on the node"
  has REQ sb && echo "  $W/sandbox.txt  the ID of the pod sandbox of pod $POD (full or at least 12 characters)"
  has REQ img && echo "  $W/image.txt    the sha256 digest of the container's image as crictl inspect reports it (64 hex characters, prefix optional)"
  has REQ log && echo "  $W/log.txt      the path of the container's log file on the node (the JSON from crictl inspect can be read with jq)"
  return 0
}

_sandbox() { crictl pods --name "^$POD\$" --namespace "$NS" -q 2>/dev/null | head -1; }
_cid() { crictl ps --name "^$TC\$" --label "io.kubernetes.pod.name=$POD" --label "io.kubernetes.pod.namespace=$NS" -q 2>/dev/null | head -1; }
_rd() { tr -d '[:space:]' < "$W/$1" 2>/dev/null; }
_c_cid() { local c; c=$(_cid); [[ -n $c && $(_rd cid.txt) == "$c" ]]; }
_c_pid() { local c p; c=$(_cid); [[ -n $c ]] || return 1; p=$(_rd pid.txt); [[ $p =~ ^[0-9]+$ ]] && grep -q "$c" "/proc/$p/cgroup" 2>/dev/null && tr '\0' ' ' < "/proc/$p/cmdline" | grep -q "sleep $TSLP"; }
_c_sb() { local s v; s=$(_sandbox); v=$(_rd sandbox.txt); [[ -n $s && ${#v} -ge 12 && $s == "$v"* ]]; }
_c_img() { local c v; c=$(_cid); [[ -n $c ]] || return 1; v=$(_rd image.txt | tr 'A-F' 'a-f'); v=${v##*sha256:}; [[ $v =~ ^[0-9a-f]{64}$ ]] && crictl inspect "$c" 2>/dev/null | grep -q "$v"; }
_c_log() { local c e; c=$(_cid); [[ -n $c ]] || return 1; e=$(crictl inspect "$c" 2>/dev/null | jq -r '.status.logPath // empty'); [[ -n $e && $(_rd log.txt) == "$e" ]]; }
q_check() {
  has REQ cid && chk 3 "cid.txt = full ID of $TC in pod $POD ($NS)" _c_cid
  has REQ pid && chk 3 "pid.txt = host PID of that container's process" _c_pid
  has REQ sb && chk 3 "sandbox.txt = sandbox ID of pod $POD in $NS" _c_sb
  has REQ img && chk 3 "image.txt = image digest of that container" _c_img
  has REQ log && chk 3 "log.txt = log file path of that container" _c_log
  return 0
}

q_solution() {
  cat <<EOF
# this run: target container $TC, decoy=$DECOY, outputs: $REQ
@@ _c_sb _c_cid
crictl pods --name $POD --namespace $NS                       # POD ID  (a name search is a regex/prefix match: $POD-copy or the other namespace also show up)
@@ _c_cid
crictl ps --pod <POD ID> --name $TC                           # CONTAINER ID (truncated) -> add -q for the full ID
@@ _c_cid _c_pid _c_img _c_log
crictl ps --name '^$TC\$' --label io.kubernetes.pod.name=$POD --label io.kubernetes.pod.namespace=$NS -q > $W/cid.txt
@@ _c_pid
crictl inspect \$(cat $W/cid.txt) | jq .info.pid > $W/pid.txt
cat /proc/\$(cat $W/pid.txt)/cgroup | head -2               # contains the container ID
@@ _c_sb
crictl pods --name '^$POD\$' --namespace $NS -q > $W/sandbox.txt
@@ _c_img
crictl inspect \$(cat $W/cid.txt) | jq -r '.status.imageRef'   # ...@sha256:<digest> -> keep the digest -> $W/image.txt
@@ _c_log
crictl inspect \$(cat $W/cid.txt) | jq -r '.status.logPath' > $W/log.txt
EOF
}
