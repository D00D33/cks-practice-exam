# shellcheck shell=bash
TITLE="Find a container on the node with crictl: container ID, host PID and sandbox"
DOMAIN=MLR
POINTS=9
PARAMS=(TAG NS POD CN SC)
STUDY=("Debugging Kubernetes nodes with crictl|https://kubernetes.io/docs/tasks/debug/debug-cluster/crictl/" "crictl: container runtime CLI|https://github.com/kubernetes-sigs/cri-tools/blob/master/docs/crictl.md" "Container Runtime Interface (CRI)|https://kubernetes.io/docs/concepts/architecture/cri/")

q_available() { command -v crictl >/dev/null && crictl ps >/dev/null 2>&1; }

q_params() { hex TAG 4; pick NS infra batch media; NS=$NS-$TAG; pick POD encoder uploader indexer; pick CN worker agent main; SC=helper; }

q_setup() {
  mkdir -p "$W"; k create ns "$NS"
  local p; for p in "$POD" "$POD-copy"; do cat <<EOF | k apply -f -
apiVersion: v1
kind: Pod
metadata: {name: $p, namespace: $NS}
spec:
  nodeName: $(NODE_NAME)
  containers:
  - {name: $CN, image: "busybox:1.36", command: ["sleep","86400"]}
  - {name: $SC, image: "busybox:1.36", command: ["sleep","86401"]}
EOF
  done
}

q_task() {
  cat <<EOF
Pretend the Kubernetes API is not available: work on THIS node with crictl (no kubectl).
In namespace $NS two pods run, "$POD" and "$POD-copy", both with containers named "$CN" and "$SC".
Find the container "$CN" of pod "$POD" (not the copy!) and write

  $W/cid.txt      its full container ID (64 hex characters)
  $W/pid.txt      the PID of the container's main process as seen on the node
  $W/sandbox.txt  the ID of the pod sandbox of pod $POD (full or at least 12 characters)
EOF
}

_sandbox() { crictl pods --name "^$POD\$" --namespace "$NS" -q 2>/dev/null | head -1; }
_cid() { crictl ps --name "^$CN\$" --label "io.kubernetes.pod.name=$POD" --label "io.kubernetes.pod.namespace=$NS" -q 2>/dev/null | head -1; }
_rd() { tr -d '[:space:]' < "$W/$1" 2>/dev/null; }
_c_cid() { local c; c=$(_cid); [[ -n $c && $(_rd cid.txt) == "$c" ]]; }
_c_pid() { local c p; c=$(_cid); [[ -n $c ]] || return 1; p=$(_rd pid.txt); [[ $p =~ ^[0-9]+$ ]] && grep -q "$c" "/proc/$p/cgroup" 2>/dev/null && tr '\0' ' ' < "/proc/$p/cmdline" | grep -q 'sleep 86400'; }
_c_sb() { local s v; s=$(_sandbox); v=$(_rd sandbox.txt); [[ -n $s && ${#v} -ge 12 && $s == "$v"* ]]; }
q_check() {
  chk 3 "cid.txt = full ID of $CN in pod $POD" _c_cid
  chk 3 "pid.txt = host PID of that container's process" _c_pid
  chk 3 "sandbox.txt = sandbox ID of pod $POD" _c_sb
}

q_solution() {
  cat <<EOF
crictl pods --name $POD --namespace $NS                       # POD ID  (note: $POD-copy matches a prefix search!)
crictl ps --pod <POD ID> --name $CN                           # CONTAINER ID (truncated) -> add -q for the full ID
crictl ps --name '^$CN\$' --label io.kubernetes.pod.name=$POD --label io.kubernetes.pod.namespace=$NS -q > $W/cid.txt
crictl inspect \$(cat $W/cid.txt) | jq .info.pid > $W/pid.txt
crictl pods --name '^$POD\$' --namespace $NS -q > $W/sandbox.txt
cat /proc/\$(cat $W/pid.txt)/cgroup | head -2               # contains the container ID
EOF
}
