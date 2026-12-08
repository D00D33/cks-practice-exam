# shellcheck shell=bash
TITLE="Seccomp: pick the right profile files, fix a broken reference, write your own"
DOMAIN=SH
TOOLS=(kubectl)
TOPICS=(seccomp)
POINTS=11
PARAMS=(TAG NS POD DEP POD3 FA FB FC PNEW SYS CMD WRONG REQ ROLEP ROLED)
STUDY=("Restrict a Container's Syscalls with seccomp|https://kubernetes.io/docs/tutorials/security/seccomp/" "Configure a Security Context (seccomp)|https://kubernetes.io/docs/tasks/configure-pod-container/security-context/#set-the-seccomp-profile-for-a-container" "Pod securityContext.seccompProfile API|https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-v1/#security-context" "Seccomp profile format (OCI/runc)|https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md#seccomp" "Seccomp: node configuration (kubelet seccomp root)|https://kubernetes.io/docs/reference/node/seccomp/")
SECCOMP_DIR=/var/lib/kubelet/seccomp/profiles

# FA logs every syscall, FB blocks every syscall, FC allows everything (neutral file names, roles assigned at random).
# REQ = 3 of 4 jobs: pod (a pod must use the ROLEP profile)  dep (a Deployment with a dangling reference must use the ROLED profile)
#                    new (write your own profile, run a pod with it)  blk (report which file blocks everything)
q_params() {
  local s roles=() r i order=(0 1 2); hex TAG 4; pick NS sec audit lab; NS=$NS-$TAG; pick POD tracer watcher spy; pick DEP web-front api-gw portal; pick POD3 custom limited
  for i in 1 2 3; do printf -v r 'p-%04x.json' $((RANDOM % 65536)); roles+=("$r"); done
  [[ ${roles[0]} == "${roles[1]}" || ${roles[1]} == "${roles[2]}" || ${roles[0]} == "${roles[2]}" ]] && roles=("p-$TAG-1.json" "p-$TAG-2.json" "p-$TAG-3.json")
  shuffle order; FA=${roles[${order[0]}]}; FB=${roles[${order[1]}]}; FC=${roles[${order[2]}]}
  pick PNEW "custom-$TAG.json" "no-$TAG.json" "restricted-$TAG.json"
  pick s uname sync; SYS=$s; [[ $s == uname ]] && CMD="uname -a" || CMD="sync"
  pick ROLEP log allow; [[ $ROLEP == log ]] && ROLED=allow || ROLED=log
  [[ $ROLED == log ]] && WRONG=${FA%.json}-v2.json || WRONG=${FC%.json}-v2.json
  pickset REQ 3 pod dep new blk
}
_file() { case $1 in log) echo "$FA" ;; allow) echo "$FC" ;; esac; }
_what() { case $1 in log) echo "LOGS every syscall (SCMP_ACT_LOG)" ;; allow) echo "ALLOWS everything (SCMP_ACT_ALLOW)" ;; esac; }

q_setup() {
  mkdir -p "$SECCOMP_DIR" "$W"
  printf '{\n  "defaultAction": "SCMP_ACT_LOG"\n}\n' > "$SECCOMP_DIR/$FA"
  printf '{\n  "defaultAction": "SCMP_ACT_ERRNO"\n}\n' > "$SECCOMP_DIR/$FB"
  printf '{\n  "defaultAction": "SCMP_ACT_ALLOW"\n}\n' > "$SECCOMP_DIR/$FC"
  k create ns "$NS"
  has REQ dep && cat <<EOF | k apply -f -
apiVersion: apps/v1
kind: Deployment
metadata: {name: $DEP, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: $DEP}}
  template:
    metadata: {labels: {app: $DEP}}
    spec:
      nodeName: $(NODE_NAME)
      securityContext:
        seccompProfile: {type: Localhost, localhostProfile: profiles/$WRONG}
      containers:
      - {name: main, image: "busybox:1.36", command: ["sleep","1d"]}
EOF
}
q_cleanup() { rm -f "$SECCOMP_DIR/$FA" "$SECCOMP_DIR/$FB" "$SECCOMP_DIR/$FC" "$SECCOMP_DIR/$PNEW"; default_cleanup; }

q_task() {
  local out="" n=0
  has REQ pod && { n=$((n + 1)); out+="  $n. Pod $POD in namespace $NS (busybox:1.36, sleep 1d) must use the profile that $(_what "$ROLEP")."$'\n'; }
  has REQ dep && { n=$((n + 1)); out+="  $n. Deployment $DEP in $NS cannot start because its pod template references a profile file that does not exist."$'\n'"     Make it use the profile that $(_what "$ROLED")."$'\n'; }
  has REQ new && { n=$((n + 1)); out+="  $n. Create the profile file $SECCOMP_DIR/$PNEW that allows every syscall except \"$SYS\", which must fail with an error"$'\n'"     (SCMP_ACT_ERRNO). Run Pod $POD3 in $NS (busybox:1.36, sleep 1d) with that profile: \"$CMD\" must fail inside it while \"ls /\" keeps working."$'\n'; }
  has REQ blk && { n=$((n + 1)); out+="  $n. Write the file name (not the path) of the profile that blocks everything to $W/blocked.txt (do not use it for any pod)."$'\n'; }
  cat <<EOF
Node: $(NODE_NAME) (this node, kubelet seccomp root /var/lib/kubelet/seccomp). The directory
$SECCOMP_DIR contains three profile files with neutral names: $FA, $FB, $FC.
Open them: one logs every syscall (defaultAction SCMP_ACT_LOG), one blocks every syscall
(SCMP_ACT_ERRNO) and one allows everything (SCMP_ACT_ALLOW). All pods below must run on THIS
node and must end up Running (manage them with kubectl).

$out
EOF
}

_pp() { k -n "$NS" get "$1" "$2" -o json | jq -e --arg f "profiles/$3" '
   (.spec.securityContext // .spec.template.spec.securityContext // {}) as $s
   | ((.spec.containers // .spec.template.spec.containers)) as $cs
   | ($s.seccompProfile.type == "Localhost" and $s.seccompProfile.localhostProfile == $f)
     or all($cs[]; .securityContext.seccompProfile.type == "Localhost" and .securityContext.seccompProfile.localhostProfile == $f)'; }
_on_node() { [[ $(k -n "$NS" get pod "$1" -o jsonpath='{.spec.nodeName}') == "$(NODE_NAME)" ]]; }
_p_use() { _pp pod "$POD" "$(_file "$ROLEP")" && pod_running "$NS" "$POD" && _on_node "$POD"; }
_d_fix() { _pp deploy "$DEP" "$(_file "$ROLED")" && dep_ready "$NS" "$DEP"; }
_d_pods_node() { [[ -n $(k -n "$NS" get pods -l "app=$DEP" -o jsonpath='{.items[*].spec.nodeName}') && $(k -n "$NS" get pods -l "app=$DEP" -o jsonpath='{.items[*].spec.nodeName}') == "$(NODE_NAME)" ]]; }
_new_json() { [[ -f $SECCOMP_DIR/$PNEW ]] && jq -e . < "$SECCOMP_DIR/$PNEW" >/dev/null && grep -q "$SYS" "$SECCOMP_DIR/$PNEW" && grep -q SCMP_ACT_ALLOW "$SECCOMP_DIR/$PNEW" && grep -q SCMP_ACT_ERRNO "$SECCOMP_DIR/$PNEW"; }
_p3_prof() { _pp pod "$POD3" "$PNEW" && _on_node "$POD3"; }
_p3_beh() { pod_running "$NS" "$POD3" && k -n "$NS" exec "$POD3" -- sh -c "ls / >/dev/null && ! $CMD >/dev/null 2>&1"; }
_blocked() { [[ -s $W/blocked.txt ]] && [[ $(tr -d '[:space:]' < "$W/blocked.txt") == "$FB" ]]; }
_unused() { k get ns "$NS" >/dev/null && ! k -n "$NS" get pods,deploy -o json | grep -q "profiles/$FB"; }
q_check() {
  has REQ pod && chk 2 "pod $POD uses profiles/$(_file "$ROLEP") (the $ROLEP profile), Running on this node" _p_use
  has REQ dep && chk 2 "deployment $DEP uses profiles/$(_file "$ROLED") ($ROLED) and rolled out" _d_fix
  has REQ dep && chk 1 "$DEP pods run on this node" _d_pods_node
  has REQ new && chk 1 "$PNEW: valid JSON, default ALLOW, ERRNO for $SYS" _new_json
  has REQ new && chk 1 "pod $POD3 uses profiles/$PNEW on this node" _p3_prof
  has REQ new && chk 2 "inside $POD3: '$CMD' fails, 'ls /' works" _p3_beh
  has REQ blk && chk 1 "blocked.txt = $FB" _blocked
  chk 1 "the block-everything profile is not used by anything in $NS" _unused
}

q_solution() {
  cat <<EOF
@@ *
head $SECCOMP_DIR/*.json                              # $FA=LOG  $FB=ERRNO  $FC=ALLOW
@@ _unused
# never reference $FB in any Pod or Deployment of $NS
$( has REQ blk && echo "@@ _blocked" && echo "echo $FB > $W/blocked.txt" )
$( has REQ pod && echo "@@ _p_use" && echo "# Pod $POD: spec.nodeName: $(NODE_NAME), securityContext.seccompProfile: {type: Localhost, localhostProfile: profiles/$(_file "$ROLEP")}" )
$( has REQ dep && echo "@@ _d_fix _d_pods_node" && echo "kubectl -n $NS patch deploy $DEP --type=json -p '[{\"op\":\"replace\",\"path\":\"/spec/template/spec/securityContext/seccompProfile/localhostProfile\",\"value\":\"profiles/$(_file "$ROLED")\"}]'" )
$( has REQ new && cat <<INNER
@@ _new_json _p3_prof _p3_beh
cat > $SECCOMP_DIR/$PNEW <<JSON
{"defaultAction": "SCMP_ACT_ALLOW",
 "syscalls": [{"names": ["$SYS"], "action": "SCMP_ACT_ERRNO"}]}
JSON
# Pod $POD3: nodeName $(NODE_NAME), seccompProfile {type: Localhost, localhostProfile: profiles/$PNEW}
kubectl -n $NS exec $POD3 -- $CMD        # Operation not permitted
INNER
)
@@ *
# localhostProfile is relative to the kubelet seccomp root: profiles/<file>. This run: $REQ
EOF
}
