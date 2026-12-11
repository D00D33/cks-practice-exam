# shellcheck shell=bash
TITLE="Falco runs as a service: find the pod behind an alert in the journal, map it with crictl, stop its owner"
DOMAIN=MLR
TOOLS=(falco crictl kubectl journalctl)
TOPICS=(falco runtime forensics crictl)
POINTS=11
PARAMS=(TAG NS NS2 OFF D1 D2 D3 D4 NDEC ACT FILE PORT FMT DECOY REQ)
HILITE=(/etc/shadow /etc/passwd /etc /var/log/syslog)
STUDY=("Falco documentation|https://falco.org/docs/" "Falco: outputs and alert format|https://falco.org/docs/concepts/outputs/" "Debugging Kubernetes nodes with crictl|https://kubernetes.io/docs/tasks/debug/debug-cluster/crictl/" "Deployments: scaling|https://kubernetes.io/docs/concepts/workloads/controllers/deployment/#scaling-a-deployment" "Garbage collection and owner references|https://kubernetes.io/docs/concepts/architecture/garbage-collection/")

# ACT   = what the offender does in a loop: shadow (cat /etc/shadow) | etc (write below /etc) | shell (sh -c) | conn (outbound connection to PORT)
# FMT   = ids (the task says the alerts carry only container_id/container_name) | k8s (the alert text also has k8s_ns / k8s_pod, which may be <NA>)
# DECOY = same (the same-named Deployment in NS2 only looks alike) | once (it triggers the same alert ONCE at startup, then sleeps)
# REQ   = 3 or 4 of: pod ns cid stop alert
# Falco is started as the node's own systemd unit (like a real node); the question's rule file in /etc/falco/rules.d is removed and the unit state restored in q_cleanup.
# Test hooks: CKS_FALCO_DIR (default /etc/falco), CKS_SYSLOG (default /var/log/syslog).
FALCO_DIR=${CKS_FALCO_DIR:-/etc/falco}
q_available() {
  command -v falco >/dev/null && command -v systemctl >/dev/null && command -v journalctl >/dev/null && command -v crictl >/dev/null &&
    [[ -f $FALCO_DIR/falco_rules.yaml && -f /sys/kernel/btf/vmlinux ]] && [[ $(systemd-detect-virt -c 2>/dev/null) == none ]] && crictl ps >/dev/null 2>&1
}

q_params() {
  local names=(billing-api metrics-agent report-gen mail-relay cache-warm indexer uploader sync-worker auditor scheduler exporter gateway notifier importer) nreq
  shuffle names
  hex TAG 4; pick NS prod payments shop ops; NS=$NS-$TAG; NS2=$NS-alt
  OFF=${names[0]}; D1=${names[1]}; D2=${names[2]}; D3=${names[3]}; D4=${names[4]}
  rint NDEC 3 4
  pick ACT shadow etc shell conn
  pick FILE app cache audit; FILE=$FILE-$TAG.conf
  rint PORT 4000 9999
  pick FMT ids k8s; pick DECOY same once
  rint nreq 3 4; pickset REQ "$nreq" pod ns cid stop alert
}

# ---------------- node side: Falco as the node's service ----------------
_flt() { grep "^$1=" "$W/.truth" 2>/dev/null | head -1 | cut -d= -f2-; }          # truth written by q_setup
_flv() { grep "^$1=" "$W/.falco" 2>/dev/null | head -1 | cut -d= -f2-; }          # how Falco was started
_flrec() { { grep -v "^$1=" "$W/.falco" 2>/dev/null; echo "$1=$2"; } > "$W/.falco.new"; mv "$W/.falco.new" "$W/.falco"; }

_fl_rules() {
  local ids="container_id=%container.id container_name=%container.name" title cond det
  [[ $FMT == k8s ]] && ids+=" k8s_ns=%k8s.ns.name k8s_pod=%k8s.pod.name"
  case $ACT in
    shadow) title="Sensitive file read in container"; cond='open_read and container and fd.name = /etc/shadow'; det='file=%fd.name command=%proc.cmdline user=%user.name' ;;
    etc) title="File below /etc written in container"; cond='open_write and container and fd.name startswith /etc/'; det='file=%fd.name command=%proc.cmdline user=%user.name' ;;
    shell) title="Shell spawned in container"; cond='spawned_process and container and proc.name = sh and proc.pname = sh and proc.args startswith "-c"'; det='command=%proc.cmdline parent=%proc.pname user=%user.name' ;;
    conn) title="Outbound connection in container"; cond="evt.type = connect and evt.dir = < and container and fd.typechar = 4 and fd.rport = $PORT and fd.rip != 127.0.0.1"; det='connection=%fd.name command=%proc.cmdline user=%user.name' ;;
  esac
  cat <<EOF
- rule: CKS live $ACT $TAG
  desc: "practice rule for the cks-exam question (container behaviour $ACT)"
  condition: $cond
  output: "$title ($det $ids)"
  priority: WARNING
  tags: [cks, container]
EOF
}

# start Falco the way a real node has it: its own systemd unit (install.sh leaves the units disabled). Fallback: a transient unit.
_fl_falco_up() {
  local rf=$FALCO_DIR/rules.d/cks-falco-live-$TAG.yaml u act cands=()
  mkdir -p "$FALCO_DIR/rules.d"; : > "$W/.falco"
  _flrec RULES "$rf"; _flrec MODE none; _flrec UNIT ""
  [[ -f $FALCO_DIR/falco_rules.local.yaml ]] && backup_file "$FALCO_DIR/falco_rules.local.yaml"   # the student may use it for the "own rule" way
  _fl_rules > "$rf"
  falco -V "$FALCO_DIR/falco_rules.yaml" -V "$rf" >/dev/null 2>&1 || echo "WARNING: falco rejected $rf (the alert for action $ACT will not appear)" >&2
  act=$(systemctl list-units --no-legend --no-pager --state=active 'falco*.service' 2>/dev/null | awk 'NR == 1 {print $1}')
  if [[ -n $act ]]; then cands=("$act"); _flrec WAS_ACTIVE active; _flrec WAS_ENABLED "$(systemctl is-enabled "$act" 2>/dev/null)"
  else
    _flrec WAS_ACTIVE inactive
    for u in falco-modern-bpf.service falco.service falco-bpf.service falco-kmod.service; do systemctl cat "$u" >/dev/null 2>&1 && cands+=("$u"); done
    ((${#cands[@]})) && _flrec WAS_ENABLED "$(systemctl is-enabled "${cands[0]}" 2>/dev/null)"
  fi
  for u in "${cands[@]}"; do
    _flrec UNIT "$u"; _flrec MODE unit
    systemctl restart "$u" >/dev/null 2>&1          # restart = start for a stopped unit; an already running one reloads the new rules
    if wait_for 45 systemctl is-active --quiet "$u"; then
      [[ -n ${CKS_FAST:-} ]] || sleep 6               # the driver needs a moment before it sees syscalls
      systemctl is-active --quiet "$u" && return 0
    fi
    [[ $(_flv WAS_ACTIVE) == active ]] || { systemctl stop "$u" >/dev/null 2>&1; systemctl reset-failed "$u" >/dev/null 2>&1; }
  done
  u=cks-falco-$TAG.service
  _flrec UNIT "$u"; _flrec MODE run
  systemd-run --unit "cks-falco-$TAG" --collect --quiet falco -c "$FALCO_DIR/falco.yaml" -o engine.kind=modern_ebpf -o json_output=false -o stdout_output.enabled=true -o syslog_output.enabled=true
  wait_for 30 systemctl is-active --quiet "$u" || echo "WARNING: no Falco service could be started on this node" >&2
  [[ -n ${CKS_FAST:-} ]] || sleep 6
  return 0
}

_fl_falco_restore() {
  local unit mode was rf
  unit=$(_flv UNIT); mode=$(_flv MODE); was=$(_flv WAS_ACTIVE); rf=$(_flv RULES)
  [[ -n $rf ]] && rm -f "$rf"
  case $mode in
    run) systemctl stop "$unit" >/dev/null 2>&1; systemctl reset-failed "$unit" >/dev/null 2>&1 ;;
    unit) if [[ $was == active ]]; then systemctl restart "$unit" >/dev/null 2>&1; else systemctl stop "$unit" >/dev/null 2>&1; fi ;;
  esac
  return 0
}

# ---------------- cluster side ----------------
# $1 name  $2 namespace  $3 uid (or empty)  $4 shell script of the main container  $5 "sink" = add a listener container for the connection
_fl_dep_yaml() {
  cat <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: $1, namespace: $2}
spec:
  replicas: 1
  selector: {matchLabels: {app: $1}}
  template:
    metadata: {labels: {app: $1}}
    spec:
      nodeName: $(NODE_NAME)
      terminationGracePeriodSeconds: 3
      containers:
      - name: app
        image: "busybox:1.36"
        command: ["sh", "-c"]
        args:
        - |
$(sed 's/^/          /' <<< "$4")
        env: [{name: POD_IP, valueFrom: {fieldRef: {fieldPath: status.podIP}}}]
EOF
  [[ -n $3 ]] && echo "        securityContext: {runAsUser: $3}"
  [[ ${5:-} == sink ]] && cat <<EOF
      - name: sink
        image: "busybox:1.36"
        command: ["sh", "-c", "while true; do nc -l -p $PORT >/dev/null 2>&1; done"]
EOF
  return 0
}
_fl_act_body() {
  case $ACT in
    shadow) echo "cat /etc/shadow >/dev/null" ;;
    etc) echo "echo x >> /etc/$FILE" ;;
    shell) echo "sh -c 'id -u' >/dev/null" ;;
    conn) echo "nc -w 2 \$POD_IP $PORT </dev/null >/dev/null 2>&1" ;;
  esac
}
_fl_look_body() {   # the harmless look-alike of the action
  case $ACT in
    shadow) echo "cat /etc/group >/dev/null" ;;
    etc) echo "echo x >> /tmp/$FILE" ;;
    shell) echo "id -u >/dev/null" ;;
    conn) echo "nc -w 1 127.0.0.1 $PORT </dev/null >/dev/null 2>&1" ;;
  esac
}
_fl_script_loop() { echo "sleep 8; while true; do $(_fl_act_body); sleep 8; done"; }
_fl_script_once() { echo "sleep 8; $(_fl_act_body); sleep 1d"; }
_fl_script_look() { echo "while true; do $(_fl_look_body); sleep 8; done"; }
_fl_sink() { [[ $ACT == conn ]] && echo sink; return 0; }
_fl_decoys() { echo "$D1 $D2 $D3"; [[ $NDEC == 4 ]] && echo "$D4"; return 0; }
_fl_cid_of() { k -n "$NS" get pod "$1" -o json | jq -r '.status.containerStatuses[]? | select(.name == "app") | .containerID' | sed 's#^[a-z-]*://##'; }

q_setup() {
  mkdir -p "$W"; : > "$W/.truth"
  _fl_falco_up
  k create ns "$NS"; k create ns "$NS2"
  _fl_dep_yaml "$OFF" "$NS" "" "$(_fl_script_loop)" "$(_fl_sink)" | k apply -f -
  _fl_dep_yaml "$D1" "$NS" 1000 "while true; do cat /etc/passwd >/dev/null; sleep 8; done" "" | k apply -f -
  _fl_dep_yaml "$D2" "$NS" "" "$(_fl_script_look)" "" | k apply -f -
  _fl_dep_yaml "$D3" "$NS" "" "sleep 1d" "" | k apply -f -
  [[ $NDEC == 4 ]] && { _fl_dep_yaml "$D4" "$NS" "" "while true; do date > /tmp/t; sleep 15; done" "" | k apply -f -; }
  if [[ $DECOY == once ]]; then _fl_dep_yaml "$OFF" "$NS2" "" "$(_fl_script_once)" "$(_fl_sink)" | k apply -f -
  else _fl_dep_yaml "$OFF" "$NS2" "" "$(_fl_script_look)" "" | k apply -f -; fi
  local d i pod cid key
  for d in $(_fl_decoys) "$OFF"; do dep_ready "$NS" "$d"; done
  dep_ready "$NS2" "$OFF"
  # truth, computed from the objects just created (never from Falco)
  pod=$(k -n "$NS" get pods -l "app=$OFF" -o json | jq -r '.items[0].metadata.name')
  for ((i = 0; i < 30; i++)); do cid=$(_fl_cid_of "$pod"); [[ $cid =~ ^[0-9a-f]{64}$ ]] && break; [[ -n ${CKS_FAST:-} ]] || sleep 2; done
  case $ACT in shadow) key=/etc/shadow ;; etc) key=/etc/$FILE ;; shell) key='sh -c' ;; conn) key=":$PORT([^0-9]|\$)" ;; esac
  { echo "POD=$pod"; echo "CID=$cid"; echo "CID12=${cid:0:12}"; echo "KEY=$key"; } > "$W/.truth"
}

q_cleanup() {
  k delete ns "$NS2" --wait=false >/dev/null 2>&1
  _fl_falco_restore
  default_cleanup
}

q_task() {
  local desc names n=0
  case $ACT in
    shadow) desc="reads the file /etc/shadow" ;;
    etc) desc="writes to a file below /etc" ;;
    shell) desc="spawns a shell (sh -c ...)" ;;
    conn) desc="opens an outbound TCP connection to port $PORT" ;;
  esac
  names=$({ echo "$OFF"; _fl_decoys | tr ' ' '\n'; } | sort | paste -sd' ' | sed 's/ /, /g')
  cat <<EOF
Falco is installed on this node and runs as a systemd service (look for a unit with falco in its name);
its alerts end up in the journal and in /var/log/syslog.
For some minutes now Falco has been raising an alert because a process inside a container in namespace $NS
$desc - again and again, every few seconds.
Namespace $NS runs the Deployments $names.
Namespace $NS2 runs a Deployment with the same name as one of them.
EOF
  [[ $FMT == ids ]] && echo "Assume that the alerts on this node give you only container_id= and container_name= - there is no usable pod name in them."
  [[ $FMT == k8s ]] && echo "The alerts may also contain k8s_ns= and k8s_pod=; Falco cannot always resolve them, so do not trust what is missing there."
  [[ $DECOY == once ]] && echo "Another container has triggered the same alert once before: only the one that keeps triggering it is the offender."
  cat <<EOF

Read the service's alerts with journalctl, map container IDs to pods with crictl (on this node), and use kubectl for the cluster. Then:

EOF
  has REQ pod && { n=$((n + 1)); echo "  $n. write the name of the offending pod to $W/pod.txt"; }
  has REQ ns && { n=$((n + 1)); echo "  $n. write the namespace of that pod to $W/ns.txt"; }
  has REQ cid && { n=$((n + 1)); echo "  $n. write the full container ID of the offending container (64 hex characters, as crictl prints it) to $W/cid.txt"; }
  has REQ stop && { n=$((n + 1)); echo "  $n. make the offender stop for good: its pod must disappear and must not come back. Every other workload"; echo "     in both namespaces has to keep running."; }
  has REQ alert && { n=$((n + 1)); echo "  $n. save one Falco alert line that proves it (an alert of this kind for the offending container, copied unchanged"; echo "     from the service's output) as the only line of $W/alert.txt"; }
  return 0
}

# ---------------- grading ----------------
_flrd() { tr -d '[:space:]' < "$W/$1" 2>/dev/null; }
_fl_pod() { local t; t=$(_flt POD); [[ -n $t && $(_flrd pod.txt) == "$t" ]]; }
_fl_ns() { [[ $(_flrd ns.txt) == "$NS" ]]; }
_fl_cid() { local t; t=$(_flt CID); [[ $t =~ ^[0-9a-f]{64}$ && $(_flrd cid.txt) == "$t" ]]; }
_fl_nopods() { k -n "$NS" get pods -l "app=$OFF" -o json | jq -e '[.items[] | select(.metadata.deletionTimestamp == null)] | length == 0'; }
_fl_gone() {   # the owning Deployment is deleted or scaled to 0, and none of its pods is left (a deleted pod is just recreated)
  local r
  if k -n "$NS" get deploy "$OFF" >/dev/null 2>&1; then r=$(k -n "$NS" get deploy "$OFF" -o jsonpath='{.spec.replicas}'); [[ $r == 0 ]] || return 1; fi
  wait_for 60 _fl_nopods
}
_fl_up() { [[ $(k -n "$1" get deploy "$2" -o jsonpath='{.spec.replicas}') == 1 ]] && dep_ready "$1" "$2"; }
_fl_decoys_up() {   # only counts together with the offender's removal (no credit for doing nothing)
  local d; _fl_gone || return 1
  for d in $(_fl_decoys); do _fl_up "$NS" "$d" || return 1; done
  _fl_up "$NS2" "$OFF"
}
_fl_in_journal() {   # the line really is in the service's output (journal of the unit, or syslog)
  local u; u=$(_flv UNIT)
  { [[ -n $u ]] && { journalctl -u "$u" --no-pager -o cat; journalctl -u "$u" --no-pager; }; cat "${CKS_SYSLOG:-/var/log/syslog}"; } 2>/dev/null | grep -qF -- "$1"
}
_fl_alert() {
  local f=$W/alert.txt line id key
  [[ -s $f ]] || return 1
  [[ $(tr -d '\r' < "$f" | grep -c '[^[:space:]]') == 1 ]] || return 1
  line=$(tr -d '\r' < "$f" | grep '[^[:space:]]' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
  id=$(_flt CID12); key=$(_flt KEY)
  [[ -n $id && -n $key && $line == *"$id"* ]] && grep -Eq -- "$key" <<< "$line" && _fl_in_journal "$line"
}

q_check() {
  has REQ pod && chk 2 "pod.txt = the pod that keeps triggering the alert (not its recreated successor)" _fl_pod
  has REQ ns && chk 1 "ns.txt = namespace $NS (not the decoy namespace)" _fl_ns
  has REQ cid && chk 2 "cid.txt = full 64-hex container ID of the offending container" _fl_cid
  has REQ stop && chk 3 "the owning Deployment is deleted or scaled to 0 and no pod of it is left" _fl_gone
  has REQ stop && chk 1 "the other workloads in $NS and $NS2 are still running" _fl_decoys_up
  has REQ alert && chk 2 "alert.txt = one real alert line of the service for the offending container" _fl_alert
  return 0
}

q_solution() {
  local u p c kw
  u=$(_flv UNIT); u=${u:-falco-modern-bpf.service}; u=${u%.service}
  p=$(_flt POD); c=$(_flt CID12); p=${p:-<pod>}; c=${c:-<container_id>}
  case $ACT in shadow) kw=shadow ;; etc) kw=/etc/ ;; shell) kw="'sh -c'" ;; conn) kw=$PORT ;; esac
  cat <<EOF
@@ *
# this run: action=$ACT, format=$FMT, decoy=$DECOY, asked: $REQ    service on this node: $u
# PITFALL: typing 'falco' in a shell shows nothing for the running pods - the service already owns the driver and writes its alerts to the journal (and syslog).
#          If you really need your own rule: add it to $FALCO_DIR/falco_rules.local.yaml, then 'systemctl restart $u' and read the journal again.
@@ _fl_pod _fl_ns _fl_cid _fl_alert _fl_gone
systemctl list-units '*falco*'                       # the unit (or: systemctl status 'falco*')
journalctl -u $u --since '15 min ago' | grep -i $kw | tail -5
journalctl -u $u --since '15 min ago' | grep -i $kw | grep -o 'container_id=[0-9a-f]*' | sort | uniq -c    # the id that keeps coming back
@@ _fl_pod _fl_ns _fl_cid _fl_gone
crictl ps | grep $c          # newer crictl: POD and NAMESPACE columns; older: take the POD ID and run: crictl pods | grep <POD ID>
crictl inspect $c | jq -r .status.labels             # io.kubernetes.pod.name and io.kubernetes.pod.namespace (container name is generic)
@@ _fl_pod
echo $p > $W/pod.txt                                 # the pod found above (this run), NOT a pod created later by the ReplicaSet
@@ _fl_ns
echo $NS > $W/ns.txt                                 # NOT $NS2: the same Deployment name exists there
@@ _fl_cid
crictl ps -q | grep ^$c > $W/cid.txt                 # -q prints the full 64-hex ID (the table cuts it to 13 characters)
@@ _fl_alert
journalctl -u $u --since '15 min ago' | grep $c | grep -i $kw | tail -1 > $W/alert.txt     # exactly one line, unchanged
@@ _fl_gone
kubectl -n $NS get pod $p --show-labels               # app=<deployment>   (or ownerReferences: ReplicaSet -> Deployment)
kubectl -n $NS scale deploy $OFF --replicas=0         # or: kubectl -n $NS delete deploy $OFF
# TRAP: kubectl delete pod only makes the ReplicaSet recreate it (new name, new container ID, same alert)
@@ _fl_decoys_up
# $NS2/$OFF has the same name and only looks alike; $D1 reads /etc/passwd as non-root, which is no alert. Do not scale or delete them.
EOF
}
