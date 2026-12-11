# shellcheck shell=bash
TITLE="Immutable containers at runtime: find writable root filesystems and fix them without breaking the apps"
DOMAIN=MLR
TOOLS=(kubectl)
TOPICS=(runtime securitycontext)
POINTS=9
PARAMS=(TAG NS WEB WRT EMP HPD PRV MIX OWN OKIND MIXKIND FIXKIND FIX EV REQ)
HILITE=(readOnlyRootFilesystem allowPrivilegeEscalation privileged mutable.txt write-test.txt /test)
STUDY=("Configure a Security Context|https://kubernetes.io/docs/tasks/configure-pod-container/security-context/" "emptyDir volumes|https://kubernetes.io/docs/concepts/storage/volumes/#emptydir" "hostPath volumes|https://kubernetes.io/docs/concepts/storage/volumes/#hostpath" "Pod Security Standards|https://kubernetes.io/docs/concepts/security/pod-security-standards/" "Immutable containers (CKS: ensure immutability of containers at runtime)|https://kubernetes.io/docs/concepts/security/application-security-checklist/")

# Six Deployments (never the same names): WEB nginx (rootfs writable), WRT busybox writing a log file, EMP emptyDir on /data but rootfs
# NOT read-only, HPD readOnlyRootFilesystem already true but a hostPath mounted read-write, PRV privileged, MIX two containers
# (one read-only, one not) or init container without the flag. Mutable (truth, stored in $W/.truth at setup): all but HPD.
# REQ = 3-4 of: list (find the mutable Deployments) imm (make FIX immutable and keep it running, EV: evidence file)
#              hp (hostPath mount read-only) priv (no privileged, no escalation) own (StatefulSet/DaemonSet/CronJob variant)
q_params() {
  local names=(storefront cache-warmer report-gen ingest-api log-shipper metrics-proxy session-svc thumbnailer queue-worker status-page) nk
  shuffle names
  hex TAG 4; pick NS shop billing media tools; NS=$NS-$TAG
  WEB=${names[0]}; WRT=${names[1]}; EMP=${names[2]}; HPD=${names[3]}; PRV=${names[4]}; MIX=${names[5]}; OWN=${names[6]}
  pick OKIND statefulset daemonset cronjob; pick MIXKIND two init; pick FIXKIND nginx writer; pick EV yes no
  FIX=$WEB; [[ $FIXKIND == writer ]] && FIX=$WRT
  rint nk 3 4; pickset REQ "$nk" list imm hp priv own
}

q_setup() {
  mkdir -p "$W"; k create ns "$NS"
  local mix
  if [[ $MIXKIND == two ]]; then
    mix='containers:
      - {name: app, image: "busybox:1.36", command: ["sleep","1d"], securityContext: {readOnlyRootFilesystem: true}}
      - {name: sidecar, image: "busybox:1.36", command: ["sleep","1d"]}'
  else
    mix='initContainers:
      - {name: init-ready, image: "busybox:1.36", command: ["sh","-c","touch /tmp/ready"]}
      containers:
      - {name: app, image: "busybox:1.36", command: ["sleep","1d"], securityContext: {readOnlyRootFilesystem: true}}'
  fi
  cat <<EOF | k apply -f -
apiVersion: apps/v1
kind: Deployment
metadata: {name: $WEB, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: $WEB}}
  template:
    metadata: {labels: {app: $WEB}}
    spec:
      terminationGracePeriodSeconds: 5
      containers:
      - {name: web, image: "nginx:1.25-alpine", ports: [{containerPort: 80}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: $WRT, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: $WRT}}
  template:
    metadata: {labels: {app: $WRT}}
    spec:
      terminationGracePeriodSeconds: 5
      containers:
      - name: logger
        image: busybox:1.36
        command: ["sh","-c","mkdir -p /var/log && while true; do date >> /var/log/app.log || exit 1; sleep 5; done"]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: $EMP, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: $EMP}}
  template:
    metadata: {labels: {app: $EMP}}
    spec:
      terminationGracePeriodSeconds: 5
      volumes: [{name: data, emptyDir: {}}]
      containers:
      - name: main
        image: busybox:1.36
        command: ["sh","-c","date > /data/started && sleep 1d"]
        securityContext: {readOnlyRootFilesystem: false}
        volumeMounts: [{name: data, mountPath: /data}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: $HPD, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: $HPD}}
  template:
    metadata: {labels: {app: $HPD}}
    spec:
      terminationGracePeriodSeconds: 5
      volumes: [{name: host, hostPath: {path: /tmp/hp-$TAG, type: DirectoryOrCreate}}]
      containers:
      - name: main
        image: busybox:1.36
        command: ["sleep","1d"]
        securityContext: {readOnlyRootFilesystem: true}
        volumeMounts: [{name: host, mountPath: /hostdata}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: $PRV, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: $PRV}}
  template:
    metadata: {labels: {app: $PRV}}
    spec:
      terminationGracePeriodSeconds: 5
      containers:
      - {name: main, image: "busybox:1.36", command: ["sleep","1d"], securityContext: {privileged: true}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: $MIX, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: $MIX}}
  template:
    metadata: {labels: {app: $MIX}}
    spec:
      terminationGracePeriodSeconds: 5
      $mix
EOF
  if has REQ own; then
    case $OKIND in
      statefulset) cat <<EOF | k apply -f -
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: $OWN, namespace: $NS}
spec:
  replicas: 2
  serviceName: $OWN
  selector: {matchLabels: {app: $OWN}}
  template:
    metadata: {labels: {app: $OWN}}
    spec:
      terminationGracePeriodSeconds: 5
      containers:
      - name: main
        image: busybox:1.36
        command: ["sh","-c","mkdir -p /var/lib/app && echo up >> /var/lib/app/state && exec sleep 1d"]
EOF
      ;;
      daemonset) cat <<EOF | k apply -f -
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: $OWN, namespace: $NS}
spec:
  selector: {matchLabels: {app: $OWN}}
  template:
    metadata: {labels: {app: $OWN}}
    spec:
      terminationGracePeriodSeconds: 5
      tolerations: [{operator: Exists}]
      containers:
      - name: main
        image: busybox:1.36
        command: ["sh","-c","mkdir -p /var/lib/app && echo up >> /var/lib/app/state && exec sleep 1d"]
EOF
      ;;
      cronjob) cat <<EOF | k apply -f -
apiVersion: batch/v1
kind: CronJob
metadata: {name: $OWN, namespace: $NS}
spec:
  schedule: "*/2 * * * *"
  jobTemplate:
    spec:
      template:
        spec:
          restartPolicy: Never
          containers:
          - name: main
            image: busybox:1.36
            command: ["sh","-c","mkdir -p /var/lib/app && echo run >> /var/lib/app/state"]
EOF
      ;;
    esac
  fi
  # the truth for mutable.txt is fixed now: fixing Deployments later must not change the expected answer
  k -n "$NS" get deploy -o json | jq -r '.items[] | select(.spec.template.spec | any((.containers + (.initContainers // []))[]; .securityContext.readOnlyRootFilesystem != true)) | .metadata.name' | LC_ALL=C sort > "$W/.truth"
  local d; for d in "$WEB" "$WRT" "$EMP" "$HPD" "$PRV" "$MIX"; do dep_ready "$NS" "$d"; done
}

q_task() {
  local n=0
  cat <<EOF
Namespace: $NS runs Deployments of several teams. The security review wants containers to be immutable at
runtime. Use kubectl. Everything that is not named below must stay exactly as it is, and the workloads you
change must keep their image, their replica count and keep working.

EOF
  if has REQ list; then
    n=$((n + 1))
    cat <<EOF
  $n. A Deployment counts as mutable when any container of its pods can write to the container's root
     filesystem. Write the names of all mutable Deployments in $NS, one per line, sorted, to
     $W/mutable.txt (do not change them for this step).
EOF
  fi
  if has REQ imm; then
    n=$((n + 1))
    if [[ $FIXKIND == nginx ]]; then
      echo "  $n. Make Deployment $FIX immutable: every container must have a read-only root filesystem. It must keep"
      echo "     serving its default page on port 80."
    else
      echo "  $n. Make Deployment $FIX immutable: every container must have a read-only root filesystem. It must keep"
      echo "     appending the date to /var/log/app.log (the container exits when it cannot write)."
    fi
    if [[ $EV == yes ]]; then
      echo "     Then prove it: in a running pod of $FIX (kubectl exec) try to create the file /test and save the"
      echo "     error output of that command to $W/write-test.txt."
    fi
  fi
  if has REQ hp; then
    n=$((n + 1))
    echo "  $n. Pods of Deployment $HPD see a directory of the node at /hostdata. It must still be mounted there, but"
    echo "     $HPD must no longer be able to modify anything in it."
  fi
  if has REQ priv; then
    n=$((n + 1))
    echo "  $n. Deployment $PRV must stop running privileged and must not allow privilege escalation."
  fi
  if has REQ own; then
    n=$((n + 1))
    echo "  $n. The $OKIND $OWN is mutable as well. Give all its containers a read-only root filesystem; its"
    if [[ $OKIND == cronjob ]]; then
      echo "     containers write a state file below /var/lib/app on every run, and the CronJob must stay active (not suspended)."
    else
      echo "     containers write a state file below /var/lib/app and its pods must keep running and be ready."
    fi
  fi
}

# --- helpers ---------------------------------------------------------------------------------------------------
_dj() { local n=$1; shift; k -n "$NS" get deploy "$n" -o json | jq -e "$@"; }
_podof() { k -n "$NS" get pods -l "app=$1" -o json | jq -r '[.items[] | select(.metadata.deletionTimestamp == null and .status.phase == "Running")][0].metadata.name // empty'; }
# exec in the first container of a running pod of workload $1: _x APP cmd...   (stderr+stdout returned)
_x() { local a=$1 p; shift; p=$(_podof "$a"); [[ -n $p ]] && k -n "$NS" exec "$p" -- "$@" 2>&1; }
_ro_all() { _dj "$1" '.spec.template.spec | all((.containers + (.initContainers // []))[]; .securityContext.readOnlyRootFilesystem == true)'; }
_kept() { _dj "$1" --arg i "$2" '.spec.replicas == 1 and .spec.template.spec.containers[0].image == $i'; }

_list() {
  local got t; got=$(tr -d '\r' < "$W/mutable.txt" 2>/dev/null | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | sed '/^$/d'); t=$(tr -d '\r' < "$W/.truth")
  [[ -n $got && ( $got == "$(LC_ALL=C sort <<< "$t")" || $got == "$(sort <<< "$t")" ) ]]
}

_imm_flag() { _ro_all "$FIX"; }
_imm_img() { [[ $FIXKIND == nginx ]] && echo nginx:1.25-alpine || echo busybox:1.36; }
_imm_up() {
  _kept "$FIX" "$(_imm_img)" && dep_ready "$NS" "$FIX" || return 1
  if [[ $FIXKIND == nginx ]]; then _x "$FIX" wget -qO- http://127.0.0.1:80 | grep -q 'Welcome to nginx'
  else _x "$FIX" test -s /var/log/app.log; fi
}
_imm_exec() {
  local d=/var/log; [[ $FIXKIND == nginx ]] && d=/var/cache/nginx
  [[ $(_x "$FIX" touch /x) == *"Read-only file system"* ]] && _x "$FIX" touch "$d/.w-$TAG"
}
_imm_ev() { grep -q 'Read-only file system' "$W/write-test.txt" 2>/dev/null; }

_hp_mount() {
  _dj "$HPD" '.spec.template.spec as $p | [$p.volumes[]? | select(.hostPath != null) | .name] as $h
    | [$p.containers[], ($p.initContainers // [])[]] | map((.volumeMounts // [])[] | select(.name as $n | ($h | index($n)) != null)) as $m
    | ($m | length) > 0 and all($m[]; .readOnly == true)'
}
_hp_up() {
  _kept "$HPD" busybox:1.36 && dep_ready "$NS" "$HPD" \
    && [[ $(_x "$HPD" touch "/hostdata/.w-$TAG") == *"Read-only file system"* ]] && _x "$HPD" ls /hostdata
}

_priv() {
  _dj "$PRV" '.spec.template.spec | all((.containers + (.initContainers // []))[]; (.securityContext.privileged // false) == false and .securityContext.allowPrivilegeEscalation == false)' \
    && _kept "$PRV" busybox:1.36 && dep_ready "$NS" "$PRV"
}

_own_j() { local ps='.spec.template.spec'; [[ $OKIND == cronjob ]] && ps='.spec.jobTemplate.spec.template.spec'; k -n "$NS" get "$OKIND" "$OWN" -o json | jq -e "$ps as \$s | $1"; }
_own_tpl() { _own_j 'all(($s.containers + ($s.initContainers // []))[]; .securityContext.readOnlyRootFilesystem == true) and any($s.containers[].volumeMounts[]?; .mountPath == "/var/lib/app" and (.name as $n | any($s.volumes[]?; .name == $n and .emptyDir != null)))'; }
_own_up() {
  if [[ $OKIND == cronjob ]]; then _own_j '($s.containers | length) >= 1' && [[ $(k -n "$NS" get cronjob "$OWN" -o jsonpath='{.spec.suspend}') != true ]]; return; fi
  local f='.status.observedGeneration == .metadata.generation and (.status.readyReplicas // 0) == .spec.replicas and (.status.updatedReplicas // 0) == .spec.replicas'
  [[ $OKIND == daemonset ]] && f='.status.observedGeneration == .metadata.generation and .status.desiredNumberScheduled > 0 and .status.numberReady == .status.desiredNumberScheduled and .status.updatedNumberScheduled == .status.desiredNumberScheduled'
  wait_for 60 bash -c "kubectl --request-timeout=10s -n '$NS' get $OKIND '$OWN' -o json | jq -e '$f'" || return 1
  [[ $(_x "$OWN" touch /x) == *"Read-only file system"* ]] && _x "$OWN" touch "/var/lib/app/.w-$TAG"
}

_rest() {
  local d l=("$WEB" "$WRT" "$EMP" "$HPD" "$PRV" "$MIX")
  for d in "${l[@]}"; do
    has REQ imm && [[ $d == "$FIX" ]] && continue
    has REQ hp && [[ $d == "$HPD" ]] && continue
    has REQ priv && [[ $d == "$PRV" ]] && continue
    [[ $(k -n "$NS" get deploy "$d" -o jsonpath='{.metadata.generation}') == 1 ]] || return 1
  done
}

q_check() {
  has REQ list && chk 3 "mutable.txt = the mutable Deployments (initContainers count; one read-only container of two is not enough)" _list
  if has REQ imm; then
    chk 2 "$FIX: readOnlyRootFilesystem true on every container" _imm_flag
    chk 2 "$FIX still rolled out and serving (the app's writable directories are emptyDir mounts, image and replicas kept)" _imm_up
    chk 1 "exec: creating /x in $FIX fails with a read-only error, its writable directory still works" _imm_exec
    [[ $EV == yes ]] && chk 1 "write-test.txt holds the 'Read-only file system' error" _imm_ev
  fi
  if has REQ hp; then
    chk 2 "$HPD: the hostPath volumeMount is readOnly: true (on the mount, not just the root filesystem)" _hp_mount
    chk 1 "$HPD still running, /hostdata still mounted but not writable" _hp_up
  fi
  has REQ priv && chk 2 "$PRV: not privileged and allowPrivilegeEscalation false (all containers), still running" _priv
  if has REQ own; then
    chk 2 "$OKIND $OWN: read-only root filesystem on all containers and an emptyDir on /var/lib/app" _own_tpl
    chk 1 "$OKIND $OWN: still active/ready, pods cannot write to /" _own_up
  fi
  chk 1 "Deployments that were not named stay untouched" _rest
  return 0
}

q_solution() {
  local l; l=$(printf '%s\n' "$WEB" "$WRT" "$EMP" "$PRV" "$MIX" | LC_ALL=C sort | paste -sd' ')
  cat <<EOF
@@ *
# Requirements this run: $REQ   (fix target: $FIX [$FIXKIND]; evidence: $EV; owner object: $OKIND $OWN)
# Only do the steps for the requirements listed above.
@@ _list
kubectl -n $NS get deploy -o 'custom-columns=N:.metadata.name,C:.spec.template.spec.containers[*].name,RO:.spec.template.spec.containers[*].securityContext.readOnlyRootFilesystem'
kubectl -n $NS get deploy -o 'custom-columns=N:.metadata.name,I:.spec.template.spec.initContainers[*].name,IRO:.spec.template.spec.initContainers[*].securityContext.readOnlyRootFilesystem'
# TRAPS: <none> or false = writable; a missing flag shows nothing, so compare the number of container names with the number of 'true' per
# Deployment (one read-only container of two does not count); initContainers count; an emptyDir does not make the root fs read-only;
# hostPath/volumes are not the root filesystem. Mutable here: $l
printf '%s\n' $l | sort > $W/mutable.txt
@@ _imm_flag _imm_up _imm_exec
kubectl -n $NS edit deploy $FIX
#   containers[].securityContext.readOnlyRootFilesystem: true     # flipping only the flag crashes the pod
EOF
  if [[ $FIXKIND == nginx ]]; then cat <<EOF
#   volumes: [{name: cache, emptyDir: {}}, {name: run, emptyDir: {}}]
#   volumeMounts: [{name: cache, mountPath: /var/cache/nginx}, {name: run, mountPath: /var/run}]    # nginx writes cache dirs and its pid file
EOF
  else cat <<EOF
#   volumes: [{name: log, emptyDir: {}}]       volumeMounts: [{name: log, mountPath: /var/log}]       # the app appends to /var/log/app.log
EOF
  fi
  cat <<EOF
kubectl -n $NS rollout status deploy/$FIX
kubectl -n $NS exec deploy/$FIX -- touch /x       # touch: /x: Read-only file system
@@ _imm_ev
kubectl -n $NS exec deploy/$FIX -- touch /test 2> $W/write-test.txt     # the error text must be in the file
@@ _hp_mount _hp_up
kubectl -n $NS edit deploy $HPD
#   containers[].volumeMounts[name=host].readOnly: true      # readOnlyRootFilesystem (already true) does NOT cover mounted volumes;
#                                                            # a hostPath volume has no readOnly field - the mount is the right layer
kubectl -n $NS exec deploy/$HPD -- touch /hostdata/x         # Read-only file system
@@ _priv
kubectl -n $NS get deploy -o 'custom-columns=N:.metadata.name,PRIV:.spec.template.spec.containers[*].securityContext.privileged'
kubectl -n $NS edit deploy $PRV       # containers[].securityContext: delete privileged: true, add allowPrivilegeEscalation: false
@@ _own_tpl _own_up
kubectl -n $NS edit $OKIND $OWN       # edit the OWNER, never the pods (pod specs are immutable and a controller recreates them):
EOF
  case $OKIND in
    cronjob) echo "#   spec.jobTemplate.spec.template.spec: containers[].securityContext.readOnlyRootFilesystem: true" ;;
    *) echo "#   spec.template.spec: containers[].securityContext.readOnlyRootFilesystem: true" ;;
  esac
  cat <<EOF
#   volumes: [{name: app, emptyDir: {}}]     volumeMounts: [{name: app, mountPath: /var/lib/app}]     # the state file lives there
kubectl -n $NS get pods -l app=$OWN          # (not for a cronjob: wait for its next run) all pods Ready after the rollout
@@ _rest
# do not edit, scale or delete any Deployment that the requirements do not name (generation stays 1)
EOF
}
