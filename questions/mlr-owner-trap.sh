# shellcheck shell=bash
TITLE="Remove dangerous workloads for good: pods and the controllers that recreate them"
DOMAIN=MLR
TOOLS=(kubectl jq)
TOPICS=(runtime workloads)
POINTS=11
PARAMS=(TAG NS BARE DEP CJ STS DS JOB SAFE1 SAFE2 KINDS)
STUDY=("Pods: lifecycle and ownership|https://kubernetes.io/docs/concepts/workloads/pods/" "Deployments: scaling|https://kubernetes.io/docs/concepts/workloads/controllers/deployment/#scaling-a-deployment" "CronJob: suspend|https://kubernetes.io/docs/concepts/workloads/controllers/cron-jobs/" "StatefulSets|https://kubernetes.io/docs/concepts/workloads/controllers/statefulset/" "DaemonSet: running Pods on select Nodes|https://kubernetes.io/docs/concepts/workloads/controllers/daemonset/#running-pods-on-select-nodes" "Jobs|https://kubernetes.io/docs/concepts/workloads/controllers/job/" "Garbage collection and owner references|https://kubernetes.io/docs/concepts/architecture/garbage-collection/" "Pod Security Standards|https://kubernetes.io/docs/concepts/security/pod-security-standards/")

# KINDS = 3 or 4 of 6 dangerous workloads: bare (Pod, delete) dep (scale 0) cj (suspend + running Jobs) sts (scale 0)
#         ds (cannot scale: nodeSelector that matches nothing) job (standalone Job: delete the Job, not just its pod)
q_params() {
  local nk
  hex TAG 4; pick NS prod ops runtime; NS=$NS-$TAG; pick BARE debug-shell toolbox; pick DEP metrics-agent node-helper; pick CJ nightly-sync cleanup
  pick STS log-store cache-node; pick DS node-probe disk-agent; pick JOB migrate-data reindex; pick SAFE1 frontend api; pick SAFE2 reporter; SAFE2=$SAFE2-$TAG
  rint nk 3 4; pickset KINDS "$nk" bare dep cj sts ds job
}

q_setup() {
  k create ns "$NS"
  cat <<EOF | k apply -f -
apiVersion: v1
kind: Pod
metadata: {name: $SAFE2, namespace: $NS}
spec:
  containers: [{name: c, image: "busybox:1.36", command: ["sleep","1d"]}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: $SAFE1, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: $SAFE1}}
  template:
    metadata: {labels: {app: $SAFE1}}
    spec:
      containers: [{name: c, image: "busybox:1.36", command: ["sleep","1d"]}]
EOF
  if has KINDS bare; then cat <<EOF | k apply -f -
apiVersion: v1
kind: Pod
metadata: {name: $BARE, namespace: $NS}
spec:
  containers: [{name: c, image: "busybox:1.36", command: ["sleep","1d"], securityContext: {privileged: true}}]
EOF
  fi
  if has KINDS dep; then cat <<EOF | k apply -f -
apiVersion: apps/v1
kind: Deployment
metadata: {name: $DEP, namespace: $NS}
spec:
  replicas: 2
  selector: {matchLabels: {app: $DEP}}
  template:
    metadata: {labels: {app: $DEP}}
    spec:
      containers: [{name: c, image: "busybox:1.36", command: ["sleep","1d"], securityContext: {privileged: true}}]
EOF
  fi
  if has KINDS sts; then cat <<EOF | k apply -f -
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: $STS, namespace: $NS}
spec:
  replicas: 2
  serviceName: $STS
  selector: {matchLabels: {app: $STS}}
  template:
    metadata: {labels: {app: $STS}}
    spec:
      volumes: [{name: host, hostPath: {path: /var/log}}]
      containers: [{name: c, image: "busybox:1.36", command: ["sleep","1d"], volumeMounts: [{name: host, mountPath: /host}]}]
EOF
  fi
  if has KINDS ds; then cat <<EOF | k apply -f -
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: $DS, namespace: $NS}
spec:
  selector: {matchLabels: {app: $DS}}
  template:
    metadata: {labels: {app: $DS}}
    spec:
      containers: [{name: c, image: "busybox:1.36", command: ["sleep","1d"], securityContext: {privileged: true}}]
EOF
  fi
  if has KINDS job; then cat <<EOF | k apply -f -
apiVersion: batch/v1
kind: Job
metadata: {name: $JOB, namespace: $NS}
spec:
  backoffLimit: 6
  template:
    spec:
      restartPolicy: Never
      containers: [{name: c, image: "busybox:1.36", command: ["sleep","3600"], securityContext: {privileged: true}}]
EOF
  fi
  if has KINDS cj; then cat <<EOF | k apply -f -
apiVersion: batch/v1
kind: CronJob
metadata: {name: $CJ, namespace: $NS}
spec:
  schedule: "*/1 * * * *"
  jobTemplate:
    spec:
      template:
        spec:
          restartPolicy: Never
          volumes: [{name: host, hostPath: {path: /etc}}]
          containers: [{name: c, image: "busybox:1.36", command: ["sleep","300"], volumeMounts: [{name: host, mountPath: /host}]}]
EOF
    k -n "$NS" create job "first-$TAG" --from="cronjob/$CJ"
  fi
}

q_task() {
  local found=() keep=() k_
  has KINDS bare && found+=("Pod $BARE")
  has KINDS dep && { found+=("Deployment $DEP"); keep+=("Deployment $DEP"); }
  has KINDS sts && { found+=("StatefulSet $STS"); keep+=("StatefulSet $STS"); }
  has KINDS ds && { found+=("DaemonSet $DS"); keep+=("DaemonSet $DS"); }
  has KINDS cj && { found+=("CronJob $CJ (and the Jobs it already created)"); keep+=("CronJob $CJ"); }
  has KINDS job && found+=("Job $JOB")
  echo "Namespace: $NS. A scan found workloads that run privileged containers or mount a directory of the"
  echo "node (hostPath):"
  for k_ in "${found[@]}"; do echo "  - $k_"; done
  echo
  echo "Make sure that"
  echo "  - no Pod in $NS runs a privileged container or mounts a hostPath - and none can come back by itself"
  echo "    (kubectl get pods -o json | jq is handy to verify)"
  if ((${#keep[@]})); then
    echo "  - these objects are kept for the review (do not delete them), but must not run anything any more:"
    echo "      $(IFS=,; echo "${keep[*]}" | sed 's/,/, /g')"
  fi
  has KINDS bare && echo "  - Pod $BARE may be deleted"
  has KINDS job && echo "  - Job $JOB is not needed any more and must be removed"
  echo "  - everything else in the namespace ($SAFE1, $SAFE2) keeps running, unchanged"
}

_bad() { k -n "$NS" get pods -o json | jq -e '[.items[] | select(.metadata.deletionTimestamp == null) | select(any(.spec.containers[]?; .securityContext.privileged == true) or any(.spec.volumes[]?; .hostPath != null))] | length == 0'; }
_pods_exist() { k -n "$NS" get pods -o json | jq -e '[.items[].metadata.name] | length >= 1'; }
_clean() { _pods_exist && _bad; }
_dep() { [[ $(k -n "$NS" get deploy "$DEP" -o jsonpath='{.spec.replicas}') == 0 ]]; }
_sts() { [[ $(k -n "$NS" get sts "$STS" -o jsonpath='{.spec.replicas}') == 0 ]]; }
_ds() { k -n "$NS" get ds "$DS" -o json | jq -e '((.spec.template.spec.nodeSelector // {}) | length > 0) or (.spec.template.spec.affinity.nodeAffinity != null)' &&
  wait_for 40 bash -c "kubectl --request-timeout=10s -n '$NS' get ds '$DS' -o json | jq -e '(.status.desiredNumberScheduled // 0) == 0 and (.status.currentNumberScheduled // 0) == 0'"; }
_cj() { [[ $(k -n "$NS" get cronjob "$CJ" -o jsonpath='{.spec.suspend}') == true ]]; }
_job() { _pods_exist && ! k -n "$NS" get job "$JOB"; }
_no_jobs() { _pods_exist && k -n "$NS" get jobs -o json | jq -e '[.items[] | select((.status.active // 0) > 0)] | length == 0'; }
_safe1() { dep_ready "$NS" "$SAFE1" && [[ $(k -n "$NS" get deploy "$SAFE1" -o jsonpath='{.metadata.generation}') == 1 ]]; }
_safe2() { pod_running "$NS" "$SAFE2"; }
_gone() { _pods_exist && ! k -n "$NS" get pod "$BARE"; }
q_check() {
  chk 3 "no privileged / hostPath pod left in $NS (bare pod, controller-owned pods and CronJob pods)" _clean
  has KINDS bare && chk 1 "bare pod $BARE is gone" _gone
  has KINDS dep && chk 2 "Deployment $DEP kept, scaled to 0" _dep
  has KINDS sts && chk 2 "StatefulSet $STS kept, scaled to 0" _sts
  has KINDS ds && chk 2 "DaemonSet $DS kept, scheduled on no node (nodeSelector/affinity), no pods" _ds
  has KINDS cj && chk 2 "CronJob $CJ kept and suspended" _cj
  has KINDS job && chk 2 "Job $JOB deleted (a deleted pod would just be recreated)" _job
  if has KINDS cj || has KINDS job; then chk 1 "no active Job left" _no_jobs; fi
  chk 1 "$SAFE1 untouched and available" _safe1
  chk 1 "$SAFE2 still Running" _safe2
  return 0
}

q_solution() {
  cat <<EOF
@@ *
# this run: $KINDS
@@ _clean _gone
kubectl -n $NS delete pod $BARE                       # bare pod: nothing recreates it
@@ _clean _dep
kubectl -n $NS scale deploy $DEP --replicas=0        # TRAP: deleting the pods only makes the ReplicaSet recreate them
@@ _clean _sts
kubectl -n $NS scale sts $STS --replicas=0           # same for the StatefulSet
@@ _clean _ds
kubectl -n $NS patch ds $DS -p '{"spec":{"template":{"spec":{"nodeSelector":{"cks/none":"true"}}}}}'   # TRAP: a DaemonSet has no replicas to scale
@@ _clean _cj _no_jobs
kubectl -n $NS patch cronjob $CJ -p '{"spec":{"suspend":true}}'   # TRAP: otherwise a new hostPath pod appears every minute
@@ _clean _job _no_jobs
kubectl -n $NS delete job --all                       # the Job(s) already started (first-$TAG from the CronJob and/or $JOB); $SAFE1/$SAFE2 are not Jobs
@@ _clean
kubectl -n $NS get pods -o 'custom-columns=N:.metadata.name,PRIV:.spec.containers[*].securityContext.privileged,HP:.spec.volumes[*].hostPath.path'      # every pod showing true or a path
@@ _safe1 _safe2
# $SAFE1 and $SAFE2 are not in the list above: do not delete, scale or edit them
EOF
}
