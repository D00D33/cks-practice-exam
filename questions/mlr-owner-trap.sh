# shellcheck shell=bash
TITLE="Remove dangerous workloads for good: bare Pod, Deployment and CronJob"
DOMAIN=MLR
POINTS=11
PARAMS=(TAG NS BARE DEP CJ SAFE1 SAFE2)
STUDY=("Pods: lifecycle and ownership|https://kubernetes.io/docs/concepts/workloads/pods/" "Deployments: scaling|https://kubernetes.io/docs/concepts/workloads/controllers/deployment/#scaling-a-deployment" "CronJob: suspend|https://kubernetes.io/docs/concepts/workloads/controllers/cron-jobs/" "Garbage collection and owner references|https://kubernetes.io/docs/concepts/architecture/garbage-collection/" "Pod Security Standards|https://kubernetes.io/docs/concepts/security/pod-security-standards/")

q_params() { hex TAG 4; pick NS prod ops runtime; NS=$NS-$TAG; pick BARE debug-shell toolbox; pick DEP metrics-agent node-helper; pick CJ nightly-sync cleanup; pick SAFE1 frontend api; pick SAFE2 reporter; SAFE2=$SAFE2-$TAG; }

q_setup() {
  k create ns "$NS"
  cat <<EOF | k apply -f -
apiVersion: v1
kind: Pod
metadata: {name: $BARE, namespace: $NS}
spec:
  containers: [{name: c, image: "busybox:1.36", command: ["sleep","1d"], securityContext: {privileged: true}}]
---
apiVersion: v1
kind: Pod
metadata: {name: $SAFE2, namespace: $NS}
spec:
  containers: [{name: c, image: "busybox:1.36", command: ["sleep","1d"]}]
---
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
---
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
}

q_task() {
  cat <<EOF
Namespace: $NS. A scan found workloads that run privileged containers or mount a directory of the
node (hostPath):  Pod $BARE,  Deployment $DEP  and the CronJob $CJ (and the Jobs it already created).

Make sure that
  - no Pod in $NS runs a privileged container or mounts a hostPath - and none can come back by itself
  - the Deployment and the CronJob objects are kept for the review (do not delete them), but
    must not run anything any more
  - everything else in the namespace ($SAFE1, $SAFE2) keeps running, unchanged
EOF
}

_bad() { k -n "$NS" get pods -o json | jq -e '[.items[] | select(.metadata.deletionTimestamp == null) | select(any(.spec.containers[]?; .securityContext.privileged == true) or any(.spec.volumes[]?; .hostPath != null))] | length == 0'; }
_pods_exist() { k -n "$NS" get pods -o json | jq -e '[.items[].metadata.name] | length >= 1'; }
_clean() { _pods_exist && _bad; }
_dep() { [[ $(k -n "$NS" get deploy "$DEP" -o jsonpath='{.spec.replicas}') == 0 ]]; }
_cj() { [[ $(k -n "$NS" get cronjob "$CJ" -o jsonpath='{.spec.suspend}') == true ]]; }
_no_jobs() { k -n "$NS" get jobs -o json | jq -e '[.items[] | select((.status.active // 0) > 0)] | length == 0'; }
_safe1() { dep_ready "$NS" "$SAFE1" && [[ $(k -n "$NS" get deploy "$SAFE1" -o jsonpath='{.metadata.generation}') == 1 ]]; }
_safe2() { pod_running "$NS" "$SAFE2"; }
_gone() { _pods_exist && ! k -n "$NS" get pod "$BARE"; }
q_check() {
  chk 3 "no privileged / hostPath pod left in $NS (bare pod, Deployment pods and CronJob pods)" _clean
  chk 2 "Deployment $DEP kept, scaled to 0" _dep
  chk 2 "CronJob $CJ kept and suspended" _cj
  chk 1 "no active Job left from the CronJob" _no_jobs
  chk 1 "$SAFE1 untouched and available" _safe1
  chk 1 "$SAFE2 still Running" _safe2
  chk 1 "bare pod $BARE is gone" _gone
}

q_solution() {
  cat <<EOF
kubectl -n $NS delete pod $BARE
kubectl -n $NS scale deploy $DEP --replicas=0        # TRAP: deleting the pods only makes the ReplicaSet recreate them
kubectl -n $NS patch cronjob $CJ -p '{"spec":{"suspend":true}}'   # TRAP: otherwise a new hostPath pod appears every minute
kubectl -n $NS delete job --all                       # the Job (and its pod) the CronJob already started; $SAFE1/$SAFE2 are not Jobs
kubectl -n $NS get pods -o json | jq -r '.items[] | select(any(.spec.containers[]; .securityContext.privileged==true) or any(.spec.volumes[]?; .hostPath)) | .metadata.name'
EOF
}
