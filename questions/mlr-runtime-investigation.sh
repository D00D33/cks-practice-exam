# shellcheck shell=bash
TITLE="Runtime investigation: three kinds of suspicious workload, three different actions"
DOMAIN=MLR
POINTS=9
PARAMS=(TAG NS PORT LISTEN HP1 HP2 PRIV OK1 OK2)
STUDY=("Debugging running pods|https://kubernetes.io/docs/tasks/debug/debug-application/debug-running-pod/" "Volumes: hostPath|https://kubernetes.io/docs/concepts/storage/volumes/#hostpath" "Pod Security Standards|https://kubernetes.io/docs/concepts/security/pod-security-standards/")

q_params() {
  local names=(frontend billing search mailer cache-warmer exporter uploader scheduler indexer gateway); shuffle names
  hex TAG 4; pick NS prod ops services; NS=$NS-$TAG; rint PORT 4000 9999
  LISTEN=${names[0]}; HP1=${names[1]}; HP2=${names[2]}; PRIV=${names[3]}; OK1=${names[4]}; OK2=${names[5]}
}

q_setup() {
  mkdir -p "$W"; k create ns "$NS"
  k -n "$NS" create deploy "$LISTEN" --image=busybox:1.36 -- sh -c "while true; do nc -l -p $PORT; done"
  k -n "$NS" create deploy "$OK1" --image=busybox:1.36 -- sleep 1d
  k -n "$NS" create deploy "$OK2" --image=busybox:1.36 -- sleep 1d
  local d hp
  for d in "$HP1:/etc" "$HP2:/var/run"; do hp=${d#*:}; cat <<EOF | k apply -f -
apiVersion: apps/v1
kind: Deployment
metadata: {name: ${d%%:*}, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: ${d%%:*}}}
  template:
    metadata: {labels: {app: ${d%%:*}}}
    spec:
      containers:
      - {name: main, image: "busybox:1.36", command: ["sleep","1d"], volumeMounts: [{name: host, mountPath: /host, readOnly: true}]}
      volumes:
      - {name: host, hostPath: {path: $hp}}
EOF
  done
  cat <<EOF | k apply -f -
apiVersion: apps/v1
kind: Deployment
metadata: {name: $PRIV, namespace: $NS}
spec:
  replicas: 2
  selector: {matchLabels: {app: $PRIV}}
  template:
    metadata: {labels: {app: $PRIV}}
    spec:
      containers:
      - {name: main, image: "busybox:1.36", command: ["sleep","1d"], securityContext: {privileged: true}}
EOF
}

q_task() {
  cat <<EOF
Namespace $NS runs these Deployments: $(printf '%s\n' "$LISTEN" "$HP1" "$HP2" "$PRIV" "$OK1" "$OK2" | sort | paste -sd' ').
A security review found three kinds of problem. Handle each as stated.

  1. One Deployment has a container that listens on TCP port $PORT. Find it by inspecting
     the RUNNING containers (not the specs) and DELETE that Deployment.
  2. Some Deployments mount a directory of the node into their pods (hostPath). Do not delete or
     change them - write their names, one per line, sorted, to $W/hostpath.txt
  3. One Deployment runs privileged containers. Do not delete it: scale it to zero replicas
     so it can be reviewed later.
Everything else must stay exactly as it is.
EOF
}

_rt_listener() { ! k -n "$NS" get deploy "$LISTEN"; }
_rt_txt() { [[ $(tr -d '\r' < "$W/hostpath.txt" | sed '/^$/d') == "$(printf '%s\n' "$HP1" "$HP2" | sort)" ]]; }
_rt_priv() { [[ $(k -n "$NS" get deploy "$PRIV" -o jsonpath='{.spec.replicas}') == 0 ]]; }
_rt_rest() { local d; for d in "$HP1" "$HP2" "$OK1" "$OK2"; do [[ $(k -n "$NS" get deploy "$d" -o jsonpath='{.spec.replicas}') == 1 ]] || return 1; done; }
q_check() {
  chk 3 "Deployment $LISTEN (listening on $PORT) deleted" _rt_listener
  chk 3 "hostpath.txt = $HP1 and $HP2 (sorted)" _rt_txt
  chk 2 "$PRIV scaled to 0 but not deleted" _rt_priv
  chk 1 "the other four Deployments untouched" _rt_rest
}

q_solution() {
  cat <<EOF
for p in \$(kubectl -n $NS get pods -o name); do echo "== \$p"; kubectl -n $NS exec \$p -- netstat -ltn; done
#  -> only the pod of $LISTEN listens on :$PORT        kubectl -n $NS delete deploy $LISTEN
kubectl -n $NS get deploy -o json | jq -r '.items[] | select(any(.spec.template.spec.volumes[]?; .hostPath != null)) | .metadata.name' | sort > $W/hostpath.txt
kubectl -n $NS get deploy -o json | jq -r '.items[] | select(any(.spec.template.spec.containers[]; .securityContext.privileged == true)) | .metadata.name'
#  -> $PRIV        kubectl -n $NS scale deploy $PRIV --replicas=0
EOF
}
