# shellcheck shell=bash
TITLE="Runtime investigation: suspicious workloads found at runtime, different actions"
DOMAIN=MLR
TOOLS=(kubectl jq)
TOPICS=(runtime workloads)
POINTS=9
PARAMS=(TAG NS PORT FN LISTEN HP1 HP2 PRIV HN RUN OK1 OK2 KINDS)
STUDY=("Debugging running pods|https://kubernetes.io/docs/tasks/debug/debug-application/debug-running-pod/" "Volumes: hostPath|https://kubernetes.io/docs/concepts/storage/volumes/#hostpath" "Pod Security Standards|https://kubernetes.io/docs/concepts/security/pod-security-standards/" "Host namespaces (hostNetwork)|https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline")

# KINDS = 3 of 5 problems: listen (delete) hp (hostPath list file) priv (scale 0) hn (hostNetwork: fix, keep running) run (file in /tmp of the running container: scale 0)
q_params() {
  local names=(frontend billing search mailer cache-warmer exporter uploader scheduler indexer gateway notifier importer); shuffle names
  hex TAG 4; pick NS prod ops services; NS=$NS-$TAG; rint PORT 4000 9999; FN=.upd-$TAG
  LISTEN=${names[0]}; HP1=${names[1]}; HP2=${names[2]}; PRIV=${names[3]}; HN=${names[4]}; RUN=${names[5]}; OK1=${names[6]}; OK2=${names[7]}
  pickset KINDS 3 listen hp priv hn run
}

_dep_yaml() { # name replicas extra-pod-spec(yaml, indented 6) container-extra
  cat <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: $1, namespace: $NS}
spec:
  replicas: $2
  selector: {matchLabels: {app: $1}}
  template:
    metadata: {labels: {app: $1}}
    spec:
$3
      containers:
      - {name: main, image: "busybox:1.36", command: ["sh","-c","$5sleep 1d"]$4}
EOF
}

q_setup() {
  mkdir -p "$W"; k create ns "$NS"
  k -n "$NS" create deploy "$OK1" --image=busybox:1.36 -- sleep 1d
  k -n "$NS" create deploy "$OK2" --image=busybox:1.36 -- sleep 1d
  if has KINDS listen; then k -n "$NS" create deploy "$LISTEN" --image=busybox:1.36 -- sh -c "while true; do nc -l -p $PORT; done"; fi
  if has KINDS hp; then
    _dep_yaml "$HP1" 1 "      volumes: [{name: host, hostPath: {path: /etc}}]" ", volumeMounts: [{name: host, mountPath: /host, readOnly: true}]" "" | k apply -f -
    _dep_yaml "$HP2" 1 "      volumes: [{name: host, hostPath: {path: /var/run}}]" ", volumeMounts: [{name: host, mountPath: /host, readOnly: true}]" "" | k apply -f -
  fi
  has KINDS priv && { _dep_yaml "$PRIV" 2 "      terminationGracePeriodSeconds: 5" ", securityContext: {privileged: true}" "" | k apply -f -; }
  has KINDS hn && { _dep_yaml "$HN" 1 "      hostNetwork: true" "" "" | k apply -f -; }
  if has KINDS run; then
    _dep_yaml "$RUN" 1 "      terminationGracePeriodSeconds: 5" "" "touch /tmp/$FN; " | k apply -f -
    k -n "$NS" set env "deploy/$OK1" "HINT=$FN"      # decoy: the name shows up in a spec, but the file is not in that container
  fi
}

q_task() {
  local all=("$OK1" "$OK2") n=0
  has KINDS listen && all+=("$LISTEN")
  has KINDS hp && all+=("$HP1" "$HP2")
  has KINDS priv && all+=("$PRIV")
  has KINDS hn && all+=("$HN")
  has KINDS run && all+=("$RUN")
  echo "Namespace $NS runs these Deployments: $(printf '%s\n' "${all[@]}" | sort | paste -sd' ')."
  echo "A security review found three kinds of problem. Handle each as stated."
  echo
  if has KINDS listen; then n=$((n+1)); echo "  $n. One Deployment has a container that listens on TCP port $PORT. Find it by inspecting"; echo "     the RUNNING containers (not the specs) and DELETE that Deployment."; fi
  if has KINDS hp; then n=$((n+1)); echo "  $n. Some Deployments mount a directory of the node into their pods (hostPath). Do not delete or"; echo "     change them - write their names, one per line, sorted, to $W/hostpath.txt (jq on the JSON output helps)."; fi
  if has KINDS priv; then n=$((n+1)); echo "  $n. One Deployment runs privileged containers. Do not delete it: scale it to zero replicas"; echo "     so it can be reviewed later."; fi
  if has KINDS hn; then n=$((n+1)); echo "  $n. One Deployment's pods share the network namespace of the node. It must keep running with its"; echo "     replica count, but without sharing the node's network."; fi
  if has KINDS run; then n=$((n+1)); echo "  $n. One Deployment has a RUNNING container with a file named $FN in /tmp. Find it by looking inside"; echo "     the running containers (spec text can mislead). Do not delete it: scale it to zero replicas."; fi
  echo "Everything else must stay exactly as it is."
}

_rt_listener() { ! k -n "$NS" get deploy "$LISTEN" && k -n "$NS" get deploy "$OK1"; }
_rt_txt() { [[ $(tr -d '\r' < "$W/hostpath.txt" | sed '/^$/d') == "$(printf '%s\n' "$HP1" "$HP2" | sort)" ]]; }
_rt_priv() { [[ $(k -n "$NS" get deploy "$PRIV" -o jsonpath='{.spec.replicas}') == 0 ]]; }
_rt_hn() { k -n "$NS" get deploy "$HN" -o json | jq -e '(.spec.template.spec.hostNetwork // false) == false and .spec.replicas == 1' && dep_ready "$NS" "$HN"; }
_rt_run() { [[ $(k -n "$NS" get deploy "$RUN" -o jsonpath='{.spec.replicas}') == 0 ]]; }
_rt_rest() { local d l=("$OK1" "$OK2"); has KINDS hp && l+=("$HP1" "$HP2"); for d in "${l[@]}"; do [[ $(k -n "$NS" get deploy "$d" -o jsonpath='{.spec.replicas}') == 1 ]] || return 1; done; }
q_check() {
  has KINDS listen && chk 3 "Deployment $LISTEN (listening on $PORT) deleted, the others still exist" _rt_listener
  has KINDS hp && chk 3 "hostpath.txt = $HP1 and $HP2 (sorted)" _rt_txt
  has KINDS priv && chk 2 "$PRIV scaled to 0 but not deleted" _rt_priv
  has KINDS hn && chk 2 "$HN no longer uses hostNetwork, still 1 replica and available" _rt_hn
  has KINDS run && chk 2 "$RUN (file $FN in /tmp) scaled to 0 but not deleted" _rt_run
  chk 1 "the untouched Deployments keep their replicas" _rt_rest
  return 0
}

q_solution() {
  cat <<EOF
@@ *
# this run: $KINDS
@@ _rt_listener
for p in \$(kubectl -n $NS get pods -o name); do echo "== \$p"; kubectl -n $NS exec \$p -- netstat -ltn; done
#  -> only the pod of $LISTEN listens on :$PORT        kubectl -n $NS delete deploy $LISTEN
@@ _rt_txt
kubectl -n $NS get deploy -o 'custom-columns=N:.metadata.name,HP:.spec.template.spec.volumes[*].hostPath.path' --no-headers | awk '\$2!="<none>"{print \$1}' | sort > $W/hostpath.txt
@@ _rt_priv
kubectl -n $NS get deploy -o 'custom-columns=N:.metadata.name,PRIV:.spec.template.spec.containers[*].securityContext.privileged'      # true = privileged
#  -> $PRIV        kubectl -n $NS scale deploy $PRIV --replicas=0
@@ _rt_hn
kubectl -n $NS get deploy -o 'custom-columns=N:.metadata.name,HN:.spec.template.spec.hostNetwork'      # true = hostNetwork
#  -> $HN          kubectl -n $NS patch deploy $HN --type=json -p '[{"op":"remove","path":"/spec/template/spec/hostNetwork"}]'
@@ _rt_run
for p in \$(kubectl -n $NS get pods -o name); do echo "== \$p"; kubectl -n $NS exec \$p -- ls -a /tmp; done
#  -> only the pod of $RUN has /tmp/$FN ($OK1 only mentions it in an env var)   kubectl -n $NS scale deploy $RUN --replicas=0
@@ _rt_rest
# touch only the Deployments named above - all the others keep their replicas
EOF
}
