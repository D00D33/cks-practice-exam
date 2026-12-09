# shellcheck shell=bash
TITLE="Sandbox workloads with RuntimeClasses (gVisor and a second runtime)"
DOMAIN=MMV
TOOLS=(kubectl)
TOPICS=(runtimeclass sandbox)
POINTS=8
PARAMS=(TAG NS RC1 RC2 H2 DEP POD O1 O2 O3 DECOY CPU MEM SKEY SVAL LISTMODE REQ)
STUDY=("RuntimeClass|https://kubernetes.io/docs/concepts/containers/runtime-class/" "Pod overhead|https://kubernetes.io/docs/concepts/scheduling-eviction/pod-overhead/" "gVisor|https://gvisor.dev/docs/user_guide/quick_start/kubernetes/" "Assign Pods to Nodes (nodeSelector)|https://kubernetes.io/docs/tasks/configure-pod-container/assign-pods-nodes/")

q_params() {
  hex TAG 4; pick NS untrusted tenants uploads; NS=$NS-$TAG; pick RC1 gvisor sandboxed secure-rt; pick RC2 kata fast-vm microvm
  pick H2 kata kata-qemu kata-fc; pick DEP converter parser scanner; pick POD one-shot probe-job
  O1=internal-$TAG; O2=metrics-$TAG; O3=legacy-$TAG; DECOY=old-rt-$TAG; pick CPU 100m 250m 500m; pick MEM 64Mi 128Mi 256Mi
  pick SKEY sandbox runtime-tier; pick SVAL gvisor isolated; pick LISTMODE without with
  # gv = gVisor class + Deployment, second = 2nd class + Pod, list = evidence file, sched = nodeSelector on the gVisor class
  pickset REQ 3 gv second list sched
  if has REQ sched && ! has REQ gv; then REQ="gv $REQ"; fi
}

q_setup() {
  k create ns "$NS"
  local d; for d in "$DEP" "$O1" "$O2"; do k -n "$NS" create deploy "$d" --image=nginx:1.25-alpine; done
  # decoy: a Deployment that ALREADY uses some other RuntimeClass
  cat <<EOF | k apply -f -
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata: {name: $DECOY}
handler: runc
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: $O3, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: $O3}}
  template:
    metadata: {labels: {app: $O3}}
    spec:
      runtimeClassName: $DECOY
      containers: [{name: main, image: "nginx:1.25-alpine"}]
EOF
}
q_cleanup() { k delete runtimeclass "$RC1" "$RC2" "$DECOY" --ignore-not-found; default_cleanup; }

q_task() {
  local n=0
  cat <<EOF
The container handlers "runsc" (gVisor) and "$H2" are configured on the nodes (you need not
verify this; pods may not start on a practice cluster that lacks them - grading inspects objects).
Namespace $NS has Deployments $DEP, $O1, $O2 and $O3 (inspect them with kubectl get -o yaml).

EOF
  if has REQ gv; then
    n=$((n+1)); echo "  $n. Create RuntimeClass $RC1 with handler runsc and a pod overhead of
     cpu $CPU and memory $MEM."
    if has REQ sched; then
      echo "     It must only schedule pods onto nodes labelled $SKEY=$SVAL (scheduling.nodeSelector)."
    fi
  fi
  if has REQ second; then
    n=$((n+1)); echo "  $n. Create RuntimeClass $RC2 with handler $H2 (no overhead)."
  fi
  if has REQ gv; then
    n=$((n+1)); echo "  $n. Make Deployment $DEP run with RuntimeClass $RC1."
  fi
  if has REQ second; then
    n=$((n+1)); echo "  $n. Create a Pod named $POD in $NS (image busybox:1.36, command sleep 1d) that runs
     with RuntimeClass $RC2."
  fi
  if has REQ list; then
    n=$((n+1))
    if [[ $LISTMODE == with ]]; then
      echo "  $n. When everything above is done, write the names of the Deployments in $NS that DO use a
     RuntimeClass (any), one per line, sorted, to $W/default-runtime.txt"
    else
      echo "  $n. When everything above is done, write the names of the Deployments in $NS that do NOT use
     any RuntimeClass, one per line, sorted, to $W/default-runtime.txt"
    fi
  fi
  echo "Do not change Deployments $O1, $O2 and $O3."
}

_rc1() { k get runtimeclass "$RC1" -o json | jq -e --arg c "$CPU" --arg m "$MEM" '.handler == "runsc" and .overhead.podFixed.cpu == $c and .overhead.podFixed.memory == $m'; }
_sched() { k get runtimeclass "$RC1" -o json | jq -e --arg k "$SKEY" --arg v "$SVAL" '.scheduling.nodeSelector[$k] == $v'; }
_rc2() { k get runtimeclass "$RC2" -o json | jq -e --arg h "$H2" '.handler == $h and (.overhead == null)'; }
_dep() { [[ $(k -n "$NS" get deploy "$DEP" -o jsonpath='{.spec.template.spec.runtimeClassName}') == "$RC1" ]]; }
_pod() { [[ $(k -n "$NS" get pod "$POD" -o jsonpath='{.spec.runtimeClassName}') == "$RC2" ]]; }
_others() { [[ -z $(k -n "$NS" get deploy "$O1" -o jsonpath='{.spec.template.spec.runtimeClassName}') && -z $(k -n "$NS" get deploy "$O2" -o jsonpath='{.spec.template.spec.runtimeClassName}') &&
  $(k -n "$NS" get deploy "$O3" -o jsonpath='{.spec.template.spec.runtimeClassName}') == "$DECOY" &&
  $(k -n "$NS" get deploy "$O1" -o jsonpath='{.metadata.generation}') == 1 && $(k -n "$NS" get deploy "$O2" -o jsonpath='{.metadata.generation}') == 1 &&
  $(k -n "$NS" get deploy "$O3" -o jsonpath='{.metadata.generation}') == 1 ]]; }
# expected list is computed from the LIVE Deployments (so it reflects what the student did)
_txt() {
  local exp; exp=$(k -n "$NS" get deploy -o json | jq -r --arg m "$LISTMODE" '.items[] | select(((.spec.template.spec.runtimeClassName // "") != "") == ($m == "with")) | .metadata.name' | LC_ALL=C sort)
  [[ -n $exp && $(tr -d '\r' < "$W/default-runtime.txt" | sed '/^$/d') == "$exp" ]]
}
q_check() {
  if has REQ gv; then
    chk 2 "RuntimeClass $RC1: handler runsc, overhead cpu $CPU / memory $MEM" _rc1
    chk 1 "Deployment $DEP uses $RC1" _dep
  fi
  has REQ sched && chk 1 "RuntimeClass $RC1 scheduling.nodeSelector $SKEY=$SVAL" _sched
  if has REQ second; then
    chk 1 "RuntimeClass $RC2: handler $H2, no overhead" _rc2
    chk 1 "Pod $POD uses $RC2" _pod
  fi
  chk 1 "$O1, $O2, $O3 unchanged ($O3 keeps its own RuntimeClass)" _others
  has REQ list && chk 2 "default-runtime.txt = Deployments ${LISTMODE} a RuntimeClass (sorted, live state)" _txt
  return 0
}

q_solution() {
  cat <<EOF
@@ *
# Requirements this run: $REQ   (list mode: Deployments $LISTMODE a RuntimeClass)
# gv: RuntimeClass $RC1 (runsc, overhead cpu $CPU / memory $MEM) + Deployment $DEP; sched adds scheduling.nodeSelector {$SKEY: $SVAL}
@@ _rc1 _sched
kubectl apply -f - <<YAML
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata: {name: $RC1}
handler: runsc
overhead:
  podFixed: {cpu: "$CPU", memory: "$MEM"}
scheduling:
  nodeSelector: {$SKEY: $SVAL}       # only if the task asks for it
YAML
@@ _rc2
kubectl apply -f - <<YAML
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata: {name: $RC2}               # second: handler $H2, no overhead
handler: $H2
YAML
@@ _dep
kubectl -n $NS patch deploy $DEP -p '{"spec":{"template":{"spec":{"runtimeClassName":"$RC1"}}}}'
@@ _pod
kubectl -n $NS run $POD --image=busybox:1.36 --overrides='{"spec":{"runtimeClassName":"$RC2"}}' -- sleep 1d
@@ _others
# do not touch $O1, $O2 and $O3 ($O3 keeps its own RuntimeClass)
@@ _txt
# list: $O3 already has a RuntimeClass (decoy) - count it as "with". Do it AFTER the changes above:
kubectl -n $NS get deploy -o custom-columns=N:.metadata.name,RC:.spec.template.spec.runtimeClassName --no-headers | awk '\$2!="<none>"{print \$1}' | sort > $W/default-runtime.txt   # "with"
kubectl -n $NS get deploy -o custom-columns=N:.metadata.name,RC:.spec.template.spec.runtimeClassName --no-headers | awk '\$2=="<none>"{print \$1}' | sort > $W/default-runtime.txt   # "without"
EOF
}
