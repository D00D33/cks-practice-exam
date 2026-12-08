# shellcheck shell=bash
TITLE="Sandbox workloads with RuntimeClasses (gVisor and a second runtime)"
DOMAIN=MMV
POINTS=8
PARAMS=(TAG NS RC1 RC2 H2 DEP POD O1 O2 CPU MEM)
STUDY=("RuntimeClass|https://kubernetes.io/docs/concepts/containers/runtime-class/" "Pod overhead|https://kubernetes.io/docs/concepts/scheduling-eviction/pod-overhead/" "gVisor|https://gvisor.dev/docs/user_guide/quick_start/kubernetes/")

q_params() {
  hex TAG 4; pick NS untrusted tenants uploads; NS=$NS-$TAG; pick RC1 gvisor sandboxed secure-rt; pick RC2 kata fast-vm microvm
  pick H2 kata kata-qemu kata-fc; pick DEP converter parser scanner; pick POD one-shot probe-job
  O1=internal-$TAG; O2=metrics-$TAG; pick CPU 100m 250m 500m; pick MEM 64Mi 128Mi 256Mi
}

q_setup() {
  k create ns "$NS"
  local d; for d in "$DEP" "$O1" "$O2"; do k -n "$NS" create deploy "$d" --image=nginx:1.25-alpine; done
}
q_cleanup() { k delete runtimeclass "$RC1" "$RC2" --ignore-not-found; default_cleanup; }

q_task() {
  cat <<EOF
The container handlers "runsc" (gVisor) and "$H2" are configured on the nodes (you need not
verify this; pods may not start on a practice cluster that lacks them - grading inspects objects).
Namespace $NS has Deployments $DEP, $O1 and $O2.

  1. Create RuntimeClass $RC1 with handler runsc and a pod overhead of
     cpu $CPU and memory $MEM.
  2. Create RuntimeClass $RC2 with handler $H2 (no overhead).
  3. Make Deployment $DEP run with RuntimeClass $RC1.
  4. Create a Pod named $POD in $NS (image busybox:1.36, command sleep 1d) that runs
     with RuntimeClass $RC2.
  5. Write the names of the Deployments in $NS that do NOT use any RuntimeClass, one per
     line, sorted, to $W/default-runtime.txt
Do not change those other Deployments.
EOF
}

_rc1() { k get runtimeclass "$RC1" -o json | jq -e --arg c "$CPU" --arg m "$MEM" '.handler == "runsc" and .overhead.podFixed.cpu == $c and .overhead.podFixed.memory == $m'; }
_rc2() { k get runtimeclass "$RC2" -o json | jq -e --arg h "$H2" '.handler == $h and (.overhead == null)'; }
_dep() { [[ $(k -n "$NS" get deploy "$DEP" -o jsonpath='{.spec.template.spec.runtimeClassName}') == "$RC1" ]]; }
_pod() { [[ $(k -n "$NS" get pod "$POD" -o jsonpath='{.spec.runtimeClassName}') == "$RC2" ]]; }
_others() { [[ -z $(k -n "$NS" get deploy "$O1" -o jsonpath='{.spec.template.spec.runtimeClassName}') && -z $(k -n "$NS" get deploy "$O2" -o jsonpath='{.spec.template.spec.runtimeClassName}') &&
  $(k -n "$NS" get deploy "$O1" -o jsonpath='{.metadata.generation}') == 1 && $(k -n "$NS" get deploy "$O2" -o jsonpath='{.metadata.generation}') == 1 ]]; }
_txt() { [[ $(tr -d '\r' < "$W/default-runtime.txt" | sed '/^$/d') == "$(printf '%s\n' "$O1" "$O2" | sort)" ]]; }
q_check() {
  chk 2 "RuntimeClass $RC1: handler runsc, overhead cpu $CPU / memory $MEM" _rc1
  chk 1 "RuntimeClass $RC2: handler $H2, no overhead" _rc2
  chk 1 "Deployment $DEP uses $RC1" _dep
  chk 1 "Pod $POD uses $RC2" _pod
  chk 1 "$O1 and $O2 unchanged" _others
  chk 2 "default-runtime.txt = $O1 and $O2 (sorted)" _txt
}

q_solution() {
  cat <<EOF
kubectl apply -f - <<YAML
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata: {name: $RC1}
handler: runsc
overhead:
  podFixed: {cpu: "$CPU", memory: "$MEM"}
---
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata: {name: $RC2}
handler: $H2
YAML
kubectl -n $NS patch deploy $DEP -p '{"spec":{"template":{"spec":{"runtimeClassName":"$RC1"}}}}'
kubectl -n $NS run $POD --image=busybox:1.36 --overrides='{"spec":{"runtimeClassName":"$RC2"}}' -- sleep 1d
printf '%s\n' $O1 $O2 | sort > $W/default-runtime.txt
EOF
}
