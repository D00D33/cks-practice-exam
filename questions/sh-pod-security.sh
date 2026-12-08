# shellcheck shell=bash
TITLE="Pod Security Admission: enforce, repair and pre-audit three namespaces"
DOMAIN=SH
POINTS=9
PARAMS=(TAG NS NS3 DEP LEVEL P1 P2 P3 P4 BAD_A BAD_B)
STUDY=("Pod Security Admission|https://kubernetes.io/docs/concepts/security/pod-security-admission/" "Pod Security Standards|https://kubernetes.io/docs/concepts/security/pod-security-standards/" "Enforce with namespace labels|https://kubernetes.io/docs/tasks/configure-pod-container/enforce-standards-namespace-labels/")

q_params() {
  local pods=(alpha bravo delta echo gamma kilo lima); hex TAG 4; shuffle pods
  pick NS payments internal edge workers; NS=$NS-$TAG; NS3=audit-$TAG; pick DEP agent collector runner; pick LEVEL baseline restricted
  P1=${pods[0]}; P2=${pods[1]}; P3=${pods[2]}; P4=${pods[3]}
  local bad=("$P1" "$P2" "$P3" "$P4"); shuffle bad; BAD_A=${bad[0]}; BAD_B=${bad[1]}
}

_good_pod() { cat <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: $NS3}
spec:
  securityContext: {runAsNonRoot: true, runAsUser: 10001, seccompProfile: {type: RuntimeDefault}}
  containers:
  - name: c
    image: busybox:1.36
    command: ["sleep","1d"]
    securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: ["ALL"]}}
EOF
}
_bad_pod() { cat <<EOF
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: $NS3}
spec:
  containers:
  - name: c
    image: busybox:1.36
    command: ["sleep","1d"]
    securityContext: {privileged: $2}
EOF
}
q_setup() {
  mkdir -p "$W"; k create ns "$NS"; k create ns "$NS3"
  cat <<EOF | k apply -f -
apiVersion: apps/v1
kind: Deployment
metadata: {name: $DEP, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: $DEP}}
  template:
    metadata: {labels: {app: $DEP}}
    spec:
      hostNetwork: true
      containers:
      - name: main
        image: busybox:1.36
        command: ["sleep","1d"]
        securityContext: {privileged: true}
EOF
  local p
  for p in "$P1" "$P2" "$P3" "$P4"; do
    if [[ $p == "$BAD_A" ]]; then _bad_pod "$p" true | k apply -f -
    elif [[ $p == "$BAD_B" ]]; then _bad_pod "$p" false | k apply -f -
    else _good_pod "$p" | k apply -f -; fi
  done
}

q_task() {
  cat <<EOF
Namespaces: $NS (Deployment "$DEP" runs a privileged, host-networked container) and
$NS3 (four pods: $P1, $P2, $P3, $P4).

  1. In $NS enforce the "$LEVEL" Pod Security Standard AND ask for warnings and audit
     annotations at "restricted" (labels pod-security.kubernetes.io/{enforce,warn,audit}).
  2. Change Deployment $DEP so its pods are admitted under "$LEVEL" and it becomes fully
     available again (image busybox:1.36 runs fine as user 10001).
  3. Namespace $NS3 must NOT be modified (no label may stay or be added there), but we
     need to know which of its pods would be rejected by the "restricted" standard.
     Write their names, one per line, sorted, to $W/violating.txt
EOF
}

_ps_label() { [[ $(k get ns "$NS" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}') == "$LEVEL" ]]; }
_ps_wa() { [[ $(k get ns "$NS" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/warn}') == restricted &&
  $(k get ns "$NS" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/audit}') == restricted ]]; }
_ps_deny() { ! k -n "$NS" run "probe-$TAG" --image=busybox:1.36 --privileged --dry-run=server; }
_ps_tpl() { k -n "$NS" get deploy "$DEP" -o json | jq -e '(.spec.template.spec.hostNetwork // false) == false and all(.spec.template.spec.containers[]; (.securityContext.privileged // false) == false)'; }
_ps_txt() { [[ $(tr -d '\r' < "$W/violating.txt" | sed '/^$/d') == "$(printf '%s\n' "$BAD_A" "$BAD_B" | sort)" ]]; }
_ps_ns3() { [[ -z $(k get ns "$NS3" -o json | jq -r '.metadata.labels // {} | keys[] | select(startswith("pod-security"))') ]] && [[ $(k -n "$NS3" get pods --no-headers | wc -l) == 4 ]]; }
q_check() {
  chk 1 "$NS: enforce=$LEVEL" _ps_label
  chk 1 "$NS: warn=restricted and audit=restricted" _ps_wa
  chk 1 "a privileged pod is now rejected in $NS" _ps_deny
  chk 1 "$DEP: not privileged / hostNetwork any more" _ps_tpl
  chk 1 "$DEP rolled out and available" dep_ready "$NS" "$DEP"
  chk 3 "violating.txt = exactly the pods that fail 'restricted' in $NS3" _ps_txt
  chk 1 "$NS3 not labelled, pods untouched" _ps_ns3
}

q_solution() {
  cat <<EOF
kubectl label ns $NS pod-security.kubernetes.io/enforce=$LEVEL pod-security.kubernetes.io/warn=restricted pod-security.kubernetes.io/audit=restricted
kubectl -n $NS edit deploy $DEP        # remove hostNetwork + privileged
$( [[ $LEVEL == restricted ]] && cat <<'INNER'
  # restricted also needs: allowPrivilegeEscalation: false, runAsNonRoot: true, runAsUser: 10001,
  #   capabilities.drop: [ALL], seccompProfile.type: RuntimeDefault
INNER
)
# dry-run shows which existing pods would violate, without changing anything:
kubectl label --dry-run=server --overwrite ns $NS3 pod-security.kubernetes.io/enforce=restricted
#  -> Warning: existing pods in namespace "$NS3" violate the new PodSecurity enforce level "restricted:latest"
#  -> Warning: $BAD_A ...   Warning: $BAD_B ...
printf '%s\n' $BAD_A $BAD_B | sort > $W/violating.txt
EOF
}
