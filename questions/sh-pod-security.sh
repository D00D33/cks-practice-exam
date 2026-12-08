# shellcheck shell=bash
TITLE="Pod Security Admission: enforce, repair and pre-audit namespaces"
DOMAIN=SH
TOOLS=(kubectl)
TOPICS=(pod-security)
POINTS=10
PARAMS=(TAG NS NS3 DEP LEVEL P1 P2 P3 P4 BAD_A BAD_B MODE OPT VPIN)
STUDY=("Pod Security Admission|https://kubernetes.io/docs/concepts/security/pod-security-admission/" "Pod Security Standards|https://kubernetes.io/docs/concepts/security/pod-security-standards/" "Enforce with namespace labels|https://kubernetes.io/docs/tasks/configure-pod-container/enforce-standards-namespace-labels/" "Migrate to Pod Security Admission (dry-run)|https://kubernetes.io/docs/tasks/configure-pod-container/migrate-from-psp/")

# always: label NS (enforce LEVEL + warn/audit restricted).  MODE aud: list the pods of NS3 that would violate 'restricted' (NS3 untouched)
# or rep: repair pod BAD_A so it passes 'restricted' (pods are immutable: recreate it).  OPT: dep (fix the Deployment) and/or ver (pin enforce-version)
q_params() {
  local pods=(alpha bravo delta echo gamma kilo lima) k; hex TAG 4; shuffle pods
  pick NS payments internal edge workers; NS=$NS-$TAG; NS3=audit-$TAG; pick DEP agent collector runner; pick LEVEL baseline restricted
  P1=${pods[0]}; P2=${pods[1]}; P3=${pods[2]}; P4=${pods[3]}
  local bad=("$P1" "$P2" "$P3" "$P4"); shuffle bad; BAD_A=${bad[0]}; BAD_B=${bad[1]}
  pick MODE aud rep; rint k 1 2; pickset OPT "$k" dep ver; rint VPIN 26 30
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
  local n=1 out=""
  out+="  $n. In $NS enforce the \"$LEVEL\" Pod Security Standard AND ask for warnings and audit annotations at \"restricted\""$'\n'"     (labels pod-security.kubernetes.io/{enforce,warn,audit})."$'\n'
  has OPT ver && { n=$((n + 1)); out+="  $n. Pin the enforced version: the label pod-security.kubernetes.io/enforce-version must be v1.$VPIN."$'\n'; }
  has OPT dep && { n=$((n + 1)); out+="  $n. Change Deployment $DEP so its pods are admitted under \"$LEVEL\" and it becomes fully available again"$'\n'"     (image busybox:1.36 runs fine as user 10001)."$'\n'; }
  if [[ $MODE == aud ]]; then
    n=$((n + 1)); out+="  $n. Namespace $NS3 must NOT be modified (no label may stay or be added there), but we need to know which of"$'\n'"     its pods would be rejected by the \"restricted\" standard (use a server-side dry run with kubectl)."$'\n'"     Write their names, one per line, sorted, to $W/violating.txt"$'\n'
  else
    n=$((n + 1)); out+="  $n. Pod $BAD_A in namespace $NS3 breaks the \"restricted\" standard. Repair it (same name, image busybox:1.36, sleep 1d,"$'\n'"     it must run as non-root user 10001) without labelling $NS3 and without touching the other three pods."$'\n'
  fi
  cat <<EOF
Namespaces: $NS (Deployment "$DEP" runs a privileged, host-networked container) and
$NS3 (four pods: $P1, $P2, $P3, $P4).

$out
EOF
}

_ps_label() { [[ $(k get ns "$NS" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}') == "$LEVEL" ]]; }
_ps_wa() { [[ $(k get ns "$NS" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/warn}') == restricted &&
  $(k get ns "$NS" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/audit}') == restricted ]]; }
_ps_deny() { k get ns "$NS" >/dev/null && ! k -n "$NS" run "probe-$TAG" --image=busybox:1.36 --privileged --dry-run=server; }
_ps_ver() { [[ $(k get ns "$NS" -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce-version}') == "v1.$VPIN" ]]; }
_ps_tpl() { k -n "$NS" get deploy "$DEP" -o json | jq -e --arg l "$LEVEL" '(.spec.template.spec.hostNetwork // false) == false and all(.spec.template.spec.containers[]; (.securityContext.privileged // false) == false)
   and (if $l == "restricted" then all(.spec.template.spec.containers[]; .securityContext.allowPrivilegeEscalation == false and ((.securityContext.capabilities.drop // []) | index("ALL") != null)) else true end)'; }
_ps_txt() { [[ -s $W/violating.txt ]] && [[ $(tr -d '\r' < "$W/violating.txt" | sed '/^$/d') == "$(printf '%s\n' "$BAD_A" "$BAD_B" | sort)" ]]; }
_ps_ns3() { [[ -z $(k get ns "$NS3" -o json | jq -r '.metadata.labels // {} | keys[] | select(startswith("pod-security"))') ]] && [[ $(k -n "$NS3" get pods --no-headers | wc -l) == 4 ]]; }
_ps_fixed() { pod_running "$NS3" "$BAD_A" && k -n "$NS3" get pod "$BAD_A" -o json | jq -e '.spec as $p | all($p.containers[]; (.securityContext.privileged // false) == false and .securityContext.allowPrivilegeEscalation == false and ((.securityContext.capabilities.drop // []) | index("ALL") != null)
   and ((.securityContext.runAsNonRoot // $p.securityContext.runAsNonRoot) == true) and ((.securityContext.seccompProfile.type // $p.securityContext.seccompProfile.type) == "RuntimeDefault"))'; }
_ps_others() { local p; for p in "$P1" "$P2" "$P3" "$P4"; do [[ $p == "$BAD_A" ]] && continue; [[ $(k -n "$NS3" get pod "$p" -o jsonpath='{.metadata.creationTimestamp}') != "" ]] || return 1; done
  [[ $(k -n "$NS3" get pod "$BAD_B" -o json | jq -r '.spec.containers[0].securityContext.privileged') == false ]]; }
_ps_nolabel() { [[ -z $(k get ns "$NS3" -o json | jq -r '.metadata.labels // {} | keys[] | select(startswith("pod-security"))') ]]; }
q_check() {
  chk 1 "$NS: enforce=$LEVEL" _ps_label
  chk 1 "$NS: warn=restricted and audit=restricted" _ps_wa
  chk 1 "a privileged pod is now rejected in $NS" _ps_deny
  has OPT ver && chk 1 "$NS: enforce-version=v1.$VPIN" _ps_ver
  has OPT dep && chk 1 "$DEP: not privileged / hostNetwork any more (and compliant with $LEVEL)" _ps_tpl
  has OPT dep && chk 1 "$DEP rolled out and available" dep_ready "$NS" "$DEP"
  if [[ $MODE == aud ]]; then
    chk 3 "violating.txt = exactly the pods that fail 'restricted' in $NS3" _ps_txt
    chk 1 "$NS3 not labelled, pods untouched" _ps_ns3
  else
    chk 3 "pod $BAD_A in $NS3 now Running and compliant with 'restricted'" _ps_fixed
    chk 1 "$NS3 not labelled, the other pods untouched" _ps_nolabel
    chk 1 "the other three pods still exist unchanged" _ps_others
  fi
}

q_solution() {
  cat <<EOF
@@ _ps_label _ps_wa _ps_deny
kubectl label ns $NS pod-security.kubernetes.io/enforce=$LEVEL pod-security.kubernetes.io/warn=restricted pod-security.kubernetes.io/audit=restricted
$( has OPT ver && echo "@@ _ps_ver" && echo "kubectl label ns $NS pod-security.kubernetes.io/enforce-version=v1.$VPIN --overwrite" )
$( has OPT dep && echo "@@ _ps_tpl dep_ready" && echo "kubectl -n $NS edit deploy $DEP        # remove hostNetwork + privileged (restricted also needs: allowPrivilegeEscalation: false, runAsNonRoot: true, runAsUser: 10001, capabilities.drop: [ALL], seccompProfile.type: RuntimeDefault)" )
$( [[ $MODE == aud ]] && cat <<INNER
@@ _ps_txt _ps_ns3
kubectl label --dry-run=server --overwrite ns $NS3 pod-security.kubernetes.io/enforce=restricted     # nothing is changed
#  -> Warning: existing pods in namespace "$NS3" violate the new PodSecurity enforce level "restricted:latest"
#  -> Warning: $BAD_A ...   Warning: $BAD_B ...
printf '%s\n' $BAD_A $BAD_B | sort > $W/violating.txt
INNER
)
$( [[ $MODE == rep ]] && echo "@@ _ps_fixed _ps_nolabel _ps_others" && echo "kubectl -n $NS3 delete pod $BAD_A --force && kubectl -n $NS3 apply -f <compliant pod yaml>     # a pod's securityContext cannot be edited in place" )
EOF
}
