# shellcheck shell=bash
TITLE="Istio: sidecar injection and strict mutual TLS between pods"
DOMAIN=MMV
TOOLS=(kubectl)
TOPICS=(istio mtls encryption)
POINTS=9
PARAMS=(TAG NS API CLI LEG BAT SCOPE REQ)
HILITE=(istio-proxy istio-injection)
STUDY=("Istio: sidecar injection|https://istio.io/latest/docs/setup/additional-setup/sidecar-injection/" "Istio: PeerAuthentication (mTLS modes, workload and port scope)|https://istio.io/latest/docs/reference/config/security/peer_authentication/" "Istio: mutual TLS migration|https://istio.io/latest/docs/tasks/security/authentication/mtls-migration/" "Kubernetes: encrypting data in transit (CKS curriculum: pod-to-pod encryption)|https://kubernetes.io/docs/tasks/administer-cluster/securing-a-cluster/")

# Offered only where Istio is installed (install.sh --with-istio, or your own install): CRD + istiod.
q_available() { k get crd peerauthentications.security.istio.io >/dev/null 2>&1 && k -n istio-system get deploy istiod >/dev/null 2>&1; }

# SCOPE = ns (every workload of the namespace) | wl (only the Deployment $API)
# REQ   = 2 of 3 extras: legacy (an injected workload that must keep accepting plain text)  nomesh (a Deployment that must stay out of the mesh)  ev (evidence file)
q_params() {
  hex TAG 4; pick NS payments shop orders; NS=$NS-$TAG
  pick API catalog inventory pricing; pick CLI frontend checkout storefront; pick LEG legacy-feed partner-sync; pick BAT report-job nightly-batch
  pick SCOPE ns wl
  pickset REQ 2 legacy nomesh ev
}

q_setup() {
  mkdir -p "$W"
  local ns
  for ns in "$NS" "plain-$TAG" "other-$TAG"; do k create ns "$ns"; done
  k -n "plain-$TAG" run probe --image=busybox:1.36 -- sleep 1d
  k -n "other-$TAG" create deploy "$API" --image=nginx:1.25-alpine --port=80
  k -n "other-$TAG" expose deploy "$API" --port=80
  k -n "$NS" create deploy "$API" --image=nginx:1.25-alpine --port=80
  k -n "$NS" expose deploy "$API" --port=80
  k -n "$NS" create deploy "$CLI" --image=busybox:1.36 -- sleep 1d
  if has REQ legacy; then k -n "$NS" create deploy "$LEG" --image=nginx:1.25-alpine --port=80; k -n "$NS" expose deploy "$LEG" --port=80; fi
  has REQ nomesh && k -n "$NS" create deploy "$BAT" --image=busybox:1.36 -- sleep 1d
  # baseline: mesh-wide policies that exist before the exam (must not change)
  k -n istio-system get peerauthentication -o name 2>/dev/null | wc -l | tr -d ' ' > "$W/.pa0"
  local d; for d in "$API" "$CLI"; do dep_ready "$NS" "$d"; done
  k -n "plain-$TAG" wait --for=condition=Ready pod/probe --timeout=60s >/dev/null 2>&1 || true
}
q_cleanup() { k delete ns "plain-$TAG" "other-$TAG" --wait=false --ignore-not-found; default_cleanup; }

q_task() {
  local n=2 scope extra=""
  if [[ $SCOPE == ns ]]; then scope="Every workload in $NS must accept only mutual-TLS traffic (strict mTLS)."
  else scope="Only the workload $API (the pods labelled app=$API) must accept only mutual-TLS traffic
     (strict mTLS); the other workloads in $NS keep accepting plain traffic."; fi
  has REQ legacy && { n=$((n + 1)); extra+="  $n. Deployment $LEG (Service $LEG, port 80) belongs to the mesh as well, but must keep accepting plain-text
     connections from clients outside the mesh."$'\n'; }
  has REQ nomesh && { n=$((n + 1)); extra+="  $n. Deployment $BAT must not get a sidecar."$'\n'; }
  has REQ ev && { n=$((n + 1)); extra+="  $n. Write the names of all pods in $NS that run an istio-proxy container, sorted, one per line, to
     $W/sidecars.txt"$'\n'; }
  cat <<EOF
Istio is installed in this cluster. Namespace $NS runs the Deployments $API (Service $API, port 80) and
$CLI (a client of $API); they have no sidecars yet.

  1. Turn on automatic sidecar injection for namespace $NS and make sure the pods that already run there
     get their sidecar.
  2. $scope
     Afterwards a plain HTTP request from a pod outside the mesh (for example the pod "probe" in namespace
     plain-$TAG) to http://$API.$NS must fail, while $CLI can still reach $API.
$extra
EOF
}

# ---- helpers ----
_plain() { k -n "plain-$TAG" exec probe -- wget -q -O- -T 4 "http://$1.$2:80"; }          # plain request from outside the mesh
_has_proxy() {   # _has_proxy NS DEP : the live pods of the Deployment all carry an istio-proxy container (sidecar or native sidecar)
  local sel; sel=$(k -n "$1" get deploy "$2" -o json | jq -r '.spec.selector.matchLabels | to_entries | map("\(.key)=\(.value)") | join(",")') && [[ -n $sel ]] || return 1
  k -n "$1" get pods -l "$sel" -o json | jq -e '[.items[] | select(.metadata.deletionTimestamp == null)] | length > 0 and all(.[]; ([.spec.containers[].name, (.spec.initContainers // [] | .[].name)] | index("istio-proxy")) != null)'
}
_no_proxy() {
  local sel; sel=$(k -n "$1" get deploy "$2" -o json | jq -r '.spec.selector.matchLabels | to_entries | map("\(.key)=\(.value)") | join(",")') && [[ -n $sel ]] || return 1
  k -n "$1" get pods -l "$sel" -o json | jq -e '[.items[] | select(.metadata.deletionTimestamp == null)] | length > 0 and all(.[]; ([.spec.containers[].name, (.spec.initContainers // [] | .[].name)] | index("istio-proxy")) == null)'
}
_no_plain() { ! _plain "$1" "$2"; }
_other_ok() { _plain "$API" "other-$TAG" >/dev/null; }                                    # the untouched namespace still answers plain requests

_lbl() { k get ns "$NS" -o json | jq -e '.metadata.labels | (."istio-injection" == "enabled") or ((."istio.io/rev" // "") != "")'; }
_sidecars() { dep_ready "$NS" "$API" && dep_ready "$NS" "$CLI" && _has_proxy "$NS" "$API" && _has_proxy "$NS" "$CLI"; }
_pa_ok() {
  k -n "$NS" get peerauthentication -o json | jq -e --arg api "$API" --arg scope "$SCOPE" '
    def strict: .spec.mtls.mode == "STRICT";
    def nsw: ((.spec.selector.matchLabels // {}) | length) == 0;
    def forapi: ((.spec.selector.matchLabels // {}) | to_entries | any(.value == $api));
    if $scope == "ns" then any(.items[]; nsw and strict)
    else any(.items[]; forapi and strict) and (any(.items[]; nsw and strict) | not) end'
}
_blocked() { _other_ok && wait_for 45 _no_plain "$API" "$NS"; }
_mesh_ok() { _has_proxy "$NS" "$CLI" && wait_for 30 k -n "$NS" exec "deploy/$CLI" -c busybox -- wget -q -O- -T 4 "http://$API"; }
_scope() {
  [[ $(k -n istio-system get peerauthentication -o name 2>/dev/null | wc -l | tr -d ' ') == "$(cat "$W/.pa0" 2>/dev/null)" ]] &&
  [[ $(k get ns "other-$TAG" -o json | jq -r '.metadata.labels["istio-injection"] // "none"') == none ]] &&
  _no_proxy "other-$TAG" "$API" && [[ -z $(k -n "other-$TAG" get peerauthentication -o name 2>/dev/null) ]] && _other_ok
}
_leg() { dep_ready "$NS" "$LEG" && _has_proxy "$NS" "$LEG" && wait_for 45 _plain "$LEG" "$NS"; }
_nomesh() { dep_ready "$NS" "$BAT" && _no_proxy "$NS" "$BAT"; }
_ev() {
  [[ -s $W/sidecars.txt ]] || return 1
  [[ $(tr -d '\r' < "$W/sidecars.txt" | sed '/^$/d') == "$(k -n "$NS" get pods -o json | jq -r '.items[] | select(.metadata.deletionTimestamp == null) | select([.spec.containers[].name, (.spec.initContainers // [] | .[].name)] | index("istio-proxy")) | .metadata.name' | tr -d '\r' | sort)" ]]
}

q_check() {
  chk 1 "namespace $NS has automatic injection enabled" _lbl
  chk 2 "$API and $CLI run with the istio-proxy sidecar (pods were restarted)" _sidecars
  if [[ $SCOPE == ns ]]; then chk 2 "a namespace-wide PeerAuthentication in $NS with mode STRICT" _pa_ok
  else chk 2 "a PeerAuthentication selecting $API with mode STRICT, and no namespace-wide STRICT" _pa_ok; fi
  chk 2 "a plain request from outside the mesh to $API.$NS is refused" _blocked
  chk 1 "$CLI (in the mesh) can still reach $API" _mesh_ok
  chk 1 "nothing mesh-wide or in other-$TAG was changed" _scope
  has REQ legacy && chk 2 "$LEG has a sidecar and still answers plain requests from outside the mesh" _leg
  has REQ nomesh && chk 1 "$BAT is running without a sidecar" _nomesh
  has REQ ev && chk 1 "sidecars.txt lists exactly the pods with an istio-proxy container" _ev
  return 0
}

q_solution() {
  cat <<EOF
@@ _lbl
kubectl label ns $NS istio-injection=enabled
@@ _sidecars _mesh_ok _leg _nomesh _ev
# injection happens only when a pod is created: restart what is already running
kubectl -n $NS rollout restart deploy $API $CLI$( has REQ legacy && echo " $LEG" )$( has REQ nomesh && echo "
# $BAT must NOT be restarted into the mesh - or first add to its pod template (kubectl -n $NS edit deploy $BAT):
#   spec.template.metadata.annotations: sidecar.istio.io/inject: \"false\"" )
@@ _pa_ok _blocked
$( [[ $SCOPE == ns ]] && echo "kubectl apply -f - <<YAML
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: {name: default, namespace: $NS}
spec:
  mtls: {mode: STRICT}                 # no selector = the whole namespace
YAML" || echo "kubectl apply -f - <<YAML
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: {name: $API-strict, namespace: $NS}
spec:
  selector: {matchLabels: {app: $API}}
  mtls: {mode: STRICT}                 # only this workload; do not add a namespace-wide STRICT policy
YAML" )
EOF
  if has REQ legacy; then
    cat <<EOF
@@ _leg
$( [[ $SCOPE == ns ]] && echo "kubectl apply -f - <<YAML
apiVersion: security.istio.io/v1
kind: PeerAuthentication
metadata: {name: $LEG-permissive, namespace: $NS}
spec:
  selector: {matchLabels: {app: $LEG}}
  mtls: {mode: PERMISSIVE}             # a workload policy overrides the namespace-wide one
YAML" || echo "# nothing extra: with a workload-scoped STRICT policy on $API the other workloads already accept plain text (do not add a namespace-wide STRICT)" )
EOF
  fi
  has REQ ev && cat <<EOF
@@ _ev
kubectl -n $NS get pods -o custom-columns=N:.metadata.name,C:.spec.containers[*].name,I:.spec.initContainers[*].name --no-headers | grep istio-proxy | awk '{print \$1}' | sort > $W/sidecars.txt
EOF
  cat <<EOF
@@ _scope
# no PeerAuthentication in istio-system (that is mesh-wide) and no label on other-$TAG
@@ *
# this run: scope=$SCOPE  extras: $REQ
EOF
}
