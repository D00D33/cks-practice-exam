# shellcheck shell=bash
TITLE="Lock down a three-tier namespace with NetworkPolicies"
DOMAIN=CS
TOOLS=(kubectl)
TOPICS=(netpol)
POINTS=10
PARAMS=(TAG NS T1 T2 T3 P2 P3 REQ LEFT ZONE)
STUDY=("NetworkPolicy|https://kubernetes.io/docs/concepts/services-networking/network-policies/" "Network policy recipes (deny all, DNS egress)|https://kubernetes.io/docs/concepts/services-networking/network-policies/#default-policies" "Declare Network Policy|https://kubernetes.io/docs/tasks/administer-cluster/declare-network-policy/" "Selecting namespaces and pods (AND vs OR in from/to)|https://kubernetes.io/docs/concepts/services-networking/network-policies/#behavior-of-to-and-from-selectors")

# T1 = entry tier, T2 = middle tier (listens on P2), T3 = data tier (listens on P3)
# LEFT = which leftover allow-all policy exists: ingress | egress | both
# REQ  = 3 of: in2 (T2 <- T1)  in3 (T3 <- T2)  eg1 (T1 -> T2)  eg2 (T2 -> T3)  ext (T1 <- namespaces labelled zone=ZONE)
q_params() {
  local sets=("web api db" "frontend backend database" "ui service store") _set
  hex TAG 4; pick NS shop billing orders ledger; NS=$NS-$TAG
  pick _set "${sets[@]}"; read -r T1 T2 T3 <<< "$_set"
  rint P2 3000 6999; rint P3 7000 9999
  pick LEFT ingress egress both
  pick ZONE edge partner dmz
  pickset REQ 3 in2 in3 eg1 eg2 ext
}

q_setup() {
  k create ns "$NS"
  k -n "$NS" run "$T1" --image=nginx:1.25-alpine --port=80 --labels=tier="$T1"
  k -n "$NS" run "$T2" --image=nginx:1.25-alpine --port="$P2" --labels=tier="$T2"
  k -n "$NS" run "$T3" --image=nginx:1.25-alpine --port="$P3" --labels=tier="$T3"
  k -n "$NS" run batch --image=busybox:1.36 --labels=tier=batch -- sleep 1d
  if has REQ ext; then
    k create ns "$NS-ext"
    k label ns "$NS-ext" zone="$ZONE"
  fi
  if [[ $LEFT == ingress || $LEFT == both ]]; then
    cat <<EOF | k apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: temporary-open, namespace: $NS}
spec:
  podSelector: {}
  policyTypes: [Ingress]
  ingress:
  - {}
EOF
  fi
  if [[ $LEFT == egress || $LEFT == both ]]; then
    cat <<EOF | k apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: temporary-egress, namespace: $NS}
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
  - {}
EOF
  fi
}
q_cleanup() { k delete ns "$NS-ext" --wait=false --ignore-not-found; default_cleanup; }

q_task() {
  local n=3
  echo "Namespace: $NS has pods labelled tier=$T1 (listens 80), tier=$T2 (listens $P2), tier=$T3 (listens $P3) and a tier=batch pod."
  case $LEFT in
    ingress) echo "A leftover policy allows ALL ingress to every pod." ;;
    egress) echo "A leftover policy allows ALL egress from every pod." ;;
    both) echo "Two leftover policies allow ALL ingress and ALL egress." ;;
  esac
  cat <<EOF

Create/modify NetworkPolicies in $NS so that, in total:
EOF
  case $LEFT in
    ingress) echo "  1. The leftover policy that allows all ingress is deleted." ;;
    egress) echo "  1. The leftover policy that allows all egress is deleted." ;;
    both) echo "  1. Both leftover allow-all policies (ingress and egress) are deleted." ;;
  esac
  cat <<EOF
  2. default-deny: every pod in the namespace denies ALL ingress and ALL egress.
  3. allow-dns: every pod may send egress to namespace kube-system on port 53
     (both UDP and TCP) and nothing else.
EOF
  has REQ in2 && { n=$((n + 1)); echo "  $n. $T2-from-$T1: pods tier=$T2 accept ingress ONLY from pods tier=$T1 on TCP $P2."; }
  has REQ in3 && { n=$((n + 1)); echo "  $n. $T3-from-$T2: pods tier=$T3 accept ingress ONLY from pods tier=$T2 on TCP $P3."; }
  has REQ eg1 && { n=$((n + 1)); echo "  $n. $T1-egress: pods tier=$T1 may send egress ONLY to pods tier=$T2 on TCP $P2 (their DNS lookups are already covered by allow-dns)."; }
  has REQ eg2 && { n=$((n + 1)); echo "  $n. $T2-egress: pods tier=$T2 may send egress ONLY to pods tier=$T3 on TCP $P3 (DNS is covered by allow-dns)."; }
  has REQ ext && { n=$((n + 1)); echo "  $n. $T1-from-zone: pods tier=$T1 accept ingress ONLY from pods in namespaces labelled zone=$ZONE (a namespaceSelector on its own, any pod in those namespaces) on TCP 80."; }
  cat <<EOF
Use exactly the policy names given above (default-deny, allow-dns, ...).
Every policy from item 4 on must contain a single rule; do not give any tier more access than listed.
Inspect the result with kubectl get netpol -n $NS -o yaml.
EOF
}

_np() { k -n "$NS" get netpol "$1" -o json; }
_np_old() { k -n "$NS" get netpol -o json | jq -e 'any(.items[]; .metadata.name == "default-deny") and ([.items[] | select(any(.spec.ingress[]?; . == {}) or any(.spec.egress[]?; . == {}))] | length == 0)'; }
_np_deny() { _np default-deny | jq -e '(.spec.podSelector == {}) and (((.spec.policyTypes // []) | sort) == ["Egress","Ingress"]) and ((.spec.ingress // []) | length == 0) and ((.spec.egress // []) | length == 0)'; }
_np_dns() { _np allow-dns | jq -e '.spec.podSelector == {} and ((.spec.ingress // []) | length == 0) and (.spec.egress | length) >= 1
   and all(.spec.egress[]; any(.to[]?; .namespaceSelector.matchLabels["kubernetes.io/metadata.name"] == "kube-system"))
   and ([.spec.egress[].ports[]? | select(.port == 53) | (.protocol // "TCP")] | sort) == ["TCP","UDP"]'; }
_np_in() { _np "$1" | jq -e --arg t "$2" --arg f "$3" --arg p "$4" '
  .spec.podSelector.matchLabels.tier == $t and ((.spec.egress // []) | length == 0) and (.spec.ingress | length) == 1
  and ([.spec.ingress[0].from[]?] | length) == 1 and .spec.ingress[0].from[0].podSelector.matchLabels.tier == $f
  and ([.spec.ingress[0].ports[]?] | length) == 1 and (.spec.ingress[0].ports[0].port | tostring) == $p and ((.spec.ingress[0].ports[0].protocol // "TCP") == "TCP")'; }
_np_eg() { _np "$1" | jq -e --arg t "$2" --arg to "$3" --arg p "$4" '
  .spec.podSelector.matchLabels.tier == $t and ((.spec.ingress // []) | length == 0) and (.spec.egress | length) == 1
  and ([.spec.egress[0].to[]?] | length) == 1 and .spec.egress[0].to[0].podSelector.matchLabels.tier == $to
  and ([.spec.egress[0].ports[]?] | length) == 1 and (.spec.egress[0].ports[0].port | tostring) == $p and ((.spec.egress[0].ports[0].protocol // "TCP") == "TCP")'; }
_np_ext() { _np "$T1-from-zone" | jq -e --arg t "$T1" --arg z "$ZONE" '
  .spec.podSelector.matchLabels.tier == $t and ((.spec.egress // []) | length == 0) and (.spec.ingress | length) == 1
  and ([.spec.ingress[0].from[]?] | length) == 1 and .spec.ingress[0].from[0].namespaceSelector.matchLabels.zone == $z
  and (.spec.ingress[0].from[0].podSelector == null)
  and ([.spec.ingress[0].ports[]?] | length) == 1 and (.spec.ingress[0].ports[0].port | tostring) == "80" and ((.spec.ingress[0].ports[0].protocol // "TCP") == "TCP")'; }
q_check() {
  chk 1 "leftover allow-all policy/policies ($LEFT) deleted, default-deny in place" _np_old
  chk 1 "default-deny: all pods, Ingress + Egress, no rules" _np_deny
  chk 2 "allow-dns: kube-system port 53 UDP+TCP for all pods" _np_dns
  has REQ in2 && chk 2 "$T2-from-$T1: only tier=$T1 -> tier=$T2 TCP $P2, single rule" _np_in "$T2-from-$T1" "$T2" "$T1" "$P2"
  has REQ in3 && chk 2 "$T3-from-$T2: only tier=$T2 -> tier=$T3 TCP $P3, single rule" _np_in "$T3-from-$T2" "$T3" "$T2" "$P3"
  has REQ eg1 && chk 2 "$T1-egress: tier=$T1 egress only to tier=$T2 TCP $P2" _np_eg "$T1-egress" "$T1" "$T2" "$P2"
  has REQ eg2 && chk 2 "$T2-egress: tier=$T2 egress only to tier=$T3 TCP $P3" _np_eg "$T2-egress" "$T2" "$T3" "$P3"
  has REQ ext && chk 2 "$T1-from-zone: only namespaces labelled zone=$ZONE -> tier=$T1 TCP 80, single rule" _np_ext
  return 0
}

q_solution() {
  cat <<EOF
This run: leftover=$LEFT, extra policies [$REQ]
@@ _np_old
kubectl -n $NS get netpol        # delete every leftover allow-all policy (temporary-open / temporary-egress)
kubectl -n $NS delete netpol temporary-open temporary-egress --ignore-not-found
@@ _np_old _np_deny
kubectl apply -f - <<YAML
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: default-deny, namespace: $NS}
spec: {podSelector: {}, policyTypes: [Ingress, Egress]}
YAML
@@ _np_dns
kubectl apply -f - <<YAML
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: allow-dns, namespace: $NS}
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
  - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: kube-system}}}]
    ports: [{protocol: UDP, port: 53}, {protocol: TCP, port: 53}]
YAML
EOF
  has REQ in2 && cat <<EOF
@@ _np_in
# in2
kubectl apply -f - <<YAML
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: $T2-from-$T1, namespace: $NS}
spec:
  podSelector: {matchLabels: {tier: $T2}}
  policyTypes: [Ingress]
  ingress:
  - from: [{podSelector: {matchLabels: {tier: $T1}}}]
    ports: [{protocol: TCP, port: $P2}]
YAML
EOF
  has REQ in3 && cat <<EOF
@@ _np_in
# in3
kubectl apply -f - <<YAML
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: $T3-from-$T2, namespace: $NS}
spec:
  podSelector: {matchLabels: {tier: $T3}}
  policyTypes: [Ingress]
  ingress:
  - from: [{podSelector: {matchLabels: {tier: $T2}}}]
    ports: [{protocol: TCP, port: $P3}]
YAML
EOF
  has REQ eg1 && cat <<EOF
@@ _np_eg
# eg1
kubectl apply -f - <<YAML
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: $T1-egress, namespace: $NS}
spec:
  podSelector: {matchLabels: {tier: $T1}}
  policyTypes: [Egress]
  egress:
  - to: [{podSelector: {matchLabels: {tier: $T2}}}]
    ports: [{protocol: TCP, port: $P2}]
YAML
EOF
  has REQ eg2 && cat <<EOF
@@ _np_eg
# eg2
kubectl apply -f - <<YAML
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: $T2-egress, namespace: $NS}
spec:
  podSelector: {matchLabels: {tier: $T2}}
  policyTypes: [Egress]
  egress:
  - to: [{podSelector: {matchLabels: {tier: $T3}}}]
    ports: [{protocol: TCP, port: $P3}]
YAML
EOF
  has REQ ext && cat <<EOF
@@ _np_ext
# ext   (a namespaceSelector alone matches ALL pods of those namespaces; adding a podSelector in the same list item would AND them)
kubectl apply -f - <<YAML
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: $T1-from-zone, namespace: $NS}
spec:
  podSelector: {matchLabels: {tier: $T1}}
  policyTypes: [Ingress]
  ingress:
  - from: [{namespaceSelector: {matchLabels: {zone: $ZONE}}}]
    ports: [{protocol: TCP, port: 80}]
YAML
EOF
  return 0
}
