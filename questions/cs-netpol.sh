# shellcheck shell=bash
TITLE="Lock down a three-tier namespace with NetworkPolicies"
DOMAIN=CS
POINTS=10
PARAMS=(TAG NS T1 T2 T3 P2 P3)
STUDY=("NetworkPolicy|https://kubernetes.io/docs/concepts/services-networking/network-policies/" "Network policy recipes (deny all, DNS egress)|https://kubernetes.io/docs/concepts/services-networking/network-policies/#default-policies")

# T1 = entry tier, T2 = middle tier (listens on P2), T3 = data tier (listens on P3)
q_params() {
  local sets=("web api db" "frontend backend database" "ui service store") _set
  hex TAG 4; pick NS shop billing orders ledger; NS=$NS-$TAG
  pick _set "${sets[@]}"; read -r T1 T2 T3 <<< "$_set"
  rint P2 3000 6999; rint P3 7000 9999
}

q_setup() {
  k create ns "$NS"
  k -n "$NS" run "$T1" --image=nginx:1.25-alpine --port=80 --labels=tier="$T1"
  k -n "$NS" run "$T2" --image=nginx:1.25-alpine --port="$P2" --labels=tier="$T2"
  k -n "$NS" run "$T3" --image=nginx:1.25-alpine --port="$P3" --labels=tier="$T3"
  k -n "$NS" run batch --image=busybox:1.36 --labels=tier=batch -- sleep 1d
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
}

q_task() {
  cat <<EOF
Namespace: $NS has pods labelled tier=$T1 (listens 80), tier=$T2 (listens $P2),
tier=$T3 (listens $P3) and a tier=batch pod. A leftover policy opens everything.

Create/modify NetworkPolicies in $NS so that, in total:
  1. The leftover policy that allows all ingress is deleted.
  2. default-deny: every pod in the namespace denies ALL ingress and ALL egress.
  3. allow-dns: every pod may send egress to namespace kube-system on port 53
     (both UDP and TCP) and nothing else.
  4. $T2-from-$T1: pods tier=$T2 accept ingress ONLY from pods tier=$T1 on TCP $P2.
  5. $T3-from-$T2: pods tier=$T3 accept ingress ONLY from pods tier=$T2 on TCP $P3.
  6. $T1-egress: pods tier=$T1 may send egress ONLY to pods tier=$T2 on TCP $P2
     (their DNS lookups are already covered by allow-dns).
Use exactly the policy names given above (default-deny, allow-dns, ...).
Each of 4-6 must contain a single rule; do not give any tier more access than listed.
EOF
}

_np() { k -n "$NS" get netpol "$1" -o json; }
_np_old() { [[ -z $(k -n "$NS" get netpol -o json | jq -r '.items[] | select(any(.spec.ingress[]?; . == {})) | .metadata.name') ]]; }
_np_deny() { _np default-deny | jq -e '(.spec.podSelector == {}) and (((.spec.policyTypes // []) | sort) == ["Egress","Ingress"]) and ((.spec.ingress // []) | length == 0) and ((.spec.egress // []) | length == 0)'; }
_np_dns() { _np allow-dns | jq -e '.spec.podSelector == {} and ((.spec.ingress // []) | length == 0) and (.spec.egress | length) >= 1
   and all(.spec.egress[]; any(.to[]?; .namespaceSelector.matchLabels["kubernetes.io/metadata.name"] == "kube-system"))
   and ([.spec.egress[].ports[]? | select(.port == 53) | (.protocol // "TCP")] | sort) == ["TCP","UDP"]'; }
_np_in() { _np "$1" | jq -e --arg t "$2" --arg f "$3" --arg p "$4" '
  .spec.podSelector.matchLabels.tier == $t and ((.spec.egress // []) | length == 0) and (.spec.ingress | length) == 1
  and ([.spec.ingress[0].from[]?] | length) == 1 and .spec.ingress[0].from[0].podSelector.matchLabels.tier == $f
  and ([.spec.ingress[0].ports[]?] | length) == 1 and (.spec.ingress[0].ports[0].port | tostring) == $p and ((.spec.ingress[0].ports[0].protocol // "TCP") == "TCP")'; }
_np_eg() { _np "$T1-egress" | jq -e --arg t "$T1" --arg to "$T2" --arg p "$P2" '
  .spec.podSelector.matchLabels.tier == $t and ((.spec.ingress // []) | length == 0) and (.spec.egress | length) == 1
  and ([.spec.egress[0].to[]?] | length) == 1 and .spec.egress[0].to[0].podSelector.matchLabels.tier == $to
  and ([.spec.egress[0].ports[]?] | length) == 1 and (.spec.egress[0].ports[0].port | tostring) == $p'; }
q_check() {
  chk 1 "leftover allow-all ingress policy deleted" _np_old
  chk 1 "default-deny: all pods, Ingress + Egress, no rules" _np_deny
  chk 2 "allow-dns: kube-system port 53 UDP+TCP for all pods" _np_dns
  chk 2 "$T2-from-$T1: only tier=$T1 -> tier=$T2 TCP $P2, single rule" _np_in "$T2-from-$T1" "$T2" "$T1" "$P2"
  chk 2 "$T3-from-$T2: only tier=$T2 -> tier=$T3 TCP $P3, single rule" _np_in "$T3-from-$T2" "$T3" "$T2" "$P3"
  chk 2 "$T1-egress: tier=$T1 egress only to tier=$T2 TCP $P2" _np_eg
}

q_solution() {
  cat <<EOF
kubectl -n $NS delete netpol temporary-open
kubectl apply -f - <<YAML
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: default-deny, namespace: $NS}
spec: {podSelector: {}, policyTypes: [Ingress, Egress]}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: allow-dns, namespace: $NS}
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
  - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: kube-system}}}]
    ports: [{protocol: UDP, port: 53}, {protocol: TCP, port: 53}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: $T2-from-$T1, namespace: $NS}
spec:
  podSelector: {matchLabels: {tier: $T2}}
  policyTypes: [Ingress]
  ingress:
  - from: [{podSelector: {matchLabels: {tier: $T1}}}]
    ports: [{protocol: TCP, port: $P2}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: $T3-from-$T2, namespace: $NS}
spec:
  podSelector: {matchLabels: {tier: $T3}}
  policyTypes: [Ingress]
  ingress:
  - from: [{podSelector: {matchLabels: {tier: $T2}}}]
    ports: [{protocol: TCP, port: $P3}]
---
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
}
