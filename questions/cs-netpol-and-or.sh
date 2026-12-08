# shellcheck shell=bash
TITLE="NetworkPolicy from-rules: AND vs OR, namespace labels and an ipBlock exception"
DOMAIN=CS
TOOLS=(kubectl)
TOPICS=(netpol)
POINTS=10
PARAMS=(TAG NS NS2 NS3 DB CLIENT PORT ENV A B MPORT)
STUDY=("Network Policies|https://kubernetes.io/docs/concepts/services-networking/network-policies/" "Behavior of to and from selectors|https://kubernetes.io/docs/concepts/services-networking/network-policies/#behavior-of-to-and-from-selectors" "Network Policy: ipBlock|https://kubernetes.io/docs/concepts/services-networking/network-policies/#networkpolicy-resource" "Labels and selectors|https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/")

q_params() {
  hex TAG 4; pick NS data ledger vault; NS=$NS-$TAG; NS2=clients-$TAG; NS3=partners-$TAG; pick DB db postgres store; pick CLIENT api worker reader
  rint PORT 5000 6999; pick ENV prod live; rint A 16 31; rint B 1 250; rint MPORT 9100 9199
}

q_setup() {
  k create ns "$NS"; k create ns "$NS2"; k create ns "$NS3"
  k label ns "$NS3" env=partner     # already labelled, with a different value
  k -n "$NS" run "$DB" --image=nginx:1.25-alpine --labels="app=$DB" --port="$PORT"
  k -n "$NS" run "$CLIENT-local" --image=busybox:1.36 --labels="role=$CLIENT" -- sleep 1d
  k -n "$NS2" run "$CLIENT" --image=busybox:1.36 --labels="role=$CLIENT" -- sleep 1d
  k -n "$NS2" run other --image=busybox:1.36 --labels="role=other" -- sleep 1d
  k -n "$NS3" run "$CLIENT" --image=busybox:1.36 --labels="role=$CLIENT" -- sleep 1d
  cat <<EOF | k apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: default-deny-ingress, namespace: $NS}
spec: {podSelector: {}, policyTypes: [Ingress]}
EOF
}

q_task() {
  cat <<EOF
Namespace $NS runs pod "$DB" (label app=$DB, listening on TCP $PORT) behind a default-deny
ingress policy. Namespaces $NS2 and $NS3 contain pods labelled role=$CLIENT (and $NS also has one).

Create ONE NetworkPolicy named "$DB-allow" in $NS for the pod(s) app=$DB, ingress only, that allows:
  1. TCP $PORT from pods labelled role=$CLIENT that run in namespaces labelled env=$ENV.
     (Only $NS2 is meant to qualify - make that true by labelling; $NS3 is a different environment
     and the role=$CLIENT pod in $NS itself must NOT get access.)
  2. TCP $MPORT from the address range 10.$A.0.0/16, except 10.$A.$B.0/24.
Nothing else may be allowed, and the existing default-deny policy must stay.
EOF
}

_label() { [[ $(k get ns "$NS2" -o jsonpath='{.metadata.labels.env}') == "$ENV" && $(k get ns "$NS3" -o jsonpath='{.metadata.labels.env}') != "$ENV" && $(k get ns "$NS" -o jsonpath='{.metadata.labels.env}') != "$ENV" ]]; }
_sel() { k -n "$NS" get netpol "$DB-allow" -o json | jq -e --arg d "$DB" '.spec.podSelector.matchLabels.app == $d and (.spec.policyTypes | index("Ingress") != null) and ((.spec.egress // []) | length == 0)'; }
_and() { k -n "$NS" get netpol "$DB-allow" -o json | jq -e --arg e "$ENV" --arg c "$CLIENT" --arg p "$PORT" '
   any(.spec.ingress[]?; ((.from // []) | length) == 1 and .from[0].namespaceSelector.matchLabels.env == $e and .from[0].podSelector.matchLabels.role == $c
      and ((.ports // []) | length) == 1 and (.ports[0].port | tostring) == $p and ((.ports[0].protocol // "TCP") == "TCP"))'; }
_ip() { k -n "$NS" get netpol "$DB-allow" -o json | jq -e --arg cidr "10.$A.0.0/16" --arg ex "10.$A.$B.0/24" --arg p "$MPORT" '
   any(.spec.ingress[]?; ((.from // []) | length) == 1 and .from[0].ipBlock.cidr == $cidr and (.from[0].ipBlock.except == [$ex])
      and ((.ports // []) | length) == 1 and (.ports[0].port | tostring) == $p and ((.ports[0].protocol // "TCP") == "TCP"))'; }
_only() { k -n "$NS" get netpol "$DB-allow" -o json | jq -e '(.spec.ingress | length) == 2 and all(.spec.ingress[]; (.from // []) | length == 1)'; }
_deny() { k -n "$NS" get netpol default-deny-ingress -o json | jq -e '(.spec.podSelector == {}) and ((.spec.ingress // []) | length == 0)'; }
q_check() {
  chk 2 "namespace $NS2 labelled env=$ENV; $NS3 and $NS are not" _label
  chk 1 "policy $DB-allow selects app=$DB, Ingress only" _sel
  chk 3 "rule 1: ONE from-element with namespaceSelector env=$ENV AND podSelector role=$CLIENT, TCP $PORT" _and
  chk 2 "rule 2: ipBlock 10.$A.0.0/16 except 10.$A.$B.0/24 on TCP $MPORT" _ip
  chk 1 "exactly two rules, no extra from-elements" _only
  chk 1 "default-deny-ingress kept" _deny
}

q_solution() {
  cat <<EOF
@@ _label
kubectl label ns $NS2 env=$ENV
@@ _sel _and _ip _only _deny
kubectl -n $NS apply -f - <<YAML
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: $DB-allow}
spec:
  podSelector: {matchLabels: {app: $DB}}
  policyTypes: [Ingress]
  ingress:
  - from:
    - namespaceSelector: {matchLabels: {env: $ENV}}      # same list item (no leading "-" before podSelector) = AND
      podSelector: {matchLabels: {role: $CLIENT}}
    ports: [{protocol: TCP, port: $PORT}]
  - from:
    - ipBlock: {cidr: 10.$A.0.0/16, except: [10.$A.$B.0/24]}
    ports: [{protocol: TCP, port: $MPORT}]
YAML
# TRAP: "- namespaceSelector" followed by "- podSelector" would be OR: every pod in env=$ENV namespaces
# plus every role=$CLIENT pod in $NS itself. Also $NS3 already has env=partner - do not relabel it.
EOF
}
