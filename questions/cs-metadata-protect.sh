# shellcheck shell=bash
TITLE="Protect the cloud metadata endpoint with an egress NetworkPolicy (ipBlock except)"
DOMAIN=CS
TOOLS=(kubectl)
TOPICS=(netpol egress)
POINTS=8
PARAMS=(TAG NS WEB API WRK AGENT LK LV LO SCOPE REQ MGMT MIP LEFT LEFTF)
HILITE=(169.254.169.254 ipBlock except)
STUDY=("Network Policies (egress, ipBlock and except)|https://kubernetes.io/docs/concepts/services-networking/network-policies/" "NetworkPolicy resource: ipBlock, podSelector, matchExpressions|https://kubernetes.io/docs/concepts/services-networking/network-policies/#networkpolicy-resource" "Securing a cluster (restrict access to the cloud metadata API)|https://kubernetes.io/docs/tasks/administer-cluster/securing-a-cluster/" "Security checklist (network access, nodes and metadata)|https://kubernetes.io/docs/concepts/security/security-checklist/" "Labels and selectors (set-based requirements: NotIn, DoesNotExist)|https://kubernetes.io/docs/concepts/overview/working-with-objects/labels/#set-based-requirement")

# Four Deployments in $NS: WEB (label $LK=$LO) and API, WRK, AGENT (label $LK=$LV); every pod also has app=<deployment name>.
# SCOPE = all (every pod must be blocked) | sel (only the pods labelled $LK=$LV; the others stay unrestricted)
# REQ   = 2 of 3: exc (the AGENT pods must still reach the metadata IP)  cidr (also block the management range MGMT)  trap (setup plants a leftover allow-all egress policy; NOT mentioned in the task)
q_params() {
  local a b
  hex TAG 4; pick NS platform billing ledger; NS=$NS-$TAG
  pick WEB shop-web portal storefront; pick API orders-api billing-api catalog-api; pick WRK batch-worker report-worker sync-worker
  pick AGENT metrics-agent node-exporter log-shipper
  pick LK tier layer segment; pick LV backend internal private; pick LO frontend public edge
  pick SCOPE all sel
  pickset REQ 2 exc cidr trap
  rint a 20 99; rint b 1 250; MGMT=10.$a.$b.0/24; MIP=10.$a.$b.5
  pick LEFT allow-all-egress egress-debug temp-egress-open; pick LEFTF empty cidr
}

_val() { [[ $1 == "$WEB" ]] && echo "$LO" || echo "$LV"; }

_dep() {
  cat <<EOF | k apply -f -
apiVersion: apps/v1
kind: Deployment
metadata: {name: $1, namespace: $NS, labels: {app: $1}}
spec:
  replicas: 1
  selector: {matchLabels: {app: $1}}
  template:
    metadata: {labels: {app: $1, $LK: $(_val "$1")}}
    spec:
      containers: [{name: main, image: "busybox:1.36", command: [sleep, 1d]}]
EOF
}

q_setup() {
  k create ns "$NS"
  local d; for d in "$WEB" "$API" "$WRK" "$AGENT"; do _dep "$d"; done
  cat <<EOF | k apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: $WEB-ingress, namespace: $NS}
spec:
  podSelector: {matchLabels: {app: $WEB}}
  policyTypes: [Ingress]
  ingress:
  - ports: [{protocol: TCP, port: 8080}]
EOF
  if has REQ trap; then
    local rule='{}'; [[ $LEFTF == cidr ]] && rule='{to: [{ipBlock: {cidr: 0.0.0.0/0}}]}'
    cat <<EOF | k apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: $LEFT, namespace: $NS}
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress: [$rule]
EOF
  fi
  for d in "$WEB" "$API" "$WRK" "$AGENT"; do dep_ready "$NS" "$d"; done
}

q_task() {
  local n=1 s
  if [[ $SCOPE == all ]]; then s="No pod in namespace $NS may be able to open connections to the cloud metadata service 169.254.169.254."
  else s="Pods labelled $LK=$LV must not be able to open connections to the cloud metadata service 169.254.169.254.
     Pods without that label must not be restricted by anything you create."; fi
  cat <<EOF
Namespace $NS runs the Deployments $WEB, $API, $WRK and $AGENT (every pod is labelled app=<Deployment name>;
$WEB also has $LK=$LO, the other three have $LK=$LV). The nodes run in a cloud: the instance metadata service at
169.254.169.254 hands out node credentials and must not be reachable from ordinary workloads.

Using kubectl, make the following true (NetworkPolicies are namespaced; name them as you like):
  1. $s
     Block the address with an egress rule that uses an ipBlock with an except list.
EOF
  has REQ exc && { n=$((n + 1)); echo "  $n. The pods labelled app=$AGENT are the cloud agent: they must keep reaching 169.254.169.254,
     while every other pod covered by item 1 must not."; }
  has REQ cidr && { n=$((n + 1)); echo "  $n. The pods that may not reach 169.254.169.254 must also be unable to reach the management network $MGMT."; }
  cat <<EOF

For every pod in $NS everything else must keep working: DNS lookups (CoreDNS in kube-system), connections to
other pods and to addresses on the internet. Do not change the four Deployments or the existing policy $WEB-ingress.
Inspect the result with kubectl get netpol -n $NS -o yaml.
EOF
}

# ---- offline evaluation of NetworkPolicy egress (no cluster traffic): which pod label sets can reach which destination ----
_J='
def ip2n: split(".") | map(tonumber) | .[0] * 16777216 + .[1] * 65536 + .[2] * 256 + .[3];
def inc($c; $ip): if ($c | contains(":")) then false else ($c | split("/")) as $p | pow(2; 32 - ($p[1] | tonumber)) as $s | ((($p[0] | ip2n) / $s) | floor) == ((($ip | ip2n) / $s) | floor) end;
def sel($l): ((.matchLabels // {}) | to_entries | all(.[]; $l[.key] == .value))
  and ((.matchExpressions // []) | all(.[]; . as $e | ($l[$e.key]) as $v
    | if $e.operator == "In" then ($v != null and any($e.values[]?; . == $v))
      elif $e.operator == "NotIn" then ($v == null or (any($e.values[]?; . == $v) | not))
      elif $e.operator == "Exists" then $v != null else $v == null end));
def peer($d; $ns): if .ipBlock != null then (inc(.ipBlock.cidr; $d.ip) and ((.ipBlock.except // []) | all(.[]; inc(.; $d.ip) | not)))
  elif ($d.pod | not) then false
  elif .namespaceSelector != null then ((.namespaceSelector | sel($d.nsl)) and (if .podSelector != null then (.podSelector | sel($d.pl)) else true end))
  elif .podSelector != null then ($d.ns == $ns and (.podSelector | sel($d.pl)))
  else false end;
def port_ok($d): (.port == null) or ((.port | type) == "number" and .port <= $d.port and $d.port <= (.endPort // .port));
def rule_ok($d; $ns): ((.ports // []) | (length == 0 or any(.[]; ((.protocol // "TCP") == $d.proto) and port_ok($d))))
  and ((.to // []) | (length == 0 or any(.[]; peer($d; $ns))));
def egr: ((.spec.policyTypes // (["Ingress"] + (if .spec.egress != null then ["Egress"] else [] end))) | any(. == "Egress"));
def picks($l): [.items[] | select(egr and (.spec.podSelector | sel($l)))];
def reach($l; $d; $ns): picks($l) as $ps | if ($ps | length) == 0 then true else any($ps[]; any(.spec.egress[]?; rule_ok($d; $ns))) end;
'
_dst() {
  case $1 in
    meta) echo '{"ip":"169.254.169.254","port":80,"proto":"TCP","pod":false}';;
    mgmt) echo "{\"ip\":\"$MIP\",\"port\":443,\"proto\":\"TCP\",\"pod\":false}";;
    pub)  echo '{"ip":"93.184.216.34","port":443,"proto":"TCP","pod":false}';;
    dnsu) echo '{"ip":"10.244.0.5","port":53,"proto":"UDP","pod":true,"ns":"kube-system","nsl":{"kubernetes.io/metadata.name":"kube-system"},"pl":{"k8s-app":"kube-dns"}}';;
    dnst) echo '{"ip":"10.244.0.5","port":53,"proto":"TCP","pod":true,"ns":"kube-system","nsl":{"kubernetes.io/metadata.name":"kube-system"},"pl":{"k8s-app":"kube-dns"}}';;
    peer) echo "{\"ip\":\"10.244.1.7\",\"port\":8080,\"proto\":\"TCP\",\"pod\":true,\"ns\":\"$NS\",\"nsl\":{\"kubernetes.io/metadata.name\":\"$NS\"},\"pl\":{\"app\":\"$WEB\"}}";;
  esac
}
_pods() { local n s=""; for n in "$@"; do s+="${s:+,}{\"app\":\"$n\",\"$LK\":\"$(_val "$n")\"}"; done; echo "[$s]"; }
_set() {   # BLOCK = pods that must not reach the metadata IP, OPEN = pods that must (agent exception, unrestricted label)
  BLOCK=("$API" "$WRK"); OPEN=()
  if [[ $SCOPE == all ]]; then BLOCK+=("$WEB"); else OPEN+=("$WEB"); fi
  if has REQ exc; then OPEN+=("$AGENT"); else BLOCK+=("$AGENT"); fi
}
_sim() {   # _sim true|false DEST POD... : every listed pod can (true) / cannot (false) reach DEST, all policies of $NS combined
  local want=$1 dest=$2; shift 2
  k -n "$NS" get netpol -o json | jq -e --arg ns "$NS" --argjson d "$(_dst "$dest")" --argjson want "$want" --argjson pods "$(_pods "$@")" "$_J"'
    . as $L | all($pods[]; . as $l | ($L | reach($l; $d; $ns)) == $want)'
}

_protect() {
  _set; k -n "$NS" get netpol -o json | jq -e --argjson pods "$(_pods "${BLOCK[@]}")" "$_J"'
    . as $L | all($pods[]; . as $l | ($L | picks($l)) | any(.[]; any(.spec.egress[]?; any(.to[]?;
      .ipBlock != null and inc(.ipBlock.cidr; "169.254.169.254") and any((.ipBlock.except // [])[]; inc(.; "169.254.169.254"))))))'
}
_blocked() { _set; _sim false meta "${BLOCK[@]}"; }
_others() {
  local x; for x in dnsu dnst pub peer; do _sim true "$x" "$WEB" "$API" "$WRK" "$AGENT" || return 1; done
}
_exc() { _sim true meta "$AGENT"; }
_scope() { _sim true meta "$WEB"; }
_cidr() { _set; _sim false mgmt "${BLOCK[@]}"; }
_keep() {
  local d
  for d in "$WEB" "$API" "$WRK" "$AGENT"; do
    k -n "$NS" get deploy "$d" -o json | jq -e --arg a "$d" --arg lk "$LK" --arg v "$(_val "$d")" '.spec.template.metadata.labels == {app: $a, ($lk): $v}' || return 1
  done
  k -n "$NS" get netpol "$WEB-ingress" -o json | jq -e '(.spec.policyTypes == ["Ingress"]) and ((.spec.egress // []) | length) == 0 and ((.spec.ingress // []) | length) == 1'
}

q_check() {
  local who="every pod" bl
  [[ $SCOPE == sel ]] && who="every pod labelled $LK=$LV"
  has REQ exc && who+=" except $AGENT"
  chk 2 "$who is selected by an Egress policy whose ipBlock excludes 169.254.169.254 (except list)" _protect
  chk 3 "$who really cannot reach 169.254.169.254 (all policies of the namespace combined)" _blocked
  chk 2 "DNS (kube-system, UDP+TCP 53), other pods and the internet still reachable for all four Deployments" _others
  has REQ exc && chk 2 "the $AGENT pods can still reach 169.254.169.254" _exc
  [[ $SCOPE == sel ]] && chk 2 "pods without $LK=$LV ($WEB) are not restricted (can still reach 169.254.169.254)" _scope
  has REQ cidr && chk 2 "the restricted pods cannot reach the management network $MGMT" _cidr
  chk 1 "the four Deployments and policy $WEB-ingress are unchanged" _keep
  return 0
}

q_solution() {
  local sel exc="169.254.169.254/32"
  if [[ $SCOPE == all ]]; then sel='{}'; else sel="{matchLabels: {$LK: $LV}}"; fi
  if has REQ exc; then
    if [[ $SCOPE == all ]]; then sel="{matchExpressions: [{key: app, operator: NotIn, values: [$AGENT]}]}"
    else sel="{matchLabels: {$LK: $LV}, matchExpressions: [{key: app, operator: NotIn, values: [$AGENT]}]}"; fi
  fi
  has REQ cidr && exc+=", $MGMT"
  cat <<EOF
# this run: scope=$SCOPE  extras: $REQ
@@ _blocked
kubectl -n $NS get netpol -o wide     # NetworkPolicies are additive allows: ANY policy that allows all egress for a pod re-opens the metadata IP
$( has REQ trap && echo "kubectl -n $NS delete netpol $LEFT      # the leftover allow-all egress policy found above (or edit it so it no longer covers these pods)" || echo "# (no allow-all leftover in this run, but always look)" )
@@ _protect _others _exc _scope _cidr
kubectl apply -f - <<YAML
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: block-metadata, namespace: $NS}
spec:
  podSelector: $sel
  policyTypes: [Egress]
  egress:
  - to:
    - ipBlock:
        cidr: 0.0.0.0/0
        except: [$exc]
YAML
# the rule allows everything except the listed ranges, so DNS, other pods and the internet keep working (no extra DNS rule needed)
# a policy with only "policyTypes: [Egress]" and no egress rule would block ALL egress including DNS
EOF
  has REQ exc && cat <<EOF
@@ _exc
# $AGENT must not be selected by any egress policy: NotIn on app keeps it out of the restricted set (a second policy cannot subtract access)
EOF
  [[ $SCOPE == sel ]] && cat <<EOF
@@ _scope
# $WEB has $LK=$LO so the selector $LK=$LV leaves it unselected = unrestricted
EOF
  cat <<EOF
@@ _keep
# do not relabel or recreate the Deployments to dodge the selector, and do not edit $WEB-ingress
EOF
}
