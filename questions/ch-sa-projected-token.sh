# shellcheck shell=bash
TITLE="ServiceAccount tokens: a projected token for one Deployment, the default token for its neighbour"
DOMAIN=CH
TOOLS=(kubectl jq)
TOPICS=(serviceaccount)
POINTS=10
PARAMS=(TAG NS SA SA3 DEP DEP2 AUD AUD2 EXP MP MP2 REQ)
STUDY=("Configure Service Accounts for Pods|https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/" "Service Account Token Volume Projection|https://kubernetes.io/docs/concepts/storage/projected-volumes/#serviceaccounttoken" "Managing Service Accounts|https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/" "Projected volumes|https://kubernetes.io/docs/concepts/storage/projected-volumes/" "jq manual|https://jqlang.github.io/jq/manual/")

# base task: projected token for DEP (+ neighbour DEP2 keeps its default token).  REQ = 3 of: ca side dual claims newsa
q_params() {
  hex TAG 4; pick NS vault-client ci-runner billing; NS=$NS-$TAG; pick SA shared-sa platform-sa app-identity; pick DEP vault-agent token-user auth-sidecar; DEP2=$DEP-api; SA3=$DEP-sa
  pick AUD vault-$TAG api.example.internal "registry-$TAG"; pick AUD2 "audit-$TAG" metrics.example.internal; pick EXP 900 1800 3600 7200
  pick MP /var/run/secrets/tokens /etc/vault-token /mnt/identity; pick MP2 /var/run/secrets/audit /opt/second-token /mnt/audit-id
  pickset REQ 3 ca side dual claims newsa
}

q_setup() {
  k create ns "$NS"; k -n "$NS" create sa "$SA"
  local d side
  for d in "$DEP" "$DEP2"; do
    side=""
    if has REQ side && [[ $d == "$DEP" ]]; then side=', {name: log-shipper, image: "busybox:1.36", command: ["sleep","1d"]}'; fi
    cat <<EOF | k apply -f -
apiVersion: apps/v1
kind: Deployment
metadata: {name: $d, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: $d}}
  template:
    metadata: {labels: {app: $d}}
    spec:
      serviceAccountName: $SA
      containers: [{name: main, image: "busybox:1.36", command: ["sleep","1d"]}$side]
EOF
  done
}

q_task() {
  local n=3
  cat <<EOF
Namespace: $NS. Deployments "$DEP" and "$DEP2" both run as ServiceAccount "$SA" and today both get
the default API token mounted automatically.

  1. Deployment $DEP must NOT get the default ServiceAccount token any more. Instead its container "main"
     gets a projected, audience-bound token: audience "$AUD", expirationSeconds $EXP,
     file name "token", mounted READ-ONLY at $MP.
  2. Deployment $DEP2 talks to the Kubernetes API and must keep working with its default token.
     ServiceAccount "$SA" is shared by both Deployments.
  3. Both Deployments must be rolled out and Running afterwards.
EOF
  has REQ newsa && { n=$((n + 1)); echo "  $n. $DEP must run under a NEW ServiceAccount named $SA3 (create it); $DEP2 stays on $SA."; }
  has REQ ca && { n=$((n + 1)); echo "  $n. The same projected volume must also deliver the cluster CA: add the ConfigMap kube-root-ca.crt (key ca.crt) as a second source so that $MP/ca.crt exists next to the token."; }
  has REQ side && { n=$((n + 1)); echo "  $n. The pod template of $DEP has a second container \"log-shipper\": it must NOT see the token (mount it only into main) and must keep running."; }
  has REQ dual && { n=$((n + 1)); echo "  $n. $DEP2 keeps its default token AND additionally gets a projected token with audience \"$AUD2\", file name \"token\", mounted READ-ONLY at $MP2."; }
  has REQ claims && { n=$((n + 1)); echo "  $n. Read the token inside a $DEP pod (container main), decode its payload with jq (and base64) and write two lines to $W/claims.txt: line 1 = the audience, line 2 = the subject (sub) claim."; }
  echo "Inside a $DEP pod, the file $MP/token must be a token whose audience is \"$AUD\"."
}

_pods() { k -n "$NS" get pods -l "app=$1" -o json | jq -e --arg x "$2" '[.items[] | select(.metadata.deletionTimestamp == null)] as $p | ($p | length) >= 1 and all($p[]; ([.spec.volumes[]? | select(.name | startswith("kube-api-access"))] | length) == ($x | tonumber))'; }
_no_default() { _pods "$DEP" 0; }
_neighbour() { _pods "$DEP2" 1; }
_sa_auto() { k -n "$NS" get sa "$SA" -o json | jq -e '.automountServiceAccountToken != false'; }
_proj() { k -n "$NS" get deploy "$DEP" -o json | jq -e --arg a "$AUD" --argjson e "$EXP" --arg m "$MP" '.spec.template.spec as $p |
  [$p.volumes[]? | select(any(.projected.sources[]?; .serviceAccountToken.audience == $a and .serviceAccountToken.expirationSeconds == $e and .serviceAccountToken.path == "token")) | .name] as $v
  | any($p.containers[] | select(.name == "main") | .volumeMounts[]?; .mountPath == $m and .readOnly == true and (.name as $n | $v | index($n) != null))'; }
_ca() { k -n "$NS" get deploy "$DEP" -o json | jq -e --arg a "$AUD" '.spec.template.spec.volumes[]? | select(any(.projected.sources[]?; .serviceAccountToken.audience == $a))
  | any(.projected.sources[]?; .configMap.name == "kube-root-ca.crt" and (((.configMap.items // []) | length) == 0 or any(.configMap.items[]; .key == "ca.crt" and .path == "ca.crt")))'; }
_side() { k -n "$NS" get deploy "$DEP" -o json | jq -e --arg a "$AUD" '.spec.template.spec as $p
  | [$p.volumes[]? | select(any(.projected.sources[]?; .serviceAccountToken.audience == $a)) | .name] as $v
  | ($v | length) >= 1 and any($p.containers[]; .name == "log-shipper") and any($p.containers[]; .name == "main")
  and all($p.containers[] | select(.name != "main") | .volumeMounts[]?; (.name as $n | $v | index($n)) == null)'; }
_dual() { _neighbour && k -n "$NS" get deploy "$DEP2" -o json | jq -e --arg a "$AUD2" --arg m "$MP2" '.spec.template.spec as $p |
  [$p.volumes[]? | select(any(.projected.sources[]?; .serviceAccountToken.audience == $a and .serviceAccountToken.path == "token")) | .name] as $v
  | any($p.containers[].volumeMounts[]?; .mountPath == $m and .readOnly == true and (.name as $n | $v | index($n) != null))'; }
_newsa() { k -n "$NS" get sa "$SA3" >/dev/null && [[ $(k -n "$NS" get deploy "$DEP" -o jsonpath='{.spec.template.spec.serviceAccountName}') == "$SA3" &&
  $(k -n "$NS" get deploy "$DEP2" -o jsonpath='{.spec.template.spec.serviceAccountName}') == "$SA" ]]; }
_claims() {
  local want=$SA; has REQ newsa && want=$SA3
  [[ -s $W/claims.txt && $(sed -n 1p "$W/claims.txt" | tr -d '\r ') == "$AUD" && $(sed -n 2p "$W/claims.txt" | tr -d '\r ') == "system:serviceaccount:$NS:$want" ]]
}
_aud() {
  local t p pod
  pod=$(k -n "$NS" get pods -l "app=$DEP" -o json | jq -r '[.items[] | select(.metadata.deletionTimestamp == null)][0].metadata.name') || return 1
  pod_running "$NS" "$pod" || return 1
  t=$(k -n "$NS" exec "$pod" -c main -- cat "$MP/token") || return 1
  p=$(cut -d. -f2 <<< "$t" | tr '_-' '/+'); while ((${#p} % 4)); do p+==; done
  base64 -d <<< "$p" 2>/dev/null | jq -e --arg a "$AUD" '(.aud | if type == "array" then . else [.] end) | index($a) != null'
}
_rolled() { dep_ready "$NS" "$DEP" && dep_ready "$NS" "$DEP2"; }
q_check() {
  chk 2 "$DEP: no default kube-api-access token in its running pods" _no_default
  chk 2 "$DEP: projected token (audience $AUD, expirationSeconds $EXP, path token) mounted read-only at $MP in main" _proj
  chk 2 "token in the pod has audience $AUD" _aud
  chk 2 "$DEP2 still has its default token" _neighbour
  chk 1 "ServiceAccount $SA still allows automounting (shared)" _sa_auto
  chk 1 "$DEP and $DEP2 rolled out" _rolled
  has REQ newsa && chk 2 "$DEP runs as new ServiceAccount $SA3, $DEP2 still as $SA" _newsa
  has REQ ca && chk 2 "projected volume also carries kube-root-ca.crt (ca.crt)" _ca
  has REQ side && chk 2 "log-shipper container exists and does not mount the token volume" _side
  has REQ dual && chk 2 "$DEP2: default token kept + projected token audience $AUD2 read-only at $MP2" _dual
  has REQ claims && chk 2 "$W/claims.txt: audience and sub of the pod token" _claims
}

q_solution() {
  cat <<EOF
This run: base task + [$REQ]
@@ _no_default _neighbour _sa_auto _rolled
# TRAP: setting automountServiceAccountToken: false on the ServiceAccount would also take the token from $DEP2.
# Disable it on the POD TEMPLATE of $DEP only, and add the projected volume:
@@ *
kubectl -n $NS edit deploy $DEP
  spec.template.spec:
@@ _no_default _neighbour _sa_auto
    automountServiceAccountToken: false
@@ _newsa
    serviceAccountName: $SA3                  # only if newsa (kubectl -n $NS create sa $SA3)
@@ _proj _aud _ca _side
    volumes:
    - name: id-token
      projected:
        sources:
        - serviceAccountToken: {audience: $AUD, expirationSeconds: $EXP, path: token}
        - configMap: {name: kube-root-ca.crt, items: [{key: ca.crt, path: ca.crt}]}      # only if ca
    containers: main.volumeMounts: [{name: id-token, mountPath: $MP, readOnly: true}]    # side: do NOT mount it into log-shipper
@@ _dual
# dual: in $DEP2 add a second projected volume (audience $AUD2, path token) mounted read-only at $MP2; do not disable its default token
@@ _claims
# claims:
kubectl -n $NS exec deploy/$DEP -c main -- cat $MP/token | cut -d. -f2 | tr '_-' '/+' | base64 -d 2>/dev/null | jq -r '(.aud | if type=="array" then .[0] else . end), .sub' > $W/claims.txt
@@ _neighbour _dual _rolled
kubectl -n $NS get pod -l app=$DEP2 -o jsonpath='{.items[0].spec.volumes[*].name}'   # kube-api-access-... still there
EOF
}
