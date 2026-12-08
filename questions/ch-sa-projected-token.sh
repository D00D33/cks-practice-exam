# shellcheck shell=bash
TITLE="ServiceAccount tokens: a projected token for one Deployment, the default token for its neighbour"
DOMAIN=CH
POINTS=10
PARAMS=(TAG NS SA DEP DEP2 AUD EXP MP)
STUDY=("Configure Service Accounts for Pods|https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/" "Service Account Token Volume Projection|https://kubernetes.io/docs/concepts/storage/projected-volumes/#serviceaccounttoken" "Managing Service Accounts|https://kubernetes.io/docs/reference/access-authn-authz/service-accounts-admin/" "Projected volumes|https://kubernetes.io/docs/concepts/storage/projected-volumes/")

q_params() {
  hex TAG 4; pick NS vault-client ci-runner billing; NS=$NS-$TAG; pick SA shared-sa platform-sa app-identity; pick DEP vault-agent token-user auth-sidecar; DEP2=$DEP-api
  pick AUD vault-$TAG api.example.internal "registry-$TAG"; pick EXP 900 1800 3600 7200; pick MP /var/run/secrets/tokens /etc/vault-token /mnt/identity
}

q_setup() {
  k create ns "$NS"; k -n "$NS" create sa "$SA"
  local d; for d in "$DEP" "$DEP2"; do cat <<EOF | k apply -f -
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
      containers: [{name: main, image: "busybox:1.36", command: ["sleep","1d"]}]
EOF
  done
}

q_task() {
  cat <<EOF
Namespace: $NS. Deployments "$DEP" and "$DEP2" both run as ServiceAccount "$SA" and today both get
the default API token mounted automatically.

  1. Deployment $DEP must NOT get the default ServiceAccount token any more. Instead it gets a
     projected, audience-bound token: audience "$AUD", expirationSeconds $EXP,
     file name "token", mounted READ-ONLY at $MP.
  2. Deployment $DEP2 talks to the Kubernetes API and must keep working with its default token.
     ServiceAccount "$SA" is shared by both Deployments.
  3. Both Deployments must be rolled out and Running afterwards.
Inside a $DEP pod, the file $MP/token must be a token whose audience is "$AUD".
EOF
}

_pods() { k -n "$NS" get pods -l "app=$1" -o json | jq -e --arg x "$2" '[.items[] | select(.metadata.deletionTimestamp == null)] as $p | ($p | length) >= 1 and all($p[]; ([.spec.volumes[]? | select(.name | startswith("kube-api-access"))] | length) == ($x | tonumber))'; }
_no_default() { _pods "$DEP" 0; }
_neighbour() { _pods "$DEP2" 1; }
_sa_auto() { k -n "$NS" get sa "$SA" -o json | jq -e '.automountServiceAccountToken != false'; }
_proj() { k -n "$NS" get deploy "$DEP" -o json | jq -e --arg a "$AUD" --argjson e "$EXP" --arg m "$MP" '.spec.template.spec as $p |
  [$p.volumes[]? | select(any(.projected.sources[]?; .serviceAccountToken.audience == $a and .serviceAccountToken.expirationSeconds == $e and .serviceAccountToken.path == "token")) | .name] as $v
  | any($p.containers[].volumeMounts[]?; .mountPath == $m and .readOnly == true and (.name as $n | $v | index($n) != null))'; }
_aud() {
  local t p; pod_running "$NS" "$(k -n "$NS" get pods -l "app=$DEP" -o jsonpath='{.items[0].metadata.name}')" || return 1
  t=$(k -n "$NS" exec "deploy/$DEP" -- cat "$MP/token") || return 1
  p=$(cut -d. -f2 <<< "$t" | tr '_-' '/+'); while ((${#p} % 4)); do p+==; done
  base64 -d <<< "$p" 2>/dev/null | jq -e --arg a "$AUD" '(.aud | if type == "array" then . else [.] end) | index($a) != null'
}
_rolled() { dep_ready "$NS" "$DEP" && dep_ready "$NS" "$DEP2"; }
q_check() {
  chk 2 "$DEP: no default kube-api-access token in its running pods" _no_default
  chk 2 "$DEP: projected token (audience $AUD, expirationSeconds $EXP, path token) mounted read-only at $MP" _proj
  chk 2 "token in the pod has audience $AUD" _aud
  chk 2 "$DEP2 still has its default token" _neighbour
  chk 1 "ServiceAccount $SA still allows automounting (shared)" _sa_auto
  chk 1 "$DEP and $DEP2 rolled out" _rolled
}

q_solution() {
  cat <<EOF
# TRAP: setting automountServiceAccountToken: false on the ServiceAccount would also take the token from $DEP2.
# Disable it on the POD TEMPLATE of $DEP only, and add the projected volume:
kubectl -n $NS edit deploy $DEP
  spec.template.spec:
    automountServiceAccountToken: false
    volumes:
    - name: id-token
      projected:
        sources:
        - serviceAccountToken: {audience: $AUD, expirationSeconds: $EXP, path: token}
    containers[0].volumeMounts: [{name: id-token, mountPath: $MP, readOnly: true}]
kubectl -n $NS exec deploy/$DEP -- cat $MP/token | cut -d. -f2 | base64 -d      # "aud": ["$AUD"]
kubectl -n $NS get pod -l app=$DEP2 -o jsonpath='{.items[0].spec.volumes[*].name}'   # kube-api-access-... still there
EOF
}
