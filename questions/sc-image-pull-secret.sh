# shellcheck shell=bash
TITLE="Private registry: pull secrets, digest pinning and a leftover credential"
DOMAIN=SC
TOOLS=(kubectl jq)
TOPICS=(registry secrets)
POINTS=9
PARAMS=(TAG NS NS2 SA SEC REG USER_ PASS DEP VT OLDUSER ATT REQ)
STUDY=("Pull an image from a private registry|https://kubernetes.io/docs/tasks/configure-pod-container/pull-image-private-registry/" "ImagePullSecrets on a ServiceAccount|https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#add-imagepullsecrets-to-a-service-account" "Images by digest|https://kubernetes.io/docs/concepts/containers/images/#image-names" "jq manual|https://jqlang.github.io/jq/manual/")

q_params() {
  hex TAG 4; pick NS billing apps edge; NS=$NS-$TAG; NS2=jobs-$TAG; pick SA runner deployer puller
  pick SEC regcred corp-registry private-pull; pick REG registry.corp.local:5000 images.company.io harbor.internal
  pick USER_ ci-bot svc-pull robot; hex PASS 10; pick DEP app service api; pick VT 1.2 1.3 1.4; pick OLDUSER legacy-ops former-admin old-svc
  pick ATT sa pod        # sa = pull secret on the ServiceAccount, pod = directly in the pod template
  pickset REQ 3 pin ns2 old newer
}

q_setup() {
  mkdir -p "$W"; k create ns "$NS"; k create ns "$NS2"; k -n "$NS" create sa "$SA"
  k -n "$NS" create secret docker-registry old-regcred --docker-server=old.registry.example --docker-username="$OLDUSER" --docker-password="pw-$TAG"
  local v; : > "$W/digests.txt"
  for v in 1.0 1.1 1.2 1.3 1.4 1.5; do echo "$v sha256:$(openssl rand -hex 32)" >> "$W/digests.txt"; done
  k -n "$NS" create deploy "$DEP" --image="$REG/team/$DEP:$VT"
}
_digest() { grep "^$VT " "$W/digests.txt" | cut -d' ' -f2; }
_newer() { cut -d' ' -f1 "$W/digests.txt" | sort -V | sed "1,/^${VT//./\\.}\$/d"; }

q_task() {
  local n=2
  cat <<EOF
Namespace: $NS. Deployment "$DEP" runs image $REG/team/$DEP:$VT from a private registry.
$W/digests.txt lists the published digest of every tag of that image (format: "tag digest").

  1. Create a docker-registry Secret $SEC in $NS for server $REG, username $USER_, password $PASS.
EOF
  if [[ $ATT == sa ]]; then
    echo "  2. Add it as imagePullSecret of ServiceAccount $SA (NOT directly in the pod template) and make
     Deployment $DEP run as $SA."
  else
    echo "  2. Reference it directly as imagePullSecret in the pod template of Deployment $DEP. Do not
     change any ServiceAccount for this (ServiceAccount $SA must stay without pull secrets)."
  fi
  if has REQ pin; then
    n=$((n+1)); echo "  $n. Pin the Deployment to the digest of the tag it uses now: image $REG/team/$DEP@sha256:..."
  fi
  if has REQ ns2; then
    n=$((n+1)); echo "  $n. Namespace $NS2 must be able to pull as well: create the same Secret there and attach it
     to the ServiceAccount \"default\" of $NS2."
  fi
  if has REQ old; then
    n=$((n+1)); echo "  $n. The namespace $NS holds a leftover pull Secret \"old-regcred\". Extract the USERNAME stored
     inside it with jq and write it to $W/old-user.txt, then delete that Secret."
  fi
  if has REQ newer; then
    n=$((n+1)); echo "  $n. Write the tags in digests.txt that are NEWER than $VT (version order), one per line,
     ascending, to $W/newer.txt (use jq or sort -V; do not change the Deployment's tag for this)."
  fi
}

_cfg() { k -n "$1" get secret "$SEC" -o json | jq -e --arg r "$REG" --arg u "$USER_" --arg p "$PASS" '
  .type == "kubernetes.io/dockerconfigjson" and (.data[".dockerconfigjson"] | @base64d | fromjson | .auths[$r].username == $u and .auths[$r].password == $p)'; }
_sa() { k -n "$1" get sa "$2" -o json | jq -e --arg s "$SEC" 'any(.imagePullSecrets[]?; .name == $s)'; }
_dep() { [[ $(k -n "$NS" get deploy "$DEP" -o jsonpath='{.spec.template.spec.serviceAccountName}') == "$SA" && -z $(k -n "$NS" get deploy "$DEP" -o jsonpath='{.spec.template.spec.imagePullSecrets}') ]]; }
_poddirect() { k -n "$NS" get deploy "$DEP" -o json | jq -e --arg s "$SEC" 'any(.spec.template.spec.imagePullSecrets[]?; .name == $s)' && ! _sa "$NS" "$SA"; }
_pin() { local d; d=$(_digest); [[ -n $d && $(k -n "$NS" get deploy "$DEP" -o jsonpath='{.spec.template.spec.containers[0].image}') == "$REG/team/$DEP@$d" ]]; }
_old() { [[ $(tr -d '[:space:]' < "$W/old-user.txt") == "$OLDUSER" ]] && ! k -n "$NS" get secret old-regcred; }
_newf() { local e; e=$(_newer); [[ -n $e && $(tr -d '\r' < "$W/newer.txt" | sed '/^$/d') == "$e" ]]; }
q_check() {
  chk 1 "Secret $SEC in $NS: dockerconfigjson for $REG with user and password" _cfg "$NS"
  if [[ $ATT == sa ]]; then
    chk 1 "ServiceAccount $SA lists $SEC in imagePullSecrets" _sa "$NS" "$SA"
    chk 1 "Deployment $DEP uses $SA, no direct imagePullSecrets" _dep
  else
    chk 2 "Deployment $DEP lists $SEC in its pod template; ServiceAccount $SA left alone" _poddirect
  fi
  has REQ pin && chk 2 "image pinned to the digest of tag $VT from digests.txt" _pin
  if has REQ ns2; then
    chk 1 "Secret $SEC exists in $NS2 with the same credentials" _cfg "$NS2"
    chk 1 "$NS2 default ServiceAccount references $SEC" _sa "$NS2" default
  fi
  has REQ old && chk 2 "old-user.txt has the legacy username and old-regcred is deleted" _old
  has REQ newer && chk 2 "newer.txt = tags newer than $VT, ascending" _newf
  return 0
}

q_solution() {
  cat <<EOF
@@ *
# Requirements this run: $REQ   (pull secret attached via: $ATT)
@@ _cfg
kubectl -n $NS create secret docker-registry $SEC --docker-server=$REG --docker-username=$USER_ --docker-password=$PASS
@@ _sa _dep
# ATT=sa:
kubectl -n $NS patch sa $SA -p '{"imagePullSecrets":[{"name":"$SEC"}]}'
kubectl -n $NS set serviceaccount deploy/$DEP $SA
@@ _poddirect
# ATT=pod:
kubectl -n $NS patch deploy $DEP -p '{"spec":{"template":{"spec":{"imagePullSecrets":[{"name":"$SEC"}]}}}}'
@@ _pin
# pin:
kubectl -n $NS set image deploy/$DEP '*=$REG/team/$DEP@'\$(grep '^$VT ' $W/digests.txt | cut -d' ' -f2)
@@ _cfg _sa
# ns2:
kubectl -n $NS2 create secret docker-registry $SEC --docker-server=$REG --docker-username=$USER_ --docker-password=$PASS
kubectl -n $NS2 patch sa default -p '{"imagePullSecrets":[{"name":"$SEC"}]}'
@@ _old
# old:
kubectl -n $NS get secret old-regcred -o jsonpath='{.data.\.dockerconfigjson}' | base64 -d | jq -r '.auths[].username' > $W/old-user.txt
kubectl -n $NS delete secret old-regcred
@@ _newf
# newer:
cut -d' ' -f1 $W/digests.txt | sort -V | sed '1,/^$VT\$/d' > $W/newer.txt
EOF
}
