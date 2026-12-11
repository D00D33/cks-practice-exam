# shellcheck shell=bash
TITLE="Give a new colleague API access with a CertificateSigningRequest (key, CSR, approve, RBAC, kubeconfig)"
DOMAIN=CH
TOOLS=(kubectl openssl)
TOPICS=(rbac csr certificates)
POINTS=9
PARAMS=(TAG NS NS2 USR GRP CSRN OLD OLDCRB DEC DCSR SECN APP STALE EXP CLN CTX REQ PRM)
HILITE=(kubernetes.io/kube-apiserver-client "client auth" expirationSeconds)
STUDY=("Certificates and Certificate Signing Requests|https://kubernetes.io/docs/reference/access-authn-authz/certificate-signing-requests/" "Issue a certificate for a new user (CSR walkthrough)|https://kubernetes.io/docs/reference/access-authn-authz/certificate-signing-requests/#normal-user" "Using RBAC Authorization (Role, RoleBinding, group subjects)|https://kubernetes.io/docs/reference/access-authn-authz/rbac/" "Organizing cluster access with kubeconfig files|https://kubernetes.io/docs/concepts/configuration/organize-cluster-access-kubeconfig/")

# REQ = 2 or 3 of: grp (identity = group in the O field, RoleBinding subject kind Group)  exp (expirationSeconds)
#                  kcfg (kubeconfig file with cluster/user/context)  deny (a second pending request must be denied)
# PRM = 2 or 3 of the permissions: pods logs deploy secone cm
# STALE = what is wrong with the pending request of an earlier attempt that already carries the name $CSRN:
#         signer (a custom signerName that nobody signs)  cn (right signer, but the subject has O=system:masters)
q_available() { command -v openssl >/dev/null; }

q_params() {
  local nr np
  hex TAG 4; pick NS staging billing webstore reports; NS=$NS-$TAG; NS2=archive-$TAG
  pick USR mara diego priya omar lena hugo; pick GRP qa-team auditors release-eng sre-oncall
  CSRN=$USR-$TAG; pick OLD old-admin tmp-support legacy-ops; OLDCRB=$OLD-$TAG
  pick DEC contractor vendor-temp intern; DCSR=$DEC-$TAG
  pick SECN db-creds api-key smtp-login; pick APP web api worker
  pick STALE signer cn; pick EXP 21600 43200 86400
  pick CLN lab-cluster cks-prod k8s-eu; CTX=$USR@$CLN
  pick nr 2 3; pickset REQ "$nr" grp exp kcfg deny
  pick np 2 3; pickset PRM "$np" pods logs deploy secone cm
}

q_setup() {
  mkdir -p "$W"
  local n d=$W/.seed oldsubj signer
  k create ns "$NS"; k create ns "$NS2"
  for n in "$NS" "$NS2"; do
    k -n "$n" create deploy "$APP" --image=nginx:1.25-alpine --port=80
    k -n "$n" create secret generic "$SECN" --from-literal=k=v
    k -n "$n" create secret generic other-secret --from-literal=k=v
    k -n "$n" create configmap app-config --from-literal=mode=prod
  done
  # somebody else's over-broad binding that is none of the student's business
  k create clusterrolebinding "$OLDCRB" --clusterrole=cluster-admin --user="$OLD"
  # leftovers: an earlier attempt for the same user (pending, same name, immutable spec) and the request of a stranger
  mkdir -p "$d"
  oldsubj="/CN=$USR"; signer=kubernetes.io/kube-apiserver-client
  if [[ $STALE == signer ]]; then signer=example.com/legacy-users; else oldsubj="/CN=$USR/O=system:masters"; fi
  openssl req -new -newkey rsa:2048 -nodes -keyout "$d/old.key" -subj "$oldsubj" -out "$d/old.csr" 2>/dev/null
  openssl req -new -newkey rsa:2048 -nodes -keyout "$d/dec.key" -subj "/CN=$DEC" -out "$d/dec.csr" 2>/dev/null
  cat <<EOF | k apply -f -
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata: {name: $CSRN}
spec:
  request: $(base64 < "$d/old.csr" | tr -d '\n')
  signerName: $signer
  usages: [client auth]
---
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata: {name: $DCSR}
spec:
  request: $(base64 < "$d/dec.csr" | tr -d '\n')
  signerName: kubernetes.io/kube-apiserver-client
  usages: [client auth]
EOF
  rm -rf "$d"
}
q_cleanup() {
  k delete csr "$CSRN" "$DCSR" --ignore-not-found
  k delete clusterrolebinding "$OLDCRB" --ignore-not-found
  k get clusterrolebinding -o json | jq -r --arg u "$USR" --arg g "$GRP" '.items[] | select(any(.subjects[]?; .name == $u or .name == $g)) | .metadata.name' | xargs -r kubectl delete clusterrolebinding
  k delete ns "$NS2" --wait=false --ignore-not-found
  default_cleanup
}

q_task() {
  local n=5 steps="" who="user $USR"
  steps+="  1. With openssl create a 2048-bit RSA private key $W/$USR.key and a certificate signing request for it.
     The certificate subject must have the common name CN=$USR"
  if has REQ grp; then steps+=" and the organisation O=$GRP (the user's group)."$'\n'; who="the group $GRP"
  else steps+=" and no organisation (O) field."$'\n'; fi
  steps+="  2. Submit it as a CertificateSigningRequest named $CSRN with signerName kubernetes.io/kube-apiserver-client
     and usage client auth (the request field is the base64 of the CSR file on a single line)."$'\n'
  has REQ exp && steps+="     The issued certificate must be valid for $EXP seconds (expirationSeconds), not for the cluster default."$'\n'
  steps+="  3. Approve the request and save the signed certificate (PEM) as $W/$USR.crt."$'\n'
  steps+="  4. Authorisation in namespace $NS only"
  if has REQ grp; then steps+=": grant it to $who (every member of that group, not the individual user name $USR). The group may do EXACTLY this:"$'\n'
  else steps+=": $USR may do EXACTLY this:"$'\n'; fi
  has PRM pods && steps+="       - get and list Pods"$'\n'
  has PRM logs && steps+="       - read pod logs (get on pods/log)"$'\n'
  has PRM deploy && steps+="       - get, list and watch Deployments"$'\n'
  has PRM secone && steps+="       - get the single Secret named $SECN (no other Secret may be readable and Secrets must not be listable)"$'\n'
  has PRM cm && steps+="       - get and list ConfigMaps"$'\n'
  steps+="     Nothing beyond that: no create, update, patch or delete on anything, nothing in namespace $NS2 and nothing cluster-wide."$'\n'
  if has REQ kcfg; then
    steps+="  5. Build the kubeconfig file $W/$USR.kubeconfig (a new file - do not change your own kubeconfig) with: a cluster entry named $CLN
     (API server address and CA of this cluster), a user entry $USR with the certificate and key EMBEDDED in the file, and a context
     $CTX using that cluster and user with default namespace $NS. current-context must be $CTX. It has to work with
     kubectl --kubeconfig $W/$USR.kubeconfig --context $CTX."$'\n'; n=6
  fi
  if has REQ deny; then
    steps+="  $n. The request \"$DCSR\" (user $DEC) is waiting in the cluster but nobody vetted it. Reject it with the CSR API so that no
     certificate can ever be issued for it (do not delete it, do not approve it)."$'\n'
  fi
  cat <<EOF
A new colleague, $USR, needs access to namespace $NS. Create the credentials the Kubernetes way, through the
CertificateSigningRequest API (no ServiceAccount, no static token). Keep your files in $W.

$steps
Do not change any other certificate request or access rule in the cluster.
EOF
}

# ---- helpers ----
_ci() {   # _ci NS verb resource... : would the new user (with its group when O is used) be allowed?
  local ns=$1; shift; local who=(--as="$USR"); has REQ grp && who+=(--as-group="$GRP")
  [[ $(k auth can-i "$@" -n "$ns" "${who[@]}" 2>/dev/null) == yes ]]
}
_no() { ! _ci "$@"; }
_pos_of() {   # "verb resource" lines of one permission item
  case $1 in
    pods) echo "get pods"; echo "list pods" ;;
    logs) echo "get pods/log" ;;
    deploy) echo "get deployments.apps"; echo "list deployments.apps"; echo "watch deployments.apps" ;;
    secone) echo "get secret/$SECN" ;;
    cm) echo "get configmaps"; echo "list configmaps" ;;
  esac
}
_first() { _pos_of "${PRM%% *}" | head -1; }
_dn() { openssl x509 -in "$1" -noout -subject -nameopt RFC2253 2>/dev/null | sed 's/^subject= *//' | tr -d '\r' | tr ',' '\n' | grep -E '^(CN|O)=' | sort | tr '\n' ' '; }
_fp() { openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null | tr -d '\r'; }
_cafile() {   # path of the cluster CA: the control-plane file, else the CA from the current kubeconfig
  local f=$W/.ca.pem d
  if [[ -r /etc/kubernetes/pki/ca.crt ]]; then cp /etc/kubernetes/pki/ca.crt "$f"
  else d=$(k config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | tr -d '\r') && [[ -n $d ]] && base64 -d <<< "$d" > "$f"; fi
  [[ -s $f ]] && echo "$f"
}

# ---- the certificate request ----
_csr_obj() { k get csr "$CSRN" -o json | jq -e '.spec.signerName == "kubernetes.io/kube-apiserver-client" and ((.spec.usages // []) | index("client auth")) != null and all(.spec.usages[]; . == "client auth" or . == "digital signature" or . == "key encipherment")'; }
_approved() { k get csr "$CSRN" -o json | jq -e '(.status.conditions // []) as $c | any($c[]; .type == "Approved" and .status == "True") and (any($c[]; .type == "Denied" or .type == "Failed") | not) and ((.status.certificate // "") != "")'; }
_cert_subject() { local want="CN=$USR "; has REQ grp && want="CN=$USR O=$GRP "; [[ -s $W/$USR.crt && $(_dn "$W/$USR.crt") == "$want" ]]; }
_cert_ca() {
  local c=$W/$USR.crt ca iss=$W/.issued.pem
  [[ -n $(_fp "$c") ]] && ca=$(_cafile) && openssl verify -CAfile "$ca" "$c" >/dev/null 2>&1 || return 1
  k get csr "$CSRN" -o jsonpath='{.status.certificate}' | tr -d '\r' | base64 -d > "$iss" 2>/dev/null
  [[ -s $iss && $(_fp "$iss") == "$(_fp "$c")" ]]
}
_key_match() { local c=$W/$USR.crt; [[ -s $c && -s $W/$USR.key ]] && [[ $(openssl x509 -in "$c" -pubkey -noout 2>/dev/null | sha256sum) == "$(openssl pkey -in "$W/$USR.key" -pubout 2>/dev/null | sha256sum)" ]]; }
_exp() {   # lifetime (notAfter - notBefore) = EXP; the signer backdates notBefore a few minutes
  local c=$W/$USR.crt s e
  s=$(date -d "$(openssl x509 -in "$c" -noout -startdate | cut -d= -f2)" +%s) && e=$(date -d "$(openssl x509 -in "$c" -noout -enddate | cut -d= -f2)" +%s) || return 1
  ((e - s >= EXP - 600 && e - s <= EXP + 900))
}

# ---- authorisation ----
_rbac_pos() { local it v r; for it in $PRM; do while read -r v r; do _ci "$NS" "$v" "$r" || return 1; done < <(_pos_of "$it"); done; }
_rbac_neg() {
  local it v r x
  for it in $PRM; do
    while read -r v r; do
      for x in create update patch delete; do _ci "$NS" "$x" "$r" && return 1; done
      _ci "$NS2" "$v" "$r" && return 1
    done < <(_pos_of "$it")
  done
  has PRM pods || _no "$NS" get pods || return 1
  has PRM pods || _no "$NS" list pods || return 1
  has PRM logs || _no "$NS" get pods/log || return 1
  has PRM deploy || _no "$NS" get deployments.apps || return 1
  has PRM cm || _no "$NS" get configmaps || return 1
  has PRM secone || _no "$NS" get secrets || return 1
  has PRM secone && { _no "$NS" get secret/other-secret && _no "$NS" get secrets || return 1; }
  _no "$NS" list secrets || return 1
  _no "$NS" create pods && _no "$NS" delete deployments.apps && _no "$NS" create secrets && _no "$NS" get nodes || return 1
  read -r v r <<< "$(_first)"   # a stranger (and so "everybody") must not get the granted access
  [[ $(k auth can-i "$v" "$r" -n "$NS" --as="$DEC" 2>/dev/null) != yes ]]
}
_bound_group() {   # the user name alone must not be enough: the access hangs on the group
  local v r; read -r v r <<< "$(_first)"
  _ci "$NS" "$v" "$r" && [[ $(k auth can-i "$v" "$r" -n "$NS" --as="$USR" 2>/dev/null) != yes ]]
}

# ---- kubeconfig ----
_kc() { k --kubeconfig "$W/$USR.kubeconfig" config view --raw -o json; }
_kc_struct() {
  [[ -s $W/$USR.kubeconfig ]] && _kc | jq -e --arg u "$USR" --arg c "$CTX" --arg cl "$CLN" --arg ns "$NS" '
    (.contexts[]? | select(.name == $c) | .context) as $x
    | $x.cluster == $cl and $x.user == $u and $x.namespace == $ns and ."current-context" == $c
    and any(.clusters[]?; .name == $cl and (.cluster.server // "") != "" and (.cluster["certificate-authority-data"] // "") != "")
    and any(.users[]?; .name == $u and (.user["client-certificate-data"] // "") != "" and (.user["client-key-data"] // "") != "")'
}
_kc_can() { k --kubeconfig "$W/$USR.kubeconfig" --context "$CTX" auth can-i "$@" 2>/dev/null; }
_kc_works() {
  local v r; read -r v r <<< "$(_first)"
  [[ $(_kc_can "$v" "$r" -n "$NS") == yes && $(_kc_can delete "$r" -n "$NS") != yes && $(_kc_can "$v" "$r" -n "$NS2") != yes ]]
}
_kc_iso() { k config view -o json | jq -e --arg u "$USR" --arg c "$CTX" '[(.users[]? | select(.name == $u)), (.contexts[]? | select(.name == $c))] | length == 0'; }

# ---- the other requests and bindings ----
_decoy() {
  local j; j=$(k get csr "$DCSR" -o json) || return 1
  if has REQ deny; then
    jq -e '(.status.conditions // []) as $c | any($c[]; .type == "Denied" and .status == "True") and (any($c[]; .type == "Approved") | not) and (.status.certificate // "") == ""' <<< "$j"
  else
    jq -e '((.status.conditions // []) | length) == 0 and (.status.certificate // "") == ""' <<< "$j"
  fi
}
_bystander() { k get clusterrolebinding "$OLDCRB" -o json | jq -e --arg u "$OLD" '.roleRef.name == "cluster-admin" and any(.subjects[]?; .name == $u)'; }

q_check() {
  chk 1 "CertificateSigningRequest $CSRN: signerName kubernetes.io/kube-apiserver-client, usage client auth" _csr_obj
  chk 1 "$CSRN is approved and carries an issued certificate" _approved
  if has REQ grp; then chk 2 "$W/$USR.crt has CN=$USR and O=$GRP" _cert_subject
  else chk 2 "$W/$USR.crt has CN=$USR and no organisation" _cert_subject; fi
  chk 1 "$W/$USR.crt is the certificate the cluster CA issued for $CSRN" _cert_ca
  chk 1 "$W/$USR.key is the private key of that certificate" _key_match
  has REQ exp && chk 1 "the certificate lifetime is $EXP seconds" _exp
  chk 2 "$USR can do what was asked in $NS" _rbac_pos
  chk 2 "$USR can do nothing else (no write verbs, no other Secrets/resources, nothing in $NS2 or cluster-wide, strangers excluded)" _rbac_neg
  has REQ grp && chk 1 "access is bound to the group $GRP (the user name alone has none)" _bound_group
  has REQ kcfg && chk 2 "$W/$USR.kubeconfig: cluster $CLN, user $USR with embedded cert, context $CTX (namespace $NS), current-context" _kc_struct
  has REQ kcfg && chk 2 "kubectl --kubeconfig $W/$USR.kubeconfig really authenticates as $USR (allowed in $NS, refused for delete and in $NS2)" _kc_works
  has REQ kcfg && chk 1 "your own kubeconfig does not contain $USR or $CTX" _kc_iso
  if has REQ deny; then chk 2 "request $DCSR is Denied (not approved, not deleted)" _decoy
  else chk 1 "request $DCSR is left untouched" _decoy; fi
  chk 1 "ClusterRoleBinding $OLDCRB (another user) is unchanged" _bystander
  return 0
}

q_solution() {
  local it
  cat <<EOF
This run: requirements [$REQ], permissions [$PRM]. The pending request $CSRN from an earlier attempt $( [[ $STALE == signer ]] && echo "has a signerName nobody signs" || echo "asks for O=system:masters (cluster-admin!)" ).
@@ _csr_obj _approved _cert_subject _cert_ca _key_match _exp
kubectl get csr                                   # a request called $CSRN already exists (earlier attempt, pending): its spec is IMMUTABLE
kubectl get csr $CSRN -o yaml | grep -E 'signerName|expirationSeconds' ; kubectl delete csr $CSRN     # inspect it, then delete and recreate
openssl genrsa -out $W/$USR.key 2048
EOF
  has REQ grp && echo "openssl req -new -key $W/$USR.key -subj \"/CN=$USR/O=$GRP\" -out $W/$USR.csr" || echo "openssl req -new -key $W/$USR.key -subj \"/CN=$USR\" -out $W/$USR.csr      # no O"
  cat <<EOF
kubectl apply -f - <<YAML
apiVersion: certificates.k8s.io/v1
kind: CertificateSigningRequest
metadata: {name: $CSRN}
spec:
  request: \$(base64 -w0 < $W/$USR.csr)
  signerName: kubernetes.io/kube-apiserver-client
  usages: [client auth]$( has REQ exp && printf '\n  expirationSeconds: %s                 # asked in this run (minimum 600)' "$EXP" )
YAML
kubectl certificate approve $CSRN
kubectl get csr $CSRN -o jsonpath='{.status.certificate}' | base64 -d > $W/$USR.crt
openssl x509 -in $W/$USR.crt -noout -subject -dates         # check CN/O and the lifetime
@@ _rbac_pos _rbac_neg _bound_group
kubectl apply -f - <<YAML
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: $USR-access, namespace: $NS}
rules:
EOF
  for it in $PRM; do
    case $it in
      pods) echo "- {apiGroups: [\"\"], resources: [pods], verbs: [get, list]}" ;;
      logs) echo "- {apiGroups: [\"\"], resources: [pods/log], verbs: [get]}" ;;
      deploy) echo "- {apiGroups: [apps], resources: [deployments], verbs: [get, list, watch]}" ;;
      secone) echo "- {apiGroups: [\"\"], resources: [secrets], resourceNames: [$SECN], verbs: [get]}     # resourceNames cannot restrict list" ;;
      cm) echo "- {apiGroups: [\"\"], resources: [configmaps], verbs: [get, list]}" ;;
    esac
  done
  echo "YAML"
  if has REQ grp; then echo "kubectl -n $NS create rolebinding $USR-access --role=$USR-access --group=$GRP      # NOT --user: the O field of the certificate is the group"
  else echo "kubectl -n $NS create rolebinding $USR-access --role=$USR-access --user=$USR"; fi
  echo "kubectl auth can-i get ${PRM%% *} -n $NS --as=$USR$( has REQ grp && echo " --as-group=$GRP" )"
  has REQ grp && echo "kubectl auth can-i get ${PRM%% *} -n $NS --as=$USR      # must say no: only the group is bound"
  cat <<EOF
@@ _kc_struct _kc_works _kc_iso
EOF
  if has REQ kcfg; then
    cat <<EOF
kubectl config --kubeconfig=$W/$USR.kubeconfig set-cluster $CLN --server=\$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}') --certificate-authority=/etc/kubernetes/pki/ca.crt --embed-certs=true
kubectl config --kubeconfig=$W/$USR.kubeconfig set-credentials $USR --client-certificate=$W/$USR.crt --client-key=$W/$USR.key --embed-certs=true
kubectl config --kubeconfig=$W/$USR.kubeconfig set-context $CTX --cluster=$CLN --user=$USR --namespace=$NS
kubectl config --kubeconfig=$W/$USR.kubeconfig use-context $CTX
kubectl --kubeconfig=$W/$USR.kubeconfig auth can-i delete pods      # a test with the file, not with your own admin credentials
# without --kubeconfig= every kubectl config command edits YOUR ~/.kube/config
EOF
  else echo "# not asked in this run"; fi
  echo "@@ _decoy"
  if has REQ deny; then echo "kubectl certificate deny $DCSR"; else echo "# leave $DCSR pending: do not approve it"; fi
  cat <<EOF
@@ _bystander
# $OLDCRB belongs to somebody else - do not touch it, and do not copy its cluster-admin role
@@ *
# CN of the certificate = user name, O = group; a CSR cannot be edited, only deleted and created again
EOF
}
