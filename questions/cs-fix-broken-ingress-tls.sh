# shellcheck shell=bash
TITLE="Review and fix: an Ingress whose TLS does not work (certificate, secret, host)"
DOMAIN=CS
TOOLS=(kubectl openssl)
TOPICS=(ingress tls)
POINTS=10
PARAMS=(TAG NS HOST HOST2 SECRET SVC SVC2 ING REQ FLT)
STUDY=("Ingress: TLS|https://kubernetes.io/docs/concepts/services-networking/ingress/#tls" "Secret type kubernetes.io/tls|https://kubernetes.io/docs/concepts/configuration/secret/#tls-secrets" "kubectl create secret tls|https://kubernetes.io/docs/reference/kubectl/generated/kubectl_create/kubectl_create_secret_tls/" "Certificate signing (openssl)|https://kubernetes.io/docs/tasks/administer-cluster/certificates/#openssl" "ingress-nginx TLS/HTTPS (ssl-redirect)|https://kubernetes.github.io/ingress-nginx/user-guide/tls/")

# hidden faults FLT (3 of 5): 1 Secret has type Opaque   2 certificate is issued for another host   3 tls.hosts has a typo
#                             4 tls.secretName points to a Secret that does not exist   5 certificate lives only 1 day
# visible extra requirements REQ (2 of 4): days (>= 90 days validity, forces fault 5)  evid (fingerprint evidence file)
#                                          second (second host HOST2 on the same Ingress)  redir (HTTP -> HTTPS redirect, setup disables it)
q_params() {
  local f2
  hex TAG 4; pick NS shop portal web; NS=$NS-$TAG; pick HOST shop.example.com app.corp.test secure.lab.test; HOST2=api.$HOST
  pick SECRET web-tls site-cert tls-cert; pick SVC frontend web-svc; SVC2=$SVC-api; pick ING main-ingress site
  pickset REQ 2 days evid second redir
  if has REQ days; then pickset f2 2 1 2 3 4; FLT="$f2 5"; else pickset FLT 3 1 2 3 4 5; fi
}
_has() { has FLT "$1"; }

q_setup() {
  mkdir -p "$W"; k create ns "$NS"
  local cn=$HOST days=365; _has 2 && cn=old-$HOST; _has 5 && days=1
  openssl req -x509 -newkey rsa:2048 -nodes -days "$days" -subj "/CN=$cn" -addext "subjectAltName=DNS:$cn" -keyout "$W/tls.key" -out "$W/tls.crt" 2>/dev/null
  local type=kubernetes.io/tls; _has 1 && type=Opaque
  k -n "$NS" create secret generic "$SECRET" --type="$type" --from-file=tls.crt="$W/tls.crt" --from-file=tls.key="$W/tls.key"
  rm -f "$W/tls.key"; mv "$W/tls.crt" "$W/old-cert.pem"
  local th=$HOST sn=$SECRET ann=""; _has 3 && th=${HOST/./-}; _has 4 && sn=$SECRET-v2
  has REQ redir && ann=', annotations: {"nginx.ingress.kubernetes.io/ssl-redirect": "false"}'
  cat <<EOF | k apply -f -
apiVersion: v1
kind: Service
metadata: {name: $SVC, namespace: $NS}
spec: {selector: {app: $SVC}, ports: [{port: 80, targetPort: 80}]}
---
apiVersion: v1
kind: Service
metadata: {name: $SVC2, namespace: $NS}
spec: {selector: {app: $SVC2}, ports: [{port: 80, targetPort: 80}]}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: $ING, namespace: $NS$ann}
spec:
  tls: [{hosts: ["$th"], secretName: $sn}]
  rules:
  - host: $HOST
    http: {paths: [{path: /, pathType: Prefix, backend: {service: {name: $SVC, port: {number: 80}}}}]}
EOF
}

q_task() {
  cat <<EOF
Namespace: $NS. Ingress "$ING" must serve https://$HOST with a certificate that is valid FOR THAT HOST,
stored in Secret "$SECRET". Browsers reject it today. Review the Ingress, the Secret and the
certificate in it (use openssl to inspect it; the original certificate is also at $W/old-cert.pem),
find everything that is wrong - there is more than one problem - and fix it. A self-signed certificate is fine.

Keep the Service and the routing rule (host $HOST, path /, service $SVC:80) as they are.
EOF
  has REQ days && echo "The certificate you end up with must be valid for at least 90 more days."
  has REQ second && echo "The same Ingress must also serve https://$HOST2: add a rule (host $HOST2, path /, service $SVC2:80, Service already exists) that uses the same Secret and a certificate that covers both hosts."
  has REQ redir && echo "Plain HTTP requests to the Ingress must be redirected to HTTPS by the nginx ingress controller."
  has REQ evid && echo "Evidence: with openssl print the SHA-256 fingerprint of the certificate that is finally in Secret $SECRET and save that output to $W/fingerprint.txt."
  return 0
}

_sec() { local d=$W/chk; mkdir -p "$d"; k -n "$NS" get secret "$SECRET" -o json | jq -r '.data["tls.crt"]' | base64 -d > "$d/c.pem" 2>/dev/null; k -n "$NS" get secret "$SECRET" -o json | jq -r '.data["tls.key"]' | base64 -d > "$d/k.pem" 2>/dev/null; [[ -s $d/c.pem && -s $d/k.pem ]]; }
_type() { [[ $(k -n "$NS" get secret "$SECRET" -o jsonpath='{.type}') == kubernetes.io/tls ]]; }
_san_has() { _sec && openssl x509 -in "$W/chk/c.pem" -noout -ext subjectAltName 2>/dev/null | tail -n +2 | tr -d ' \r' | sed 's/DNS://g' | tr ',' '\n' | grep -qxF "$1"; }
_san() { _san_has "$HOST"; }
_match() { _sec && [[ $(openssl x509 -in "$W/chk/c.pem" -pubkey -noout | sha256sum) == "$(openssl pkey -in "$W/chk/k.pem" -pubout 2>/dev/null | sha256sum)" ]]; }
_valid() { local s=86400; has REQ days && s=$((90 * 86400)); _sec && openssl x509 -in "$W/chk/c.pem" -noout -checkend "$s"; }
_ing() { k -n "$NS" get ingress "$ING" -o json | jq -e --arg h "$HOST" --arg s "$SECRET" 'any(.spec.tls[]?; (.hosts | index($h) != null) and .secretName == $s)'; }
_route() { k -n "$NS" get ingress "$ING" -o json | jq -e --arg h "$HOST" --arg v "$SVC" '[.spec.rules[]? | select(.host == $h)] as $r | ($r | length) == 1 and $r[0].http.paths[0].path == "/" and $r[0].http.paths[0].backend.service.name == $v and $r[0].http.paths[0].backend.service.port.number == 80'; }
_second() {
  _san_has "$HOST2" || return 1
  k -n "$NS" get ingress "$ING" -o json | jq -e --arg h "$HOST2" --arg v "$SVC2" --arg s "$SECRET" '
    any(.spec.rules[]?; .host == $h and any(.http.paths[]?; .backend.service.name == $v and .backend.service.port.number == 80))
    and any(.spec.tls[]?; (.hosts | index($h) != null) and .secretName == $s)'
}
_redir() { k -n "$NS" get ingress "$ING" -o json | jq -e '(.metadata.annotations // {}) as $a | ($a["nginx.ingress.kubernetes.io/force-ssl-redirect"] == "true") or (($a["nginx.ingress.kubernetes.io/ssl-redirect"] // "true") == "true")'; }
_evid() {
  _sec || return 1
  local want got
  want=$(openssl x509 -in "$W/chk/c.pem" -noout -fingerprint -sha256 | sed 's/.*=//' | tr -d ': \r\n' | tr 'a-f' 'A-F')
  got=$(sed 's/.*=//' "$W/fingerprint.txt" 2>/dev/null | tr -d ': \r\n' | tr 'a-f' 'A-F')
  [[ -n $want && $want == "$got" ]]
}
q_check() {
  chk 2 "Secret $SECRET has type kubernetes.io/tls" _type
  chk 2 "certificate is valid for DNS:$HOST (subjectAltName)" _san
  chk 1 "private key matches the certificate" _match
  has REQ days && chk 1 "certificate is valid for at least 90 more days" _valid
  has REQ days || chk 1 "certificate is not about to expire" _valid
  chk 3 "Ingress tls: hosts contains $HOST and secretName is $SECRET" _ing
  chk 1 "Service and routing rule for $HOST unchanged" _route
  has REQ second && chk 3 "second host $HOST2: rule to $SVC2:80, in tls hosts with $SECRET, covered by the certificate" _second
  has REQ redir && chk 2 "HTTP to HTTPS redirect is not disabled on the Ingress" _redir
  has REQ evid && chk 2 "$W/fingerprint.txt holds the SHA-256 fingerprint of the certificate in the Secret" _evid
  return 0
}

q_solution() {
  local san="DNS:$HOST" hosts="\"$HOST\"" d=365
  has REQ second && { san="$san,DNS:$HOST2"; hosts="$hosts,\"$HOST2\""; }
  cat <<EOF
This run: hidden faults [$FLT] (1 Opaque type, 2 cert for another host, 3 typo in tls.hosts, 4 wrong secretName, 5 cert valid for only 1 day); extra requirements [$REQ]
kubectl -n $NS get secret $SECRET -o jsonpath='{.type}'; kubectl -n $NS get ingress $ING -o yaml
kubectl -n $NS get secret $SECRET -o jsonpath='{.data.tls\\.crt}' | base64 -d | openssl x509 -noout -subject -dates -ext subjectAltName
@@ _type _san _match _valid _second _evid
openssl req -x509 -newkey rsa:2048 -nodes -days $d -subj "/CN=$HOST" -addext "subjectAltName=$san" -keyout tls.key -out tls.crt
kubectl -n $NS delete secret $SECRET                     # the secret TYPE is immutable
kubectl -n $NS create secret tls $SECRET --cert=tls.crt --key=tls.key
@@ _ing _route _second
kubectl -n $NS edit ingress $ING     # spec.tls: [{hosts: [$hosts], secretName: $SECRET}]  (the secret name must match, the hosts must cover every rule host)
@@ _second
# second:  kubectl -n $NS edit ingress $ING   -> add a rules[] entry host $HOST2 / -> service $SVC2:80
@@ _redir
# redir:   kubectl -n $NS annotate ingress $ING nginx.ingress.kubernetes.io/ssl-redirect=true --overwrite
@@ _evid
# evid:    openssl x509 -in tls.crt -noout -fingerprint -sha256 > $W/fingerprint.txt
EOF
}
