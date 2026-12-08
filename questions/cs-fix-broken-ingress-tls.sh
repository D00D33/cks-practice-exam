# shellcheck shell=bash
TITLE="Review and fix: an Ingress whose TLS does not work (certificate, secret, host)"
DOMAIN=CS
POINTS=10
PARAMS=(TAG NS HOST SECRET SVC ING FX FY FZ)
STUDY=("Ingress: TLS|https://kubernetes.io/docs/concepts/services-networking/ingress/#tls" "Secret type kubernetes.io/tls|https://kubernetes.io/docs/concepts/configuration/secret/#tls-secrets" "kubectl create secret tls|https://kubernetes.io/docs/reference/kubectl/generated/kubectl_create/kubectl_create_secret_tls/" "Certificate signing (openssl)|https://kubernetes.io/docs/tasks/administer-cluster/certificates/#openssl")

# faults (3 of 4): 1 Secret has type Opaque   2 certificate is issued for another host   3 tls.hosts has a typo   4 tls.secretName points to a Secret that does not exist
q_params() {
  hex TAG 4; pick NS shop portal web; NS=$NS-$TAG; pick HOST shop.example.com app.corp.test secure.lab.test; pick SECRET web-tls site-cert tls-cert; pick SVC frontend web-svc; pick ING main-ingress site
  local f=(1 2 3 4); shuffle f; FX=${f[0]}; FY=${f[1]}; FZ=${f[2]}
}
_has() { [[ $FX == "$1" || $FY == "$1" || $FZ == "$1" ]]; }

q_setup() {
  mkdir -p "$W"; k create ns "$NS"
  local cn=$HOST; _has 2 && cn=old-$HOST
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=$cn" -addext "subjectAltName=DNS:$cn" -keyout "$W/tls.key" -out "$W/tls.crt" 2>/dev/null
  local type=kubernetes.io/tls; _has 1 && type=Opaque
  k -n "$NS" create secret generic "$SECRET" --type="$type" --from-file=tls.crt="$W/tls.crt" --from-file=tls.key="$W/tls.key"
  rm -f "$W/tls.key"; mv "$W/tls.crt" "$W/old-cert.pem"
  local th=$HOST sn=$SECRET; _has 3 && th=${HOST/./-}; _has 4 && sn=$SECRET-v2
  cat <<EOF | k apply -f -
apiVersion: v1
kind: Service
metadata: {name: $SVC, namespace: $NS}
spec: {selector: {app: $SVC}, ports: [{port: 80, targetPort: 80}]}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: $ING, namespace: $NS}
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
certificate in it (the original certificate is also at $W/old-cert.pem), find everything that is
wrong - there is more than one problem - and fix it. A self-signed certificate is fine.

Keep the Service and the routing rule (host $HOST, path /, service $SVC:80) as they are.
EOF
}

_sec() { local d=$W/chk; mkdir -p "$d"; k -n "$NS" get secret "$SECRET" -o json | jq -r '.data["tls.crt"]' | base64 -d > "$d/c.pem" 2>/dev/null; k -n "$NS" get secret "$SECRET" -o json | jq -r '.data["tls.key"]' | base64 -d > "$d/k.pem" 2>/dev/null; [[ -s $d/c.pem && -s $d/k.pem ]]; }
_type() { [[ $(k -n "$NS" get secret "$SECRET" -o jsonpath='{.type}') == kubernetes.io/tls ]]; }
_san() { _sec && openssl x509 -in "$W/chk/c.pem" -noout -ext subjectAltName 2>/dev/null | grep -q "DNS:$HOST\b"; }
_match() { _sec && [[ $(openssl x509 -in "$W/chk/c.pem" -pubkey -noout | sha256sum) == "$(openssl pkey -in "$W/chk/k.pem" -pubout 2>/dev/null | sha256sum)" ]]; }
_valid() { _sec && openssl x509 -in "$W/chk/c.pem" -noout -checkend 86400; }
_ing() { k -n "$NS" get ingress "$ING" -o json | jq -e --arg h "$HOST" --arg s "$SECRET" 'any(.spec.tls[]?; (.hosts | index($h) != null) and .secretName == $s)'; }
_route() { k -n "$NS" get ingress "$ING" -o json | jq -e --arg h "$HOST" --arg v "$SVC" '.spec.rules[0].host == $h and .spec.rules[0].http.paths[0].backend.service.name == $v and .spec.rules[0].http.paths[0].backend.service.port.number == 80'; }
q_check() {
  chk 2 "Secret $SECRET has type kubernetes.io/tls" _type
  chk 2 "certificate is valid for DNS:$HOST (subjectAltName)" _san
  chk 1 "private key matches the certificate" _match
  chk 1 "certificate is not about to expire" _valid
  chk 3 "Ingress tls: hosts contains $HOST and secretName is $SECRET" _ing
  chk 1 "Service and routing rule unchanged" _route
}

q_solution() {
  cat <<EOF
kubectl -n $NS get secret $SECRET -o jsonpath='{.type}'; kubectl -n $NS get ingress $ING -o yaml
kubectl -n $NS get secret $SECRET -o jsonpath='{.data.tls\\.crt}' | base64 -d | openssl x509 -noout -subject -ext subjectAltName
# fix list (this seed has faults $FX $FY $FZ of: 1 Opaque type, 2 cert for another host, 3 typo in tls.hosts, 4 wrong secretName)
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=$HOST" -addext "subjectAltName=DNS:$HOST" -keyout tls.key -out tls.crt
kubectl -n $NS delete secret $SECRET                     # the secret TYPE is immutable
kubectl -n $NS create secret tls $SECRET --cert=tls.crt --key=tls.key
kubectl -n $NS patch ingress $ING --type=json -p '[{"op":"replace","path":"/spec/tls","value":[{"hosts":["$HOST"],"secretName":"$SECRET"}]}]'
EOF
}
