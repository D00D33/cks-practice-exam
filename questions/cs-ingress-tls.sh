# shellcheck shell=bash
TITLE="Publish two services over HTTPS and report the certificate expiry"
DOMAIN=CS
POINTS=9
PARAMS=(TAG NS HOST SECRET ING SVC1 SVC2 P1 P2 PATH2 DAYS)
STUDY=("Ingress TLS and path routing|https://kubernetes.io/docs/concepts/services-networking/ingress/" "TLS Secrets|https://kubernetes.io/docs/concepts/configuration/secret/#tls-secrets")

q_params() {
  hex TAG 4; pick NS portal store api web; NS=$NS-$TAG
  pick HOST secure shop app pay; HOST=$HOST.$TAG.example.com
  pick SECRET tls-cert site-tls edge-cert; pick ING web-ingress front-door main-ing
  pick SVC1 shop-svc site-svc; pick SVC2 admin-svc pay-svc; rint P1 8000 8499; rint P2 8500 8999
  pick PATH2 /admin /billing /internal; rint DAYS 40 700
}

q_setup() {
  mkdir -p "$W"
  openssl req -x509 -newkey rsa:2048 -nodes -days "$DAYS" -subj "/CN=$HOST" -keyout "$W/tls.key" -out "$W/tls.crt"
  k create ns "$NS"
  k -n "$NS" create deploy site --image=nginx:1.25-alpine --port=80
  k -n "$NS" create deploy admin --image=nginx:1.25-alpine --port=80
  k -n "$NS" expose deploy site --name="$SVC1" --port="$P1" --target-port=80
  k -n "$NS" expose deploy admin --name="$SVC2" --port="$P2" --target-port=80
  k -n "$NS" create ingress old-http --rule="legacy.$TAG.example.com/*=$SVC1:$P1"
}

q_task() {
  cat <<EOF
Namespace: $NS has Services $SVC1 (port $P1) and $SVC2 (port $P2), and an old plain-HTTP
Ingress "old-http". Certificate and key for $HOST are in $W/tls.crt and $W/tls.key.

  1. Create a TLS Secret named $SECRET in $NS from those files.
  2. Create ONE Ingress named $ING in $NS for host $HOST:
       path /          (Prefix) -> Service $SVC1 port $P1
       path $PATH2   (Prefix) -> Service $SVC2 port $P2
     with TLS for $HOST using the Secret.
  3. Delete the Ingress old-http.
  4. Write the certificate's expiry date (notAfter) as YYYY-MM-DD (UTC) to $W/expiry.txt
EOF
}

_ing_secret() { [[ $(k -n "$NS" get secret "$SECRET" -o jsonpath='{.type}') == kubernetes.io/tls ]] &&
  [[ $(k -n "$NS" get secret "$SECRET" -o jsonpath='{.data.tls\.crt}' | base64 -d) == "$(cat "$W/tls.crt")" ]] &&
  [[ $(k -n "$NS" get secret "$SECRET" -o jsonpath='{.data.tls\.key}' | base64 -d) == "$(cat "$W/tls.key")" ]]; }
_ing_route() { k -n "$NS" get ing "$ING" -o json | jq -e --arg h "$HOST" --arg s1 "$SVC1" --argjson p1 "$P1" --arg s2 "$SVC2" --argjson p2 "$P2" --arg pa "$PATH2" '
  ([.spec.rules[]? | select(.host == $h) | .http.paths[]?] ) as $p
  | any($p[]; .path == "/" and .pathType == "Prefix" and .backend.service.name == $s1 and .backend.service.port.number == $p1)
  and any($p[]; .path == $pa and .pathType == "Prefix" and .backend.service.name == $s2 and .backend.service.port.number == $p2)'; }
_ing_tls() { k -n "$NS" get ing "$ING" -o json | jq -e --arg h "$HOST" --arg sec "$SECRET" 'any(.spec.tls[]?; .secretName == $sec and ((.hosts // []) | index($h)))'; }
_ing_old() { ! k -n "$NS" get ing old-http && [[ $(k -n "$NS" get ing -o name | wc -l) == 1 ]]; }
_ing_exp() { [[ $(tr -d '[:space:]' < "$W/expiry.txt") == "$(date -u -d "$(openssl x509 -enddate -noout -in "$W/tls.crt" | cut -d= -f2)" +%F)" ]]; }
q_check() {
  chk 2 "Secret $SECRET: type kubernetes.io/tls with the provided cert + key" _ing_secret
  chk 3 "Ingress $ING routes / and $PATH2 (Prefix) to the right services/ports" _ing_route
  chk 1 "Ingress $ING terminates TLS for $HOST with $SECRET" _ing_tls
  chk 1 "old-http deleted, $ING is the only Ingress" _ing_old
  chk 2 "expiry.txt holds the certificate's notAfter date" _ing_exp
}

q_solution() {
  cat <<EOF
kubectl -n $NS create secret tls $SECRET --cert=$W/tls.crt --key=$W/tls.key
kubectl -n $NS create ingress $ING --rule="$HOST/*=$SVC1:$P1,tls=$SECRET" --rule="$HOST$PATH2*=$SVC2:$P2"
#   (a trailing * on the path = pathType Prefix; tls=<secret> on one rule is enough)
kubectl -n $NS get ing $ING -o yaml     # verify both paths and spec.tls
kubectl -n $NS delete ing old-http
date -u -d "\$(openssl x509 -enddate -noout -in $W/tls.crt | cut -d= -f2)" +%F > $W/expiry.txt
EOF
}
