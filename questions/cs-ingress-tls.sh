# shellcheck shell=bash
TITLE="Publish two services over HTTPS and report on the certificate"
DOMAIN=CS
TOOLS=(kubectl openssl)
TOPICS=(ingress tls)
POINTS=9
PARAMS=(TAG NS HOST HOST2 SECRET ING SVC1 SVC2 P1 P2 PATH2 DAYS FLAV REQ ANNV)
STUDY=("Ingress TLS and path routing|https://kubernetes.io/docs/concepts/services-networking/ingress/" "TLS Secrets|https://kubernetes.io/docs/concepts/configuration/secret/#tls-secrets" "openssl x509 (certificate inspection)|https://docs.openssl.org/master/man1/openssl-x509/" "Ingress-NGINX annotations (ssl-redirect)|https://kubernetes.github.io/ingress-nginx/user-guide/nginx-configuration/annotations/")

# FLAV: path = one host, two paths | host = two hosts (cert has both as SAN), path /
# REQ : 3 of 4 extras: old (delete old-http) / exp (expiry date) / fp (SHA-256 fingerprint) / ann (ssl-redirect annotation)
#       when "old" is not requested, old-http must be left alone.
q_params() {
  hex TAG 4; pick NS portal store api web; NS=$NS-$TAG
  pick HOST secure shop app pay; HOST=$HOST.$TAG.example.com; HOST2=admin.$HOST
  pick SECRET tls-cert site-tls edge-cert; pick ING web-ingress front-door main-ing
  pick SVC1 shop-svc site-svc; pick SVC2 admin-svc pay-svc; rint P1 8000 8499; rint P2 8500 8999
  pick PATH2 /admin /billing /internal; rint DAYS 40 700
  pick FLAV path host; pickset REQ 3 old exp fp ann; pick ANNV true false
}

q_setup() {
  mkdir -p "$W"
  local san="DNS:$HOST"; [[ $FLAV == host ]] && san="DNS:$HOST,DNS:$HOST2"
  openssl req -x509 -newkey rsa:2048 -nodes -days "$DAYS" -subj "/CN=$HOST" -addext "subjectAltName=$san" -keyout "$W/tls.key" -out "$W/tls.crt"
  k create ns "$NS"
  k -n "$NS" create deploy site --image=nginx:1.25-alpine --port=80
  k -n "$NS" create deploy admin --image=nginx:1.25-alpine --port=80
  k -n "$NS" expose deploy site --name="$SVC1" --port="$P1" --target-port=80
  k -n "$NS" expose deploy admin --name="$SVC2" --port="$P2" --target-port=80
  k -n "$NS" create ingress old-http --rule="legacy.$TAG.example.com/*=$SVC1:$P1"
}

q_task() {
  local n=2
  cat <<EOF
Namespace: $NS has Services $SVC1 (port $P1) and $SVC2 (port $P2), and an old plain-HTTP
Ingress "old-http". Certificate and key are in $W/tls.crt and $W/tls.key.

  1. Create a TLS Secret named $SECRET in $NS from those files (kubectl).
EOF
  if [[ $FLAV == path ]]; then cat <<EOF
  2. Create ONE Ingress named $ING in $NS for host $HOST:
       path /          (Prefix) -> Service $SVC1 port $P1
       path $PATH2   (Prefix) -> Service $SVC2 port $P2
     with TLS for $HOST using the Secret.
EOF
  else cat <<EOF
  2. Create ONE Ingress named $ING in $NS (the certificate is valid for both names):
       host $HOST   path / (Prefix) -> Service $SVC1 port $P1
       host $HOST2  path / (Prefix) -> Service $SVC2 port $P2
     with TLS for BOTH hosts using the Secret.
EOF
  fi
  if has REQ old; then n=$((n+1)); echo "  $n. Delete the Ingress old-http."
  else n=$((n+1)); echo "  $n. The Ingress old-http is still used by another team: leave it exactly as it is."; fi
  if has REQ exp; then n=$((n+1)); echo "  $n. Use openssl to read the certificate's expiry date (notAfter) and write it as YYYY-MM-DD (UTC) to $W/expiry.txt"; fi
  if has REQ fp; then n=$((n+1)); echo "  $n. Use openssl to compute the certificate's SHA-256 fingerprint and write it (hex, with or without colons) to $W/fingerprint.txt"; fi
  if has REQ ann; then n=$((n+1)); echo "  $n. Annotate Ingress $ING with nginx.ingress.kubernetes.io/ssl-redirect set to \"$ANNV\"."; fi
}

_ing_secret() { [[ $(k -n "$NS" get secret "$SECRET" -o jsonpath='{.type}') == kubernetes.io/tls ]] &&
  [[ $(k -n "$NS" get secret "$SECRET" -o jsonpath='{.data.tls\.crt}' | base64 -d) == "$(cat "$W/tls.crt")" ]] &&
  [[ $(k -n "$NS" get secret "$SECRET" -o jsonpath='{.data.tls\.key}' | base64 -d) == "$(cat "$W/tls.key")" ]]; }
_ing_route() {
  if [[ $FLAV == path ]]; then
    k -n "$NS" get ing "$ING" -o json | jq -e --arg h "$HOST" --arg s1 "$SVC1" --argjson p1 "$P1" --arg s2 "$SVC2" --argjson p2 "$P2" --arg pa "$PATH2" '
  ([.spec.rules[]? | select(.host == $h) | .http.paths[]?] ) as $p
  | any($p[]; .path == "/" and .pathType == "Prefix" and .backend.service.name == $s1 and .backend.service.port.number == $p1)
  and any($p[]; .path == $pa and .pathType == "Prefix" and .backend.service.name == $s2 and .backend.service.port.number == $p2)'
  else
    k -n "$NS" get ing "$ING" -o json | jq -e --arg h1 "$HOST" --arg h2 "$HOST2" --arg s1 "$SVC1" --argjson p1 "$P1" --arg s2 "$SVC2" --argjson p2 "$P2" '
  def ok($h; $s; $p): any(.spec.rules[]?; .host == $h and any(.http.paths[]?; .path == "/" and .pathType == "Prefix" and .backend.service.name == $s and .backend.service.port.number == $p));
  ok($h1; $s1; $p1) and ok($h2; $s2; $p2)'
  fi
}
_ing_tls() {
  if [[ $FLAV == path ]]; then
    k -n "$NS" get ing "$ING" -o json | jq -e --arg h "$HOST" --arg sec "$SECRET" 'any(.spec.tls[]?; .secretName == $sec and ((.hosts // []) | index($h)))'
  else
    k -n "$NS" get ing "$ING" -o json | jq -e --arg h "$HOST" --arg h2 "$HOST2" --arg sec "$SECRET" '
  ([.spec.tls[]? | select(.secretName == $sec) | (.hosts // [])[]]) as $hs | ($hs | index($h)) != null and ($hs | index($h2)) != null'
  fi
}
_ing_old() { ! k -n "$NS" get ing old-http && k -n "$NS" get ing "$ING" && [[ $(k -n "$NS" get ing -o name | wc -l) == 1 ]]; }
_ing_kept() { k -n "$NS" get ing "$ING" && k -n "$NS" get ing old-http -o json | jq -e --arg s "$SVC1" '.spec.rules[0].http.paths[0].backend.service.name == $s and (.spec.tls // []) == []' && [[ $(k -n "$NS" get ing -o name | wc -l) == 2 ]]; }
_ing_exp() { [[ $(tr -d '[:space:]' < "$W/expiry.txt") == "$(date -u -d "$(openssl x509 -enddate -noout -in "$W/tls.crt" | cut -d= -f2)" +%F)" ]]; }
_ing_fp() { local e v; e=$(openssl x509 -noout -fingerprint -sha256 -in "$W/tls.crt" | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f'); v=$(tr -d '[:space:]:' < "$W/fingerprint.txt" | tr 'A-F' 'a-f'); [[ -n $e && $v == "$e" ]]; }
_ing_ann() { k -n "$NS" get ing "$ING" -o json | jq -e --arg v "$ANNV" '.metadata.annotations["nginx.ingress.kubernetes.io/ssl-redirect"] == $v'; }
q_check() {
  chk 2 "Secret $SECRET: type kubernetes.io/tls with the provided cert + key" _ing_secret
  if [[ $FLAV == path ]]; then chk 3 "Ingress $ING routes / and $PATH2 (Prefix) to the right services/ports" _ing_route
  else chk 3 "Ingress $ING routes $HOST and $HOST2 (path /, Prefix) to the right services/ports" _ing_route; fi
  chk 1 "Ingress $ING terminates TLS for the required host(s) with $SECRET" _ing_tls
  if has REQ old; then chk 1 "old-http deleted, $ING is the only Ingress" _ing_old
  else chk 1 "old-http left untouched next to $ING" _ing_kept; fi
  has REQ exp && chk 2 "expiry.txt holds the certificate's notAfter date" _ing_exp
  has REQ fp && chk 2 "fingerprint.txt holds the certificate's SHA-256 fingerprint" _ing_fp
  has REQ ann && chk 1 "Ingress $ING has ssl-redirect annotation \"$ANNV\"" _ing_ann
  return 0
}

q_solution() {
  cat <<EOF
# this run: flavor=$FLAV, extras=$REQ
@@ _ing_secret
kubectl -n $NS create secret tls $SECRET --cert=$W/tls.crt --key=$W/tls.key
EOF
  if [[ $FLAV == path ]]; then cat <<EOF
@@ _ing_route _ing_tls
kubectl -n $NS create ingress $ING --rule="$HOST/*=$SVC1:$P1,tls=$SECRET" --rule="$HOST$PATH2*=$SVC2:$P2"
#   (a trailing * on the path = pathType Prefix; tls=<secret> on one rule is enough)
EOF
  else cat <<EOF
@@ _ing_route _ing_tls
kubectl -n $NS create ingress $ING --rule="$HOST/*=$SVC1:$P1,tls=$SECRET" --rule="$HOST2/*=$SVC2:$P2,tls=$SECRET"
#   spec.tls must list BOTH hosts (edit the Ingress if only one was generated)
EOF
  fi
  cat <<EOF
@@ _ing_route _ing_tls
kubectl -n $NS get ing $ING -o yaml     # verify
@@ _ing_old _ing_kept
# applies only if requested: kubectl -n $NS delete ing old-http   (otherwise do NOT touch it)
@@ _ing_exp
# expiry:      date -u -d "\$(openssl x509 -enddate -noout -in $W/tls.crt | cut -d= -f2)" +%F > $W/expiry.txt
@@ _ing_fp
# fingerprint: openssl x509 -noout -fingerprint -sha256 -in $W/tls.crt | cut -d= -f2 > $W/fingerprint.txt
@@ _ing_ann
# annotation:  kubectl -n $NS annotate ing $ING nginx.ingress.kubernetes.io/ssl-redirect="$ANNV"
EOF
}
