# shellcheck shell=bash
TITLE="Encrypt Secrets at rest in etcd and prove it"
DOMAIN=MMV
POINTS=13
PARAMS=(TAG NS NS2 SECRET SECRET2 KEYNAME PW)
STUDY=("Encrypting Secret data at rest|https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/" "Verifying that data is encrypted|https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/#verifying-that-data-is-encrypted" "etcdctl: interacting with etcd (v3)|https://etcd.io/docs/v3.5/dev-guide/interacting_v3/")
APISERVER=/etc/kubernetes/manifests/kube-apiserver.yaml
ENC=/etc/kubernetes/enc/enc.yaml
ETCDCTL=(etcdctl --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/etcd/server.crt --key=/etc/kubernetes/pki/etcd/server.key)

q_available() { command -v etcdctl >/dev/null && command -v hexdump >/dev/null && [[ -f $APISERVER && -f /etc/kubernetes/pki/etcd/server.key ]]; }

q_params() { hex TAG 4; pick NS vault finance hr; NS=$NS-$TAG; NS2=archive-$TAG; pick SECRET db-creds api-key card-data; pick SECRET2 backup-key legacy-pass; pick KEYNAME "key-$TAG" "k1-$TAG"; hex PW 10; PW=pw-$PW; }

q_setup() {
  mkdir -p "$W"; backup_file "$APISERVER"
  k create ns "$NS"; k create ns "$NS2"
  k -n "$NS" create secret generic "$SECRET" --from-literal=password="$PW"
  k -n "$NS2" create secret generic "$SECRET2" --from-literal=password="pw2-$TAG-$RANDOM"
}

# Roll back: make the API server able to read everything in plaintext before dropping the config.
q_cleanup() {
  if [[ -f $ENC ]] && grep -q -- '--encryption-provider-config' "$APISERVER"; then
    local key kname
    key=$(grep -oE 'secret: *[A-Za-z0-9+/=]+' "$ENC" | head -1 | awk '{print $2}')
    kname=$(grep -oE 'name: *[^ ,}]+' "$ENC" | head -1 | awk '{print $2}')
    if [[ -n $key ]]; then
      cat > "$ENC.rollback" <<EOF
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
- resources: [secrets]
  providers:
  - identity: {}
  - aescbc:
      keys:
      - {name: $kname, secret: $key}
EOF
      cp "$ENC.rollback" "$ENC"
      crictl ps --name kube-apiserver -q | xargs -r crictl stop
      wait_apiserver 15
      k get secrets -A -o json | k replace -f - >/dev/null
    fi
  fi
  k delete ns "$NS2" --wait=false
  default_cleanup
}

q_task() {
  cat <<EOF
Secrets are stored in plaintext in etcd. You will prove that, fix it, and prove the fix - using
etcdctl directly (API v3; endpoint and client certificates are in the etcd static pod manifest,
and etcdctl is installed). Secret $SECRET (namespace $NS) and a secret named $SECRET2
(namespace $NS2) exist.

  1. BEFORE changing anything: read the Secret $SECRET of namespace $NS from etcd and write the
     password value exactly as it is stored there to $W/before.txt
     (kubectl shows it base64 encoded - etcd does not).
  2. Create an EncryptionConfiguration at $ENC for resource "secrets": provider aescbc with
     one key named $KEYNAME (a random 32-byte key, base64 encoded), and the identity
     provider listed AFTER it so old data stays readable.
  3. Pass it to kube-apiserver (flag + the volume/volumeMount it needs); the API server
     must come back healthy.
  4. Re-encrypt ALL existing Secrets in ALL namespaces. $NS/$SECRET and $NS2/$SECRET2 must end
     up encrypted in etcd.
  5. AFTER the change: write the hexdump (hexdump -C) of the stored object of $NS/$SECRET, read
     with etcdctl, to $W/after.hex, and the exact prefix with which etcd now stores it (the text
     before the binary payload, starting with "k8s:enc") to $W/prefix.txt
EOF
}

_en_flag() { grep -q -- "--encryption-provider-config=$ENC" "$APISERVER"; }
_en_mount() { grep -Eq 'mountPath: */etc/kubernetes/enc' "$APISERVER" && grep -Eq 'path: */etc/kubernetes/enc' "$APISERVER"; }
_en_file() { [[ -f $ENC ]] && grep -q 'aescbc' "$ENC" && grep -q "name: $KEYNAME" "$ENC" && grep -Eq 'secrets' "$ENC" && awk '/aescbc:/{a=NR} /identity:/{i=NR} END{exit !(a && i && a < i)}' "$ENC"; }
_en_key() { [[ $(grep -oE 'secret: *[A-Za-z0-9+/=]+' "$ENC" | head -1 | awk '{print $2}' | base64 -d 2>/dev/null | wc -c) == 32 ]]; }
_en_etcd() { ETCDCTL_API=3 "${ETCDCTL[@]}" get "/registry/secrets/$1/$2" --print-value-only 2>/dev/null | grep -aq "k8s:enc:aescbc:v1:$KEYNAME"; }
_ek() { echo "/registry/secrets/$NS/$SECRET"; }
_eget() { ETCDCTL_API=3 etcdctl --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/etcd/server.crt --key=/etc/kubernetes/pki/etcd/server.key get "$(_ek)" "$@"; }
_en_before() { [[ -s $W/before.txt && $(tr -d '[:space:]' < "$W/before.txt") == "$PW" ]]; }
_en_after() { local n='s/[[:space:]]*$//' f; [[ -s $W/after.hex ]] || return 1; f=$(sed "$n" "$W/after.hex")
  _eget --print-value-only | head -c 12 | grep -aq 'k8s:enc:' && { [[ $f == "$(_eget | hexdump -C | sed "$n")" || $f == "$(_eget --print-value-only | hexdump -C | sed "$n")" ]]; }; }
_en_txt() { [[ $(tr -d '[:space:]' < "$W/prefix.txt") == "k8s:enc:aescbc:v1:$KEYNAME" ]]; }
q_check() {
  wait_for 120 api_ready
  chk 1 "kube-apiserver has --encryption-provider-config=$ENC" _en_flag
  chk 1 "$ENC is mounted into the kube-apiserver pod" _en_mount
  chk 1 "config: secrets, aescbc key $KEYNAME, identity after aescbc" _en_file
  chk 1 "key is 32 bytes (base64)" _en_key
  chk 1 "API server healthy" api_ready
  chk 2 "$NS/$SECRET stored as k8s:enc:aescbc:v1:$KEYNAME in etcd" _en_etcd "$NS" "$SECRET"
  chk 2 "$NS2/$SECRET2 (other namespace) stored encrypted too" _en_etcd "$NS2" "$SECRET2"
  chk 1 "prefix.txt = k8s:enc:aescbc:v1:$KEYNAME" _en_txt
  chk 2 "before.txt: the plaintext password read from etcd BEFORE encryption" _en_before
  chk 2 "after.hex: hexdump of the now-encrypted object, read with etcdctl" _en_after
}

q_solution() {
  cat <<EOF
mkdir -p /etc/kubernetes/enc
KEY=\$(head -c 32 /dev/urandom | base64)
cat > $ENC <<YAML
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
- resources: [secrets]
  providers:
  - aescbc:
      keys:
      - {name: $KEYNAME, secret: \$KEY}
  - identity: {}
YAML
# $APISERVER:
#   command: - --encryption-provider-config=$ENC
#   volumeMounts: - {name: enc, mountPath: /etc/kubernetes/enc, readOnly: true}
#   volumes:      - {name: enc, hostPath: {path: /etc/kubernetes/enc, type: DirectoryOrCreate}}
# when the API server is back (existing secrets are only re-written, hence encrypted, by an update):
kubectl get secrets -A -o json | kubectl replace -f -
ETCDCTL_API=3 etcdctl --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/etcd/server.crt \\
  --key=/etc/kubernetes/pki/etcd/server.key get /registry/secrets/$NS/$SECRET | hexdump -C | head
echo k8s:enc:aescbc:v1:$KEYNAME > $W/prefix.txt
# step 1 (do it FIRST, while the data is still plaintext) - the value is visible in the ASCII column:
#   ETCDCTL_API=3 etcdctl --cacert=... --cert=... --key=... get /registry/secrets/$NS/$SECRET | hexdump -C      -> $PW
#   echo $PW > $W/before.txt
# step 5: the same command again now shows  k8s:enc:aescbc:v1:$KEYNAME  followed by unreadable bytes:
#   ETCDCTL_API=3 etcdctl ... get /registry/secrets/$NS/$SECRET | hexdump -C > $W/after.hex
EOF
}
