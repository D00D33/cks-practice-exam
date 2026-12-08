# shellcheck shell=bash
TITLE="Encrypt Secrets at rest in etcd and prove it"
DOMAIN=MMV
POINTS=10
EXCL=etcdsecret
PARAMS=(TAG NS NS2 SECRET SECRET2 KEYNAME)
STUDY=("Encrypting Secret data at rest|https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/" "etcdctl|https://etcd.io/docs/v3.5/dev-guide/interacting_v3/")
APISERVER=/etc/kubernetes/manifests/kube-apiserver.yaml
ENC=/etc/kubernetes/enc/enc.yaml
ETCDCTL=(etcdctl --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/etcd/server.crt --key=/etc/kubernetes/pki/etcd/server.key)

q_available() { command -v etcdctl >/dev/null && [[ -f $APISERVER && -f /etc/kubernetes/pki/etcd/server.key ]]; }

q_params() { hex TAG 4; pick NS vault finance hr; NS=$NS-$TAG; NS2=archive-$TAG; pick SECRET db-creds api-key card-data; pick SECRET2 backup-key legacy-pass; pick KEYNAME "key-$TAG" "k1-$TAG"; }

q_setup() {
  mkdir -p "$W"; backup_file "$APISERVER"
  k create ns "$NS"; k create ns "$NS2"
  k -n "$NS" create secret generic "$SECRET" --from-literal=password="pw-$TAG-$RANDOM"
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
Secrets are stored in plaintext in etcd. Configure encryption at rest:

  1. Create an EncryptionConfiguration at $ENC for resource "secrets": provider aescbc with
     one key named $KEYNAME (a random 32-byte key, base64 encoded), and the identity
     provider listed AFTER it so old data stays readable.
  2. Pass it to kube-apiserver (flag + the volume/volumeMount it needs); the API server
     must come back healthy.
  3. Re-encrypt ALL existing Secrets in ALL namespaces. Secret $SECRET (namespace $NS) and
     secret $SECRET2 (namespace $NS2) must end up encrypted in etcd.
  4. Write the exact prefix with which etcd now stores these Secrets
     (the text before the binary payload, starting with "k8s:enc") to $W/prefix.txt
(etcd client certificates are in /etc/kubernetes/pki/etcd/; etcdctl is installed.)
EOF
}

_en_flag() { grep -q -- "--encryption-provider-config=$ENC" "$APISERVER"; }
_en_mount() { grep -Eq 'mountPath: */etc/kubernetes/enc' "$APISERVER" && grep -Eq 'path: */etc/kubernetes/enc' "$APISERVER"; }
_en_file() { [[ -f $ENC ]] && grep -q 'aescbc' "$ENC" && grep -q "name: $KEYNAME" "$ENC" && grep -Eq 'secrets' "$ENC" && awk '/aescbc:/{a=NR} /identity:/{i=NR} END{exit !(a && i && a < i)}' "$ENC"; }
_en_key() { [[ $(grep -oE 'secret: *[A-Za-z0-9+/=]+' "$ENC" | head -1 | awk '{print $2}' | base64 -d 2>/dev/null | wc -c) == 32 ]]; }
_en_etcd() { ETCDCTL_API=3 "${ETCDCTL[@]}" get "/registry/secrets/$1/$2" --print-value-only 2>/dev/null | grep -aq "k8s:enc:aescbc:v1:$KEYNAME"; }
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
EOF
}
