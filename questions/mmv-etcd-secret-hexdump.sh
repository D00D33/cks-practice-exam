# shellcheck shell=bash
TITLE="Read a Secret straight from etcd with etcdctl (hexdump) and report what you see"
DOMAIN=MMV
POINTS=9
EXCL=etcdsecret
PARAMS=(TAG NS NS2 SECRET KEY1 KEY2 VAL1)
STUDY=("Encrypting Confidential Data at Rest|https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/" "Verifying that data is encrypted|https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/#verifying-that-data-is-encrypted" "Operating etcd clusters for Kubernetes|https://kubernetes.io/docs/tasks/administer-cluster/configure-upgrade-etcd/" "etcdctl: interacting with etcd (v3)|https://etcd.io/docs/v3.5/dev-guide/interacting_v3/")
ETCD_CERTS=(--endpoints=https://127.0.0.1:2379 --cacert=/etc/kubernetes/pki/etcd/ca.crt --cert=/etc/kubernetes/pki/etcd/server.crt --key=/etc/kubernetes/pki/etcd/server.key)

q_available() { command -v etcdctl >/dev/null && command -v hexdump >/dev/null && [[ -f /etc/kubernetes/pki/etcd/server.key ]]; }

q_params() { hex TAG 4; pick NS finance hr legal; NS=$NS-$TAG; NS2=archive-$TAG; pick SECRET db-creds api-keys bank-login; pick KEY1 password token apikey; pick KEY2 username owner; hex VAL1 10; VAL1=pw-$VAL1; }

q_setup() {
  mkdir -p "$W"; k create ns "$NS"; k create ns "$NS2"
  k -n "$NS" create secret generic "$SECRET" --from-literal="$KEY1=$VAL1" --from-literal="$KEY2=svc-$TAG"
  k -n "$NS2" create secret generic "$SECRET" --from-literal="$KEY1=decoy-$TAG" --from-literal="$KEY2=other"
}
q_cleanup() { k delete ns "$NS2" --wait=false; default_cleanup; }

q_task() {
  cat <<EOF
Do NOT use kubectl to read the secret in this task: talk to etcd directly with etcdctl
(API v3; its endpoint and client certificates are described in the etcd static pod manifest).
Secret "$SECRET" in namespace $NS (a Secret with the same name exists in $NS2 as well).

  1. Read the stored object from etcd and write its hexdump (hexdump -C) to $W/secret.hex
  2. Write to $W/value.txt the value of the key "$KEY1" exactly as it is STORED in etcd
     (kubectl shows these values base64 encoded - etcd does not)
  3. Write one word to $W/state.txt:  encrypted  or  plaintext  - depending on how etcd
     stores this Secret
EOF
}

_ek() { echo "/registry/secrets/$NS/$SECRET"; }
_get() { ETCDCTL_API=3 etcdctl "${ETCD_CERTS[@]}" get "$(_ek)" "$@"; }
_norm() { sed 's/[[:space:]]*$//'; }
_hex() {
  [[ -s $W/secret.hex ]] || return 1
  local f; f=$(_norm < "$W/secret.hex")
  [[ $f == "$(_get | hexdump -C | _norm)" || $f == "$(_get --print-value-only | hexdump -C | _norm)" ]]
}
_hex_fmt() { grep -cE '^[0-9a-f]{8}  ' "$W/secret.hex" | grep -qvE '^[0-3]$' && grep -q '|' "$W/secret.hex"; }
_val() { [[ -s $W/value.txt ]] && [[ $(tr -d '[:space:]' < "$W/value.txt") == "$VAL1" ]]; }
_state() {
  local st=plaintext; _get --print-value-only | head -c 12 | grep -aq 'k8s:enc:' && st=encrypted
  [[ -s $W/state.txt ]] && [[ $(tr -d '[:space:]' < "$W/state.txt" | tr 'A-Z' 'a-z') == "$st" ]]
}
q_check() {
  chk 3 "secret.hex = hexdump -C of etcd's /registry/secrets/$NS/$SECRET (not the other namespace's)" _hex
  chk 1 "secret.hex is in hexdump -C format" _hex_fmt
  chk 3 "value.txt = stored value of $KEY1" _val
  chk 2 "state.txt matches how etcd really stores it" _state
}

q_solution() {
  cat <<EOF
grep -E 'cert-file|key-file|trusted-ca-file|listen-client' /etc/kubernetes/manifests/etcd.yaml
ETCDCTL_API=3 etcdctl --endpoints=https://127.0.0.1:2379 --cacert=/etc/kubernetes/pki/etcd/ca.crt \\
  --cert=/etc/kubernetes/pki/etcd/server.crt --key=/etc/kubernetes/pki/etcd/server.key \\
  get /registry/secrets/$NS/$SECRET | hexdump -C > $W/secret.hex
# the key path is /registry/secrets/<namespace>/<name> - mind the namespace: $NS2 holds a decoy with the same name.
# the value shows up raw in the ASCII column (it may be split over two lines): $VAL1
echo $VAL1 > $W/value.txt
# a value starting with "k8s:enc:aescbc:v1:<key>" means encrypted at rest; readable text means plaintext:
echo plaintext > $W/state.txt     # (unless encryption at rest was enabled and the secret rewritten)
EOF
}
