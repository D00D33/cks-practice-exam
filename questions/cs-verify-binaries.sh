# shellcheck shell=bash
TITLE="Verify release binaries and install only the genuine one"
DOMAIN=CS
TOOLS=(sha512sum sha256sum)
TOPICS=(binaries checksum)
POINTS=8
PARAMS=(TAG GOOD ALGO FMT DIRN KV DV MODE REQ N1 N2 N3 N4)
STUDY=("Verify binaries with checksums|https://kubernetes.io/docs/tasks/tools/install-kubectl-linux/#validate-the-kubectl-binary-with-checksum-file" "Supply chain security|https://kubernetes.io/docs/concepts/security/supply-chain-security/" "Verify signed Kubernetes artifacts|https://kubernetes.io/docs/tasks/administer-cluster/verify-signed-artifacts/")

# ALGO: hash algorithm of the published checksum file     FMT: bare (one hash) | manifest (one "hash  name" line per binary)
# DIRN: which release must be installed (newest | oldest)  MODE: required file mode   REQ: optional extra steps
q_params() {
  local names=(kubelet kubectl kubeadm kube-proxy kube-apiserver etcd kube-scheduler) lo hi
  hex TAG 4; pick GOOD 1 2 3 4; shuffle names; N1=${names[0]}; N2=${names[1]}; N3=${names[2]}; N4=${names[3]}
  pick ALGO sha512 sha256; pick FMT bare manifest; pick DIRN newest oldest; pick MODE 0555 0500
  rint lo 24 27; rint hi 28 31
  if [[ $DIRN == newest ]]; then KV=$hi; DV=$lo; else KV=$lo; DV=$hi; fi
  pickset REQ 2 txt hashtxt olddir
}

_sum() { "${ALGO}sum" "$@"; }
_good() { local g=N$GOOD; echo "${!g}"; }
_cf() { echo "$W/v1.$KV.$ALGO"; }
_expected() { if [[ $FMT == bare ]]; then tr -d '[:space:]' < "$(_cf)"; else grep -E " $(_good)\$" "$(_cf)" | cut -d' ' -f1; fi; }

q_setup() {
  mkdir -p "$W/v1.$KV" "$W/v1.$DV"
  local i n; for i in 1 2 3 4; do n=N$i; head -c 4096 /dev/urandom | base64 > "$W/v1.$KV/${!n}"; done
  head -c 2048 /dev/urandom | base64 > "$W/v1.$DV/$N1"
  if [[ $FMT == bare ]]; then
    _sum "$W/v1.$KV/$(_good)" | cut -d' ' -f1 > "$(_cf)"
  else
    : > "$(_cf)"; for i in 1 2 3 4; do n=N$i; printf '%s  %s\n' "$(_sum "$W/v1.$KV/${!n}" | cut -d' ' -f1)" "${!n}" >> "$(_cf)"; done
    for i in 1 2 3 4; do n=N$i; [[ $i == "$GOOD" ]] || echo "tampered" >> "$W/v1.$KV/${!n}"; done      # changed AFTER the checksums were published
  fi
  _sum "$W/v1.$DV/$N1" | cut -d' ' -f1 > "$W/v1.$DV.$ALGO"     # the other release's hash: do not use it
}

q_task() {
  local what="a published checksum file (v1.XX.$ALGO) holding the $ALGO hash of the genuine binary"
  [[ $FMT == manifest ]] && what="a published checksum manifest (v1.XX.$ALGO, one line per binary: hash and file name)"
  local ex=""
  has REQ txt && ex+="  - Write the name of the genuine binary into $W/genuine.txt"$'\n'
  has REQ hashtxt && ex+="  - Write the ${ALGO} hash of the genuine binary (hash only) into $W/genuine.hash"$'\n'
  has REQ olddir && ex+="  - Delete the entire directory of the other release v1.$DV and its checksum file."$'\n'
  cat <<EOF
Directory $W holds downloads for two releases (v1.$KV and v1.$DV), each with $what.
You must install the $DIRN release, v1.$KV, and nothing from the other one. Use ${ALGO}sum to verify.

  1. In $W/v1.$KV find the one binary that matches the checksum file
     ($N1, $N2, $N3, $N4 are candidates) and DELETE the other three.
  2. Move the genuine binary to $W/verified/ and set its mode to $MODE.
$ex
Do not modify the checksum file of v1.$KV and do not edit any binary.
EOF
}

_bn_inst() { local g; g=$(_good); [[ -f $W/verified/$g && $(stat -c %a "$W/verified/$g") == "${MODE#0}" && $(_sum "$W/verified/$g" | cut -d' ' -f1) == "$(_expected)" ]]; }
_bn_gone() { [[ ! -e $W/v1.$KV/$1 && ! -e $W/verified/$1 ]]; }
_bn_txt() { [[ $(tr -d '[:space:]' < "$W/genuine.txt") == "$(_good)" ]]; }
_bn_hash() { [[ $(tr -d '[:space:]' < "$W/genuine.hash") == "$(_expected)" ]]; }
_bn_old() { [[ ! -e $W/v1.$DV && ! -e $W/v1.$DV.$ALGO && -f $(_cf) ]]; }
_bn_cf() { [[ -s $(_cf) ]] && { [[ $FMT == bare ]] || [[ $(wc -l < "$(_cf)") == 4 ]]; }; }
q_check() {
  local i n g; g=$(_good)
  chk 3 "genuine $g installed in verified/, mode $MODE, content unchanged" _bn_inst
  for i in 1 2 3 4; do n=N$i; [[ ${!n} == "$g" ]] && continue; chk 1 "tampered ${!n} deleted" _bn_gone "${!n}"; done
  has REQ txt && chk 1 "genuine.txt names $g" _bn_txt
  has REQ hashtxt && chk 1 "genuine.hash holds the ${ALGO} hash" _bn_hash
  has REQ olddir && chk 1 "other release v1.$DV and its checksum file removed" _bn_old
  chk 1 "checksum file of v1.$KV kept unmodified" _bn_cf
}

q_solution() {
  cat <<EOF
@@ *
cd $W/v1.$KV
${ALGO}sum $N1 $N2 $N3 $N4        # compare with: cat ../v1.$KV.$ALGO
# manifest: ${ALGO}sum -c ../v1.$KV.$ALGO   (the genuine file is the only one reported OK)
# bare hash: for f in *; do echo "\$(cat ../v1.$KV.$ALGO)  \$f" | ${ALGO}sum -c; done
@@ _bn_inst _bn_gone _bn_cf
mkdir -p $W/verified && mv $(_good) $W/verified/ && chmod $MODE $W/verified/$(_good)
rm <the other three>
@@ _bn_txt
$(has REQ txt && echo "echo $(_good) > $W/genuine.txt")
@@ _bn_hash
$(has REQ hashtxt && echo "${ALGO}sum $W/verified/$(_good) | cut -d' ' -f1 > $W/genuine.hash")
@@ _bn_old
$(has REQ olddir && echo "rm -rf $W/v1.$DV $W/v1.$DV.$ALGO")
@@ *
# trap: v1.$DV is the $( [[ $DIRN == newest ]] && echo older || echo newer ) release - its hash file also exists; the task says which release to install ($DIRN = v1.$KV)
EOF
}
