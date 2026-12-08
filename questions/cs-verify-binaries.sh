# shellcheck shell=bash
TITLE="Verify release binaries and install only the genuine one"
DOMAIN=CS
POINTS=7
PARAMS=(TAG GOOD VER1 VER2 N1 N2 N3 N4)
STUDY=("Verify binaries with checksums|https://kubernetes.io/docs/tasks/tools/install-kubectl-linux/#validate-the-kubectl-binary-with-checksum-file" "Supply chain security|https://kubernetes.io/docs/concepts/security/supply-chain-security/")

q_params() {
  local names=(kubelet kubectl kubeadm kube-proxy kube-apiserver etcd kube-scheduler)
  hex TAG 4; pick GOOD 1 2 3 4; shuffle names; N1=${names[0]}; N2=${names[1]}; N3=${names[2]}; N4=${names[3]}
  rint VER1 28 31; rint VER2 24 27
}

q_setup() {
  mkdir -p "$W/v1.$VER1" "$W/v1.$VER2"
  local i n g
  for i in 1 2 3 4; do n=N$i; head -c 4096 /dev/urandom | base64 > "$W/v1.$VER1/${!n}"; done
  head -c 2048 /dev/urandom | base64 > "$W/v1.$VER2/${N1}"
  g=N$GOOD
  sha512sum "$W/v1.$VER1/${!g}" | cut -d' ' -f1 > "$W/v1.$VER1.sha512"
  sha512sum "$W/v1.$VER2/${N1}" | cut -d' ' -f1 > "$W/v1.$VER2.sha512"     # the OLD release's hash: do not use it
}
_good() { local g=N$GOOD; echo "${!g}"; }

q_task() {
  cat <<EOF
Directory $W holds downloads for two releases (v1.$VER1 and v1.$VER2), each with
a published checksum file (v1.XX.sha512). You must install release v1.$VER1 only.

  1. In $W/v1.$VER1 find the one binary matching $W/v1.$VER1.sha512
     ($N1, $N2, $N3, $N4 are candidates) and DELETE the other three.
  2. Move the genuine binary to $W/verified/ and make it executable by everyone
     but writable by nobody (mode 0555).
  3. Write the name of the genuine binary into $W/genuine.txt
  4. Delete the entire directory of the old release v1.$VER2 and its checksum file.
Do not modify the checksum file for v1.$VER1.
EOF
}

_bn_inst() { local g; g=$(_good); [[ -f $W/verified/$g && $(stat -c %a "$W/verified/$g") == 555 &&
  $(sha512sum "$W/verified/$g" | cut -d' ' -f1) == "$(cat "$W/v1.$VER1.sha512")" ]]; }
_bn_gone() { [[ ! -e $W/v1.$VER1/$1 && ! -e $W/verified/$1 ]]; }
_bn_txt() { [[ $(tr -d '[:space:]' < "$W/genuine.txt") == "$(_good)" ]]; }
_bn_old() { [[ ! -e $W/v1.$VER2 && ! -e $W/v1.$VER2.sha512 && -f $W/v1.$VER1.sha512 ]]; }
q_check() {
  local i n g; g=$(_good)
  chk 3 "genuine $g installed in verified/ with mode 0555, content unchanged" _bn_inst
  for i in 1 2 3 4; do n=N$i; [[ ${!n} == "$g" ]] && continue; chk 1 "tampered ${!n} deleted" _bn_gone "${!n}"; done
  chk 1 "genuine.txt names $g" _bn_txt
  chk 1 "old release dir + checksum removed, current checksum kept" _bn_old
}

q_solution() {
  cat <<EOF
cd $W/v1.$VER1
sha512sum $N1 $N2 $N3 $N4        # compare with: cat ../v1.$VER1.sha512
# or: for f in *; do echo "\$(cat ../v1.$VER1.sha512)  \$f" | sha512sum -c; done
mkdir -p $W/verified && mv $(_good) $W/verified/ && chmod 0555 $W/verified/$(_good)
rm <the other three>
echo $(_good) > $W/genuine.txt
rm -rf $W/v1.$VER2 $W/v1.$VER2.sha512
EOF
}
