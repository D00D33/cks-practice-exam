# shellcheck shell=bash
TITLE="Fix kube-bench failures: etcd, controller-manager, scheduler and control-plane file permissions"
DOMAIN=CS
TOOLS=(kube-bench kubectl)
TOPICS=(kube-bench cis etcd file-permissions)
POINTS=10
PARAMS=(TAG STYLE ASK PLANT VALS ETCDUSR KEYSEL EVID)
HILITE=(kube-bench fixed.txt profiling bind-address client-cert-auth auto-tls peer-client-cert-auth peer-auto-tls use-service-account-credentials terminated-pod-gc-threshold)
STUDY=("kube-bench (checks, --check, --targets, remediation texts)|https://github.com/aquasecurity/kube-bench" "CIS Kubernetes Benchmark|https://www.cisecurity.org/benchmark/kubernetes" "Securing a cluster|https://kubernetes.io/docs/tasks/administer-cluster/securing-a-cluster/" "etcd security model (client-cert-auth, auto-tls, peer flags)|https://etcd.io/docs/v3.5/op-guide/security/")

# Paths are overridable only for the offline test (CKS_K8S_DIR / CKS_ETCD_DIR); on a node they are the kubeadm defaults.
CB_K8S=${CKS_K8S_DIR:-/etc/kubernetes}
CB_MAN=$CB_K8S/manifests
CB_PKI=$CB_K8S/pki
CB_EDIR=${CKS_ETCD_DIR:-/var/lib/etcd}
CB_API=$CB_MAN/kube-apiserver.yaml
CB_CM=$CB_MAN/kube-controller-manager.yaml
CB_SCH=$CB_MAN/kube-scheduler.yaml
CB_ETCDF=$CB_MAN/etcd.yaml
# flag names this question manages per component (everything else in the manifest must stay byte-identical)
CB_CMFLAGS='profiling|use-service-account-credentials|bind-address|terminated-pod-gc-threshold'
CB_SCHFLAGS='profiling|bind-address'
CB_ETCDFLAGS='client-cert-auth|auto-tls|peer-client-cert-auth|peer-auto-tls'

# key @ FALLBACK check id @ id prefix @ lower-case regex on kube-bench's own check text.
# q_setup derives every id from `kube-bench run --targets master,etcd --json` (match on text + section prefix);
# this table is ONLY the fallback when kube-bench is missing or its text does not match.
# Verified against aquasecurity/kube-bench cfg/cis-1.8, 1.9, 1.10 and 1.11 (master.yaml, etcd.yaml): numbering identical.
CB_TAB='cmgc@1.3.1@1.3.@terminated-pod-gc-threshold
cmprof@1.3.2@1.3.@--profiling
cmsac@1.3.3@1.3.@use-service-account-credentials
cmbind@1.3.7@1.3.@--bind-address
schprof@1.4.1@1.4.@--profiling
schbind@1.4.2@1.4.@--bind-address
ecca@2.2@2.@that the --client-cert-auth
eat@2.3@2.@that the --auto-tls
epca@2.5@2.@that the --peer-client-cert-auth
epat@2.6@2.@that the --peer-auto-tls
m_api@1.1.1@1.1.@api server pod specification file permissions
o_api@1.1.2@1.1.@api server pod specification file ownership
m_cm@1.1.3@1.1.@controller manager pod specification file permissions
o_cm@1.1.4@1.1.@controller manager pod specification file ownership
m_sch@1.1.5@1.1.@scheduler pod specification file permissions
o_sch@1.1.6@1.1.@scheduler pod specification file ownership
m_etcd@1.1.7@1.1.@etcd pod specification file permissions
o_etcd@1.1.8@1.1.@etcd pod specification file ownership
edmode@1.1.11@1.1.@etcd data directory permissions
edown@1.1.12@1.1.@etcd data directory ownership
k_admin@1.1.13@1.1.@(admin[.]conf|administrative credential) file permissions
ko_admin@1.1.14@1.1.@(admin[.]conf|administrative credential) file ownership
k_sch@1.1.15@1.1.@scheduler[.]conf file permissions
ko_sch@1.1.16@1.1.@scheduler[.]conf file ownership
k_cm@1.1.17@1.1.@controller-manager[.]conf file permissions
ko_cm@1.1.18@1.1.@controller-manager[.]conf file ownership
pkiown@1.1.19@1.1.@pki directory and file ownership
pkikeys@1.1.21@1.1.@pki key file permissions'

q_available() {
  command -v kube-bench >/dev/null && [[ -f $CB_API && -f $CB_CM && -f $CB_SCH && -f $CB_ETCDF && -d $CB_PKI && -d $CB_EDIR ]] &&
    [[ -f $CB_K8S/admin.conf && -f $CB_K8S/scheduler.conf && -f $CB_K8S/controller-manager.conf ]]
}

# STYLE  = a (check ids named)  b (components and symptoms in words, the student writes fixed.txt)  c (run kube-bench, fix every FAIL of sections 1.1 and 2)
# ASK    = the requirement groups of this exam (4-5): cm sch etcd (flags in the static pod manifests)  mf (manifest modes/owner)  kc (kubeconfig modes/owner)  pki  edir (/var/lib/etcd)
# PLANT  = the planted faults (keys, see CB_TAB); VALS = "key=value" details (mode to plant, true|absent for flags)
# ETCDUSR= etcd if that user exists on this node (only then is the data dir ownership 1.1.12 ever asked), else none
# KEYSEL = two numbers choosing which *.key files get loosened
q_params() {
  hex TAG 4; pick STYLE a b c
  local n nc nt nf cg fg it v i
  if [[ $STYLE == c ]]; then
    rint n 3 4; pickset fg "$n" mf kc pki edir; ASK="etcd $fg"
  else
    rint nc 2 3; pickset cg "$nc" cm sch etcd; rint nt 4 5; nf=$((nt - nc)); pickset fg "$nf" mf kc pki edir; ASK="$cg $fg"
  fi
  if id etcd >/dev/null 2>&1; then ETCDUSR=etcd; else ETCDUSR=none; fi
  rint i 0 40; rint n 0 40; KEYSEL="$i $n"
  PLANT=""; VALS="style=$STYLE"
  if has ASK cm; then
    rint n 1 2; pickset it "$n" cmprof cmsac cmbind cmgc; PLANT+=" $it"; pick v true absent; VALS+=" cmprof=$v"
  fi
  if has ASK sch; then
    rint n 1 2; pickset it "$n" schprof schbind; PLANT+=" $it"; pick v true absent; VALS+=" schprof=$v"
  fi
  if has ASK etcd; then
    rint n 1 3; pickset it "$n" ecca eat epca epat; PLANT+=" $it"
    pick v false absent; VALS+=" ecca=$v"; pick v false absent; VALS+=" epca=$v"
  fi
  if has ASK mf; then
    rint n 2 3; pickset it "$n" m_api m_cm m_sch m_etcd; PLANT+=" $it"
    for i in $it; do pick v 644 666 777 640 664; VALS+=" $i=$v"; done
    pick v none none o_api o_cm o_sch o_etcd; [[ $v == none ]] || PLANT+=" $v"
  fi
  if has ASK kc; then
    rint n 1 2; pickset it "$n" k_admin k_sch k_cm; PLANT+=" $it"
    for i in $it; do pick v 644 666 777 640 664; VALS+=" $i=$v"; done
    pick v none none ko_admin ko_sch ko_cm; [[ $v == none ]] || PLANT+=" $v"
  fi
  if has ASK pki; then
    if [[ $STYLE == c ]]; then PLANT+=" pkiown"   # 1.1.19 is scored (FAIL); the key-file check 1.1.21 is Manual (only WARN), so style c never uses it
    else
      pick v keys own both
      [[ $v == own ]] || PLANT+=" pkikeys"; [[ $v == keys ]] || PLANT+=" pkiown"
      pick v 644 640 666; VALS+=" pkikeys=$v"
    fi
  fi
  if has ASK edir; then
    PLANT+=" edmode"; pick v 755 750 777 770; VALS+=" edmode=$v"
    if [[ $ETCDUSR == etcd && $STYLE != c ]]; then pick v yes no; [[ $v == yes ]] && PLANT+=" edown"; fi
  fi
  PLANT=${PLANT# }
  [[ $STYLE == b ]] && EVID=yes || EVID=no
}

# ---------------------------------------------------------------- small helpers
_cb_val() { local t; for t in $VALS; do [[ $t == "$1="* ]] && { echo "${t#*=}"; return; }; done; }
_cb_grp() {
  case $1 in
    cm*) echo cm;; sch*) echo sch;; ecca|eat|epca|epat) echo etcd;; m_*|o_*) echo mf;;
    k_*|ko_*) echo kc;; pki*) echo pki;; ed*) echo edir;;
  esac
}
_cb_pk() { local k; for k in $PLANT; do [[ $(_cb_grp "$k") == "$1" ]] && echo "$k"; done; }   # planted keys of one group
_cb_id() {
  local i; i=$(awk -v k="$1" '$1 == k { print $2; exit }' "$W/.ids" 2>/dev/null)
  [[ -n $i ]] || i=$(awk -F@ -v k="$1" '$1 == k { print $2; exit }' <<< "$CB_TAB")
  echo "$i"
}
_cb_key_of() {
  local k; k=$(awk -v i="$1" '$2 == i { print $1; exit }' "$W/.ids" 2>/dev/null)
  [[ -n $k ]] || k=$(awk -F@ -v i="$1" '$2 == i { print $1; exit }' <<< "$CB_TAB")
  echo "$k"
}
_cb_idlist() { local k; for k in "$@"; do _cb_id "$k"; done | sort -uV | paste -sd, - | sed 's/,/, /g'; }
_cb_checks() { local l; l=$(_cb_idlist "$@"); if [[ $l == *,* ]]; then echo "checks $l"; else echo "check $l"; fi; }
_cb_comps() { local c; for c in cm sch etcd; do has ASK "$c" && echo "$c"; done; }
_cb_cfile() { case $1 in cm) echo "$CB_CM";; sch) echo "$CB_SCH";; etcd) echo "$CB_ETCDF";; esac; }
_cb_cnames() { case $1 in cm) echo "$CB_CMFLAGS";; sch) echo "$CB_SCHFLAGS";; etcd) echo "$CB_ETCDFLAGS";; esac; }
_cb_clabel() { case $1 in cm) echo kube-controller-manager;; sch) echo kube-scheduler;; etcd) echo etcd;; esac; }
_cb_flat() { jq -r '.. | objects | select(has("test_number")) | "\(.test_number)|\(.status)|\((.test_desc // "") | gsub("\n"; " "))"' 2>/dev/null; }
_cb_stat() { awk -F'|' -v i="$1" '$1 == i { print $2; exit }' "$W/.after" 2>/dev/null; }
_cb_inscope() { case $1 in 1.1.[1-8]|1.1.11|1.1.1[3-9]|2.[2-6]) return 0;; esac; return 1; }   # style c: sections 1.1 / 2 without CNI (1.1.9/10), etcd owner (1.1.12), certs (1.1.20)

# ---- flags of a static pod manifest (one argument per list item; the value is taken literally, quotes included)
_cb_flags() { tr -d '\r' < "$1" | sed -E -e 's/[[:space:]]+#.*$//' -e 's/^[[:space:]]*-[[:space:]]+//' -e 's/^"(.*)"$/\1/' -e "s/^'(.*)'\$/\\1/" -e 's/[[:space:]]+$//' | grep -E '^--'; }
_cb_fv() {   # FILE FLAG -> value (bare flag = true, flag twice = <dup>); rc 1 when absent
  local l; l=$(_cb_flags "$1" | grep -E -- "^--$2(=|\$)") || return 1
  [[ $(wc -l <<< "$l") -gt 1 ]] && { echo '<dup>'; return 0; }
  if [[ $l == *=* ]]; then echo "${l#*=}"; else echo true; fi
}
_cb_frm() { sed -i -E "/^[[:space:]]*-[[:space:]]+--$2(=.*)?[[:space:]]*\$/d" "$1"; }   # FILE FLAG
_cb_fset() {   # FILE COMMANDNAME FLAG VALUE : remove the flag everywhere, add it right behind the command name
  local f=$1 cmd=$2 ind
  _cb_frm "$f" "$3"
  ind=$(grep -m1 -E "^[[:space:]]*-[[:space:]]+$cmd[[:space:]]*\$" "$f" | sed -E 's/-.*$//')
  sed -i "/^[[:space:]]*-[[:space:]]\\+$cmd[[:space:]]*\$/a\\${ind}- --$3=$4" "$f"
}

# ---- permissions
_cb_rec() {   # remember the original mode and owner of a path (restored by q_cleanup)
  [[ -e $1 ]] || return 0
  awk -F'|' -v p="$1" '$1 == p { f = 1 } END { exit !f }' "$W/.modes" 2>/dev/null && return 0
  echo "$1|$(stat -c %a "$1")|$(stat -c %u:%g "$1")" >> "$W/.modes"
}
_cb_chmod() { _cb_rec "$1"; chmod "$2" "$1"; }
_cb_chown() { _cb_rec "$1"; chown "$2" "$1"; }
_cb_restore_modes() {
  local p m o
  [[ -f $W/.modes ]] || return 0
  while IFS='|' read -r p m o; do [[ -e $p ]] && { chmod "$m" "$p"; chown "$o" "$p"; }; done < "$W/.modes"
  return 0
}
_cb_modeok() {   # 600 or more restrictive, but still readable by its owner (no 000/200)
  local m; m=$(stat -c %a "$1") || return 1
  (( (8#$m & ~8#600) == 0 && (8#$m & 8#400) != 0 ))
}
_cb_own00() { [[ $(stat -c %u:%g "$1") == 0:0 ]]; }
_cb_all_modeok() { local f; while IFS= read -r f; do _cb_modeok "$f" || return 1; done < <(find "$1" -name "$2" -type f); }
_cb_pki_files() { find "$CB_PKI" -type f | sort; }

# ---------------------------------------------------------------- plant
_cb_plant() {
  local k=$1 v keys a b cnt f
  case $k in
    cmprof)  v=$(_cb_val cmprof); if [[ $v == absent ]]; then _cb_frm "$CB_CM" profiling; else _cb_fset "$CB_CM" kube-controller-manager profiling true; fi;;
    cmsac)   _cb_fset "$CB_CM" kube-controller-manager use-service-account-credentials false;;
    cmbind)  _cb_fset "$CB_CM" kube-controller-manager bind-address 0.0.0.0;;
    cmgc)    _cb_frm "$CB_CM" terminated-pod-gc-threshold;;
    schprof) v=$(_cb_val schprof); if [[ $v == absent ]]; then _cb_frm "$CB_SCH" profiling; else _cb_fset "$CB_SCH" kube-scheduler profiling true; fi;;
    schbind) _cb_fset "$CB_SCH" kube-scheduler bind-address 0.0.0.0;;
    # etcd: the API server authenticates with its own client certificate, so asking for less is safe; --auto-tls/--peer-auto-tls are
    # ignored by etcd while --cert-file/--peer-cert-file are set, so planting "true" changes nothing at runtime
    ecca)    v=$(_cb_val ecca); if [[ $v == absent ]]; then _cb_frm "$CB_ETCDF" client-cert-auth; else _cb_fset "$CB_ETCDF" etcd client-cert-auth false; fi;;
    eat)     _cb_fset "$CB_ETCDF" etcd auto-tls true;;
    epca)    v=$(_cb_val epca); if [[ $v == absent ]]; then _cb_frm "$CB_ETCDF" peer-client-cert-auth; else _cb_fset "$CB_ETCDF" etcd peer-client-cert-auth false; fi;;
    epat)    _cb_fset "$CB_ETCDF" etcd peer-auto-tls true;;
    m_api)   _cb_chmod "$CB_API" "$(_cb_val m_api)";;
    m_cm)    _cb_chmod "$CB_CM" "$(_cb_val m_cm)";;
    m_sch)   _cb_chmod "$CB_SCH" "$(_cb_val m_sch)";;
    m_etcd)  _cb_chmod "$CB_ETCDF" "$(_cb_val m_etcd)";;
    o_api)   _cb_chown "$CB_API" 65534:65534;;
    o_cm)    _cb_chown "$CB_CM" 65534:65534;;
    o_sch)   _cb_chown "$CB_SCH" 65534:65534;;
    o_etcd)  _cb_chown "$CB_ETCDF" 65534:65534;;
    k_admin) _cb_chmod "$CB_K8S/admin.conf" "$(_cb_val k_admin)";;
    k_sch)   _cb_chmod "$CB_K8S/scheduler.conf" "$(_cb_val k_sch)";;
    k_cm)    _cb_chmod "$CB_K8S/controller-manager.conf" "$(_cb_val k_cm)";;
    ko_admin) _cb_chown "$CB_K8S/admin.conf" 65534:65534;;
    ko_sch)  _cb_chown "$CB_K8S/scheduler.conf" 65534:65534;;
    ko_cm)   _cb_chown "$CB_K8S/controller-manager.conf" 65534:65534;;
    pkikeys)
      mapfile -t keys < <(find "$CB_PKI" -name '*.key' -type f | sort); cnt=${#keys[@]}
      read -r a b <<< "$KEYSEL"; a=$((a % cnt)); b=$(((a + 1 + b % (cnt > 1 ? cnt - 1 : 1)) % cnt))
      _cb_chmod "${keys[a]}" "$(_cb_val pkikeys)"; ((cnt > 1)) && _cb_chmod "${keys[b]}" "$(_cb_val pkikeys)";;
    pkiown)
      f=$CB_PKI/apiserver-kubelet-client.crt; [[ -f $f ]] || f=$(find "$CB_PKI" -name '*.crt' -type f | sort | head -1)
      _cb_chown "$f" 65534:65534;;
    edmode)  _cb_chmod "$CB_EDIR" "$(_cb_val edmode)";;
    edown)   _cb_chown "$CB_EDIR" 0:0;;
  esac
}

# Derive check ids from kube-bench itself (text + section), fall back to the table; truth = what the student has to fix.
_cb_derive() {
  local key fb pre re id k s
  : > "$W/.ids"; : > "$W/.bench0"
  command -v kube-bench >/dev/null 2>&1 && kube-bench run --targets master,etcd --json 2>/dev/null | _cb_flat > "$W/.bench0"
  while IFS='@' read -r key fb pre re; do
    id=""
    [[ -s $W/.bench0 ]] && id=$(awk -F'|' -v p="$pre" -v r="$re" 'index($1, p) == 1 && tolower($3) ~ r { print $1; exit }' "$W/.bench0")
    [[ $id =~ ^[0-9]+(\.[0-9]+)+$ ]] || id=$fb
    echo "$key $id" >> "$W/.ids"
  done <<< "$CB_TAB"
  for k in $PLANT; do _cb_id "$k"; done | sort -uV > "$W/.planted"
  cp "$W/.planted" "$W/.truth"
  if [[ $STYLE == c && -s $W/.bench0 ]]; then   # every in-scope FAIL kube-bench shows for the planted state, planted or not
    while IFS='|' read -r id s _; do [[ $s == FAIL ]] && _cb_inscope "$id" && echo "$id"; done < "$W/.bench0" >> "$W/.truth"
    sort -uV "$W/.truth" -o "$W/.truth"
  fi
  grep -vxFf "$W/.planted" "$W/.truth" > "$W/.extra"
  return 0
}

# ---------------------------------------------------------------- is the control plane up?
_cb_pod_ready() {   # component label
  k -n kube-system get pods -l "component=$1" -o json | jq -e '[.items[] | select(.metadata.deletionTimestamp == null)] | length > 0 and all(.[]; .status.phase == "Running" and ((.status.containerStatuses // []) | length > 0 and all(.[]; .ready)))'
}
_cb_live() {   # the flags the running static pod got from the kubelet are the ones in the manifest
  local f lbl n; f=$(_cb_cfile "$1"); lbl=$(_cb_clabel "$1"); n=$(_cb_cnames "$1")
  diff <(_cb_flags "$f" | grep -E "^--($n)(=|\$)" | sort) \
    <(k -n kube-system get pods -l "component=$lbl" -o json | jq -r '.items[0].spec.containers[0].command[]' | grep -E "^--($n)(=|\$)" | sort) >/dev/null
}
_cb_pods() {
  local l c
  api_ready || return 1
  for l in etcd kube-apiserver kube-controller-manager kube-scheduler; do _cb_pod_ready "$l" || return 1; done
  for c in $(_cb_comps); do _cb_live "$c" || return 1; done
}
_cb_settled() { _cb_pods; }

# ---------------------------------------------------------------- the task
q_setup() {
  mkdir -p "$W"; : > "$W/.modes"
  local f k
  for f in "$CB_API" "$CB_CM" "$CB_SCH" "$CB_ETCDF"; do backup_file "$f"; done
  # 1. manifest flags (kubelet recreates the pods; an etcd restart interrupts the API for a while)
  for k in $PLANT; do case $(_cb_grp "$k") in cm|sch|etcd) _cb_plant "$k";; esac; done
  # what is not planted for an asked component is already right, so only the planted checks fail
  has ASK cm && ! has PLANT cmprof && _cb_fset "$CB_CM" kube-controller-manager profiling false
  has ASK sch && ! has PLANT schprof && _cb_fset "$CB_SCH" kube-scheduler profiling false
  if has ASK etcd; then wait_apiserver 40; fi
  wait_for 180 _cb_settled
  # 2. file modes and owners (loosening only: root still reads everything, the cluster is not affected)
  for k in $PLANT; do case $(_cb_grp "$k") in cm|sch|etcd) ;; *) _cb_plant "$k";; esac; done
  # 3. ids and truth from kube-bench itself
  _cb_derive
}
q_cleanup() { _cb_restore_modes; default_cleanup; }   # manifests (content, mode, owner) come back through backup_file / cks-exam reset (cp -a)

_cb_say() {   # one planted key in words (style b)
  case $1 in
    cmprof) echo "the controller manager exposes its profiling endpoint";;
    cmsac) echo "the controller manager does not give each of its controllers its own service account credentials";;
    cmbind) echo "the controller manager listens on all network interfaces instead of the loopback address only";;
    cmgc) echo "the controller manager has no threshold for garbage-collecting terminated pods";;
    schprof) echo "the scheduler exposes its profiling endpoint";;
    schbind) echo "the scheduler listens on all network interfaces instead of the loopback address only";;
    ecca) echo "etcd does not require clients to present a certificate";;
    eat) echo "etcd may generate its own self-signed certificates for client connections";;
    epca) echo "etcd does not require its peers to present a certificate";;
    epat) echo "etcd may generate its own self-signed certificates for peer connections";;
  esac
}

q_task() {
  local g l n k out="" ids pre="" post=""
  case $STYLE in
    a)
      cat <<EOF
Node $(NODE_NAME) is the control-plane node of a kubeadm cluster (static pods in $CB_MAN). A CIS scan with
kube-bench reported FAIL (or, for manual checks, WARN) results for the checks below. Fix them on this node. (Hint: kube-bench run --targets master
covers section 1, --targets etcd covers section 2; --check ID,ID shows single checks with their remediation text.)

EOF
      for g in $ASK; do
        case $g in
          cm) echo "  - kube-controller-manager: $(_cb_checks $(_cb_pk cm))";;
          sch) echo "  - kube-scheduler: $(_cb_checks $(_cb_pk sch))";;
          etcd) echo "  - etcd: $(_cb_checks $(_cb_pk etcd))";;
          mf) echo "  - pod specification files in $CB_MAN: every check among 1.1.1 - 1.1.8 that fails";;
          kc) echo "  - kubeconfig files in $CB_K8S: every check among 1.1.13 - 1.1.18 that fails";;
          pki) echo "  - the PKI directory $CB_PKI: every check among 1.1.19 and 1.1.21 that fails";;
          edir) if has PLANT edown; then echo "  - the etcd data directory $CB_EDIR: every check among 1.1.11 and 1.1.12 that fails"
                else echo "  - the etcd data directory $CB_EDIR: check 1.1.11 if it fails"; fi;;
        esac
      done;;
    b)
      cat <<EOF
A security review of the control-plane node $(NODE_NAME) (kubeadm cluster, static pods in $CB_MAN) found deviations
from the CIS Kubernetes Benchmark. kube-bench knows the matching checks.

EOF
      for g in $ASK; do
        case $g in
          cm|sch|etcd)
            out=""; for k in $(_cb_pk "$g"); do out+="; $(_cb_say "$k")"; done
            case $g in cm) l="kube-controller-manager";; sch) l="kube-scheduler";; etcd) l="etcd";; esac
            echo "  - $l: ${out#; }";;
          mf) echo "  - the static pod manifests in $CB_MAN are accessible to other users than root or not owned by root";;
          kc) echo "  - the kubeconfig files admin.conf, scheduler.conf and controller-manager.conf in $CB_K8S are too permissive or not owned by root";;
          pki) echo "  - the PKI directory $CB_PKI contains files that are too permissive or not owned by root:root";;
          edir) echo "  - the etcd data directory $CB_EDIR has loose permissions or the wrong owner";;
        esac
      done;;
    c)
      cat <<EOF
Run kube-bench on node $(NODE_NAME) for the master and etcd targets (kubeadm cluster, static pods in $CB_MAN).
Fix every check that is reported as FAIL

  - in section 1.1 (permissions and ownership of the control-plane files), except 1.1.9, 1.1.10, 1.1.12 and 1.1.20, and
  - in section 2 (etcd).

Leave everything else alone (WARN entries, the excluded checks, sections 1.2 - 1.4).
EOF
      ;;
  esac
  echo
  cat <<EOF
Rules:
  - Change only what the failing checks require: no other flags, images or ports in the manifests.
  - The control plane must be healthy afterwards: etcd, kube-apiserver, kube-controller-manager and kube-scheduler
    Running and Ready in kube-system (an etcd restart interrupts the API for a short while - wait for it).
  - Files must stay readable by root: restrict, but do not lock the files (no chmod 000).
EOF
  [[ $EVID == yes ]] && echo "  - Write the CIS check IDs you fixed, one per line, sorted ascending (format like 1.2.3), to $W/fixed.txt"
  return 0
}

# ---------------------------------------------------------------- grading
# primary: the manifest flag or file mode/owner itself; secondary: kube-bench re-run ($W/.after), only an explicit FAIL/WARN counts
_cb_static() {
  local v
  case $1 in
    cmprof)  [[ $(_cb_fv "$CB_CM" profiling) == false ]];;
    cmsac)   [[ $(_cb_fv "$CB_CM" use-service-account-credentials) == true ]];;
    cmbind)  [[ $(_cb_fv "$CB_CM" bind-address) == 127.0.0.1 ]];;       # kube-bench also passes when the flag is missing - the default would listen on 0.0.0.0
    cmgc)    [[ $(_cb_fv "$CB_CM" terminated-pod-gc-threshold) =~ ^[1-9][0-9]*$ ]];;
    schprof) [[ $(_cb_fv "$CB_SCH" profiling) == false ]];;
    schbind) [[ $(_cb_fv "$CB_SCH" bind-address) == 127.0.0.1 ]];;
    ecca)    [[ $(_cb_fv "$CB_ETCDF" client-cert-auth) == true ]];;
    epca)    [[ $(_cb_fv "$CB_ETCDF" peer-client-cert-auth) == true ]];;
    eat)     v=$(_cb_fv "$CB_ETCDF" auto-tls); [[ $v != true && $v != '<dup>' ]];;
    epat)    v=$(_cb_fv "$CB_ETCDF" peer-auto-tls); [[ $v != true && $v != '<dup>' ]];;
    m_api)   _cb_modeok "$CB_API";;
    m_cm)    _cb_modeok "$CB_CM";;
    m_sch)   _cb_modeok "$CB_SCH";;
    m_etcd)  _cb_modeok "$CB_ETCDF";;
    o_api)   _cb_own00 "$CB_API";;
    o_cm)    _cb_own00 "$CB_CM";;
    o_sch)   _cb_own00 "$CB_SCH";;
    o_etcd)  _cb_own00 "$CB_ETCDF";;
    k_admin) _cb_modeok "$CB_K8S/admin.conf" && { [[ ! -e $CB_K8S/super-admin.conf ]] || _cb_modeok "$CB_K8S/super-admin.conf"; };;
    k_sch)   _cb_modeok "$CB_K8S/scheduler.conf";;
    k_cm)    _cb_modeok "$CB_K8S/controller-manager.conf";;
    ko_admin) _cb_own00 "$CB_K8S/admin.conf" && { [[ ! -e $CB_K8S/super-admin.conf ]] || _cb_own00 "$CB_K8S/super-admin.conf"; };;
    ko_sch)  _cb_own00 "$CB_K8S/scheduler.conf";;
    ko_cm)   _cb_own00 "$CB_K8S/controller-manager.conf";;
    pkikeys) _cb_all_modeok "$CB_PKI" '*.key';;
    pkiown)  [[ $(find "$CB_PKI" | xargs -r stat -c %u:%g | sort -u) == 0:0 ]];;
    edmode)  [[ $(stat -c %a "$CB_EDIR") == 700 ]];;
    edown)   [[ $(stat -c %U:%G "$CB_EDIR") == etcd:etcd ]];;
    *) return 1;;
  esac
}
_cb_bench_ok() { local s; [[ -s $W/.after ]] || return 0; s=$(_cb_stat "$1"); [[ -z $s || $s == PASS ]]; }
_cb_item() { _cb_static "$1" && _cb_bench_ok "$(_cb_id "$1")"; }
_cb_g_cm() { _cb_item "$1"; }
_cb_g_sch() { _cb_item "$1"; }
_cb_g_etcd() { _cb_item "$1"; }
_cb_g_mf() { _cb_item "$1"; }
_cb_g_kc() { _cb_item "$1"; }
_cb_g_pki() { _cb_item "$1"; }
_cb_g_edir() { _cb_item "$1"; }

_cb_parses() {
  if python3 -c 'import yaml' 2>/dev/null; then python3 -c 'import sys, yaml; d = yaml.safe_load(open(sys.argv[1])); assert d["kind"] == "Pod"' "$1"
  else grep -q '^kind: Pod' "$1" && k create --dry-run=client --validate=false -f "$1" -o name; fi
}
_cb_rest() { tr -d '\r' < "$1" | grep -vE '^[[:space:]]*(#|$)' | grep -vE "^[[:space:]]*-[[:space:]]+[\"']?--($2)([^a-z-]|\$)"; }
_cb_keep() {   # touched manifests parse and are unchanged apart from the flags of this question (images, ports, other flags)
  local c f b
  for c in $(_cb_comps); do
    f=$(_cb_cfile "$c"); b=$STATE/backup/$(echo "$f" | tr / _)
    _cb_parses "$f" || return 1
    [[ -f $b ]] || continue
    diff <(_cb_rest "$f" "$(_cb_cnames "$c")") <(_cb_rest "$b" "$(_cb_cnames "$c")") >/dev/null || return 1
  done
}
_cb_safe() {   # nothing locked down so far that the owner cannot read it, etcd directory still usable, owner root (or the etcd user)
  local f
  for f in "$CB_API" "$CB_CM" "$CB_SCH" "$CB_ETCDF" "$CB_K8S/admin.conf" "$CB_K8S/scheduler.conf" "$CB_K8S/controller-manager.conf"; do
    [[ -f $f ]] || continue; (( 8#$(stat -c %a "$f") & 8#400 )) || return 1
  done
  for f in $(find "$CB_PKI" -name '*.key' -type f); do (( 8#$(stat -c %a "$f") & 8#400 )) || return 1; done
  (( (8#$(stat -c %a "$CB_EDIR") & 8#700) == 8#700 )) || return 1
  case $(stat -c %U "$CB_EDIR") in root|etcd) return 0;; esac
  return 1
}
_cb_fixed() {   # style b: the ids written to fixed.txt are exactly the checks that were planted
  [[ -s $W/fixed.txt ]] || return 1
  diff <(grep -oE '[0-9]+(\.[0-9]+)+' "$W/fixed.txt" | sort -uV) <(for k in $PLANT; do _cb_id "$k"; done | sort -uV) >/dev/null
}
_cb_scope() {   # style c: other in-scope FAILs kube-bench showed at the start are fixed, and a re-run shows no FAIL left in scope
  local id k s
  if [[ -s $W/.extra ]]; then
    while read -r id; do
      k=$(_cb_key_of "$id")
      if [[ -n $k ]]; then _cb_static "$k" || return 1; else s=$(_cb_stat "$id"); [[ -z $s || $s == PASS ]] || return 1; fi
    done < "$W/.extra"
  fi
  [[ -s $W/.after ]] || return 0
  while IFS='|' read -r id s _; do [[ $s == FAIL ]] && _cb_inscope "$id" && return 1; done < "$W/.after"
  return 0
}
_cb_desc() {
  local i; i=$(_cb_id "$1")
  case $1 in
    cmprof) echo "$i controller-manager: --profiling=false";;
    cmsac) echo "$i controller-manager: --use-service-account-credentials=true";;
    cmbind) echo "$i controller-manager: --bind-address=127.0.0.1";;
    cmgc) echo "$i controller-manager: --terminated-pod-gc-threshold set to a positive number";;
    schprof) echo "$i scheduler: --profiling=false";;
    schbind) echo "$i scheduler: --bind-address=127.0.0.1";;
    ecca) echo "$i etcd: --client-cert-auth=true";;
    eat) echo "$i etcd: --auto-tls not true";;
    epca) echo "$i etcd: --peer-client-cert-auth=true";;
    epat) echo "$i etcd: --peer-auto-tls not true";;
    m_api) echo "$i kube-apiserver.yaml mode 600 or more restrictive";;
    m_cm) echo "$i kube-controller-manager.yaml mode 600 or more restrictive";;
    m_sch) echo "$i kube-scheduler.yaml mode 600 or more restrictive";;
    m_etcd) echo "$i etcd.yaml mode 600 or more restrictive";;
    o_api) echo "$i kube-apiserver.yaml owned by root:root";;
    o_cm) echo "$i kube-controller-manager.yaml owned by root:root";;
    o_sch) echo "$i kube-scheduler.yaml owned by root:root";;
    o_etcd) echo "$i etcd.yaml owned by root:root";;
    k_admin) echo "$i admin.conf mode 600 or more restrictive";;
    k_sch) echo "$i scheduler.conf mode 600 or more restrictive";;
    k_cm) echo "$i controller-manager.conf mode 600 or more restrictive";;
    ko_admin) echo "$i admin.conf owned by root:root";;
    ko_sch) echo "$i scheduler.conf owned by root:root";;
    ko_cm) echo "$i controller-manager.conf owned by root:root";;
    pkikeys) echo "$i every *.key below $CB_PKI mode 600 or more restrictive";;
    pkiown) echo "$i everything below $CB_PKI owned by root:root";;
    edmode) echo "$i etcd data directory mode 700";;
    edown) echo "$i etcd data directory owned by etcd:etcd";;
  esac
}
_cb_afterbench() {
  [[ -d $W ]] && command -v kube-bench >/dev/null 2>&1 || return 0
  rm -f "$W/.after"; kube-bench run --targets master,etcd --json 2>/dev/null | _cb_flat > "$W/.after"
}

q_check() {
  wait_for 180 _cb_settled
  _cb_afterbench
  local k g w
  for k in $PLANT; do
    g=$(_cb_grp "$k"); w=1; case $g in cm|sch|etcd) w=2;; esac
    chk "$w" "$(_cb_desc "$k")" "_cb_g_$g" "$k"
  done
  [[ $STYLE == c ]] && chk 2 "all other FAIL results of sections 1.1 / 2 are fixed too, none left in a kube-bench re-run" _cb_scope
  chk 2 "etcd, kube-apiserver, kube-controller-manager and kube-scheduler Running and Ready, running with the manifest flags" _cb_pods
  chk 1 "touched manifests still valid, images and all other flags unchanged" _cb_keep
  chk 1 "nothing over-tightened (files readable by root, etcd directory usable, owners root/etcd)" _cb_safe
  [[ $EVID == yes ]] && chk 2 "fixed.txt lists exactly the check ids that were failing" _cb_fixed
  return 0
}

# ---------------------------------------------------------------- solution
_cb_sol_flag() {   # one planted flag as the fix line
  case $1 in
    cmprof) echo "    - --profiling=false                       # $(_cb_id cmprof): planted as $(_cb_val cmprof)";;
    cmsac) echo "    - --use-service-account-credentials=true  # $(_cb_id cmsac): planted as false";;
    cmbind) echo "    - --bind-address=127.0.0.1                # $(_cb_id cmbind): planted as 0.0.0.0 (removing the flag also passes kube-bench but listens on 0.0.0.0)";;
    cmgc) echo "    - --terminated-pod-gc-threshold=10        # $(_cb_id cmgc): planted as missing (any positive number)";;
    schprof) echo "    - --profiling=false                       # $(_cb_id schprof): planted as $(_cb_val schprof)";;
    schbind) echo "    - --bind-address=127.0.0.1                # $(_cb_id schbind): planted as 0.0.0.0";;
    ecca) echo "    - --client-cert-auth=true                 # $(_cb_id ecca): planted as $(_cb_val ecca)";;
    eat) echo "    # remove - --auto-tls=true (or set =false)  # $(_cb_id eat)";;
    epca) echo "    - --peer-client-cert-auth=true            # $(_cb_id epca): planted as $(_cb_val epca)";;
    epat) echo "    # remove - --peer-auto-tls=true (or set =false)  # $(_cb_id epat)";;
  esac
}
q_solution() {
  local g k n any
  echo "@@ *"
  echo "# asked groups: $ASK ; planted faults: $PLANT ; style $STYLE"
  echo "# section 1.x = --targets master, section 2.x (etcd) = --targets etcd. Every static pod edit restarts that pod: watch kubectl -n kube-system get pods"
  echo "# keep backups of a manifest OUTSIDE $CB_MAN (cp x /root/): the kubelet starts a pod for every file in that directory"
  [[ $STYLE == c ]] && { echo "kube-bench run --targets master,etcd | grep -E '^\\[(FAIL|WARN)\\]'"; echo "# in scope: FAILs of 1.1.x (except 1.1.9, 1.1.10, 1.1.12, 1.1.20) and 2.x; ignore the rest"; }
  for g in cm sch; do
    has ASK $g || continue
    case $g in cm) n=$CB_CM; echo "@@ _cb_g_cm";; sch) n=$CB_SCH; echo "@@ _cb_g_sch";; esac
    echo "kube-bench run --targets master --check $(_cb_idlist $(_cb_pk $g) | tr -d ' ')     # remediation text of the failing checks"
    echo "vim $n   # spec.containers[0].command:"
    for k in $(_cb_pk $g); do _cb_sol_flag "$k"; done
  done
  if has ASK etcd; then
    echo "@@ _cb_g_etcd"
    echo "kube-bench run --targets etcd --check $(_cb_idlist $(_cb_pk etcd) | tr -d ' ')     # etcd is its own target"
    echo "vim $CB_ETCDF   # spec.containers[0].command:"
    for k in $(_cb_pk etcd); do _cb_sol_flag "$k"; done
    echo "# write the value without quotes: kube-bench prints --client-cert-auth=\"true\", but in a manifest the quotes become part of the argument and etcd refuses to start"
  fi
  if has ASK mf; then
    echo "@@ _cb_g_mf"
    echo "stat -c '%a %U:%G %n' $CB_MAN/*.yaml        # find the loose ones; failing here: $(_cb_idlist $(_cb_pk mf))"
    echo "chmod 600 $CB_MAN/*.yaml"
    echo "chown root:root $CB_MAN/*.yaml"
  fi
  if has ASK kc; then
    echo "@@ _cb_g_kc"
    echo "stat -c '%a %U:%G %n' $CB_K8S/*.conf        # failing here: $(_cb_idlist $(_cb_pk kc))"
    echo "chmod 600 $CB_K8S/*.conf"
    echo "chown root:root $CB_K8S/*.conf"
  fi
  if has ASK pki; then
    echo "@@ _cb_g_pki"
    echo "find $CB_PKI -name '*.key' | xargs stat -c '%a %U:%G %n'      # failing here: $(_cb_idlist $(_cb_pk pki))"
    echo "chmod 600 $CB_PKI/*.key $CB_PKI/etcd/*.key"
    echo "chown -R root:root $CB_PKI"
  fi
  if has ASK edir; then
    echo "@@ _cb_g_edir"
    echo "stat -c '%a %U:%G' $CB_EDIR"
    echo "chmod 700 $CB_EDIR"
    echo "# 1.1.12 wants etcd:etcd: chown etcd:etcd $CB_EDIR only if the user exists (id etcd); never chown to a user that is missing. Failing here: $(_cb_idlist $(_cb_pk edir))"
  fi
  echo "@@ _cb_pods _cb_keep _cb_safe"
  echo "kubectl -n kube-system get pods                  # all four control-plane pods Running 1/1 (wait ~1 min after an etcd edit)"
  echo "crictl ps -a | grep -E 'etcd|controller|scheduler'; crictl logs <id>      # if a pod does not come back: typo in a flag"
  echo "stat -c '%a %U:%G %n' $CB_MAN/*.yaml $CB_K8S/*.conf     # nothing 000, nothing 644 or wider"
  if [[ $STYLE == c ]]; then
    echo "@@ _cb_scope"
    echo "kube-bench run --targets master,etcd | grep '^\\[FAIL\\]'        # re-run: nothing left in 1.1.x (except the excluded ones) and 2.x"
  fi
  if [[ $EVID == yes ]]; then
    echo "@@ _cb_fixed"
    echo "printf '%s\\n' $(for k in $PLANT; do _cb_id "$k"; done | sort -uV | tr '\n' ' ') > $W/fixed.txt"
  fi
  return 0
}
