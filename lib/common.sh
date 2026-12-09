#!/usr/bin/env bash
# Shared helpers for bin/cks-exam and every question file.
# Questions are plain bash files that define metadata + q_params/q_setup/q_task/q_check/q_solution.
# See docs/WRITING_QUESTIONS.md.

: "${ROOT:=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
: "${CKS_HOME:=${HOME:-/root}/.cks-practice}"
: "${CKS_WORK:=/opt/cks}"
STATE=$CKS_HOME/state
REPORTS=$CKS_HOME/reports
WORK_BASE=$CKS_WORK

declare -A DOMAIN_NAME=(
  [CS]="Cluster Setup"
  [CH]="Cluster Hardening"
  [SH]="System Hardening"
  [MMV]="Minimize Microservice Vulnerabilities"
  [SC]="Supply Chain Security"
  [MLR]="Monitoring, Logging and Runtime Security"
)
declare -A DOMAIN_WEIGHT=([CS]=10 [CH]=15 [SH]=15 [MMV]=20 [SC]=20 [MLR]=20)
declare -A DOMAIN_STUDY=(
  [CS]="NetworkPolicies (default deny + scoped allow), Ingress with TLS, CIS benchmark with kube-bench, kubelet/API-server security flags, verifying binary checksums."
  [CH]="RBAC least privilege (Roles, ClusterRoles, auditing bindings), ServiceAccount tokens and automount, kube-apiserver flags and admission plugins, restricting API access."
  [SH]="AppArmor and seccomp profiles, Pod Security Standards/Admission, reducing host attack surface (services, ports, packages), kernel hardening."
  [MMV]="securityContext (non-root, read-only rootfs, capabilities), RuntimeClass/gVisor sandboxes, Secrets (encryption at rest, mounting vs env), OPA/admission controls, mTLS basics."
  [SC]="Image scanning with trivy, admission policies restricting registries, Dockerfile and manifest static analysis, private registries and imagePullSecrets."
  [MLR]="Audit policy and API-server audit flags, Falco rules, investigating suspicious workloads at runtime, reading audit logs, immutable containers."
)
declare -A DOMAIN_LINK=(
  [CS]="https://kubernetes.io/docs/concepts/services-networking/network-policies/"
  [CH]="https://kubernetes.io/docs/reference/access-authn-authz/rbac/"
  [SH]="https://kubernetes.io/docs/tutorials/security/"
  [MMV]="https://kubernetes.io/docs/tasks/configure-pod-container/security-context/"
  [SC]="https://kubernetes.io/docs/concepts/security/supply-chain-security/"
  [MLR]="https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/"
)

# ---- kubectl wrapper (never hang the exam on a dead API server) ----
k() { kubectl --request-timeout=20s "$@"; }

# jq <= 1.6 (Ubuntu 22.04) exits 0 for `jq -e` on EMPTY input, so "kubectl get <missing> | jq -e ..."
# passed vacuously. Make -e on empty stdin fail like jq 1.7 does (all graders pipe into jq -e).
jq() {
  local a e=0; for a in "$@"; do [[ $a == -e || $a == --exit-status || $a =~ ^-[a-zA-Z]*e[a-zA-Z]*$ ]] && e=1; done
  if ((e)); then
    local in; in=$(cat); [[ -n $in ]] || return 4
    command jq "$@" <<< "$in"
  else command jq "$@"; fi
}
export -f jq

# ---- seeded randomisation (RANDOM is seeded per question by the runner) ----
# pick VAR a b c      -> VAR = random element
# rint VAR MIN MAX    -> VAR = random integer in [MIN,MAX]
# hex  VAR N          -> VAR = N random hex chars
# shuffle ARRAYNAME   -> in-place Fisher-Yates
pick() { local -n _pk_out=$1; shift; local _pk_items=("$@"); _pk_out=${_pk_items[RANDOM % ${#_pk_items[@]}]}; }
rint() { local -n _ri_out=$1; _ri_out=$(( $2 + RANDOM % ($3 - $2 + 1) )); }
hex()  { local -n _hx_out=$1; local _hx_s="" _hx_i _hx_d; for ((_hx_i = 0; _hx_i < ${2:-4}; _hx_i++)); do printf -v _hx_d '%x' $((RANDOM % 16)); _hx_s+=$_hx_d; done; _hx_out=$_hx_s; }
shuffle() {
  local -n _sh_a=$1; local _sh_i _sh_j _sh_t
  for ((_sh_i = ${#_sh_a[@]} - 1; _sh_i > 0; _sh_i--)); do
    _sh_j=$((RANDOM % (_sh_i + 1))); _sh_t=${_sh_a[_sh_i]}; _sh_a[_sh_i]=${_sh_a[_sh_j]}; _sh_a[_sh_j]=$_sh_t
  done
}

# ---- grading ----
# chk WEIGHT "description" command [args...]   (command is run in a subshell, pass = exit 0)
chk() {
  local w=$1 d=$2 ok=F; shift 2
  ( "$@" ) >/dev/null 2>&1 && ok=P
  printf '%s|%s|%s|%s\n' "$w" "$ok" "$1" "$d" >> "${RESULT_FILE:?}"   # weight | P/F | check function | description
}

# wait_for SECONDS command...   (retry once per second)
wait_for() {
  local t=$1 i; shift
  [[ -n ${CKS_FAST:-} ]] && t=1   # test hook: do not wait in the offline self-test
  for ((i = 0; i < t; i++)); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done
  return 1
}

api_ready() { kubectl --request-timeout=5s get --raw /readyz >/dev/null 2>&1; }
# Wait for the API server to go down/up after a static-pod manifest edit.
wait_apiserver() {   # kubelet notices a manifest change within ~20 s: wait for the API to go down (max N s), then for it to come back
  [[ -n ${CKS_FAST:-} ]] && return 0
  local i; for ((i = 0; i < ${1:-60}; i++)); do api_ready || break; sleep 1; done
  wait_for 240 api_ready
}

# ---- backups of node files a question edits (restored by `cks-exam reset`) ----
backup_file() {
  local f=$1 b; b=$STATE/backup/$(echo "$f" | tr / _)
  mkdir -p "$STATE/backup"
  [[ -e $b ]] && return 0
  cp -a "$f" "$b" && echo "$f|$b" >> "$STATE/backup/index"
}

# Default cleanup: drop the question namespace and working dir.
default_cleanup() {
  [[ -n ${NS:-} ]] && k delete ns "$NS" --wait=false >/dev/null 2>&1
  [[ -n ${W:-} && $W == "$WORK_BASE"/* ]] && rm -rf "$W"
  return 0
}

NODE_NAME() { hostname | tr 'A-Z' 'a-z'; }

# dep_ready NS DEP : rollout finished, every replica available (waits up to 45 s)
dep_ready() {
  wait_for 45 bash -c "kubectl --request-timeout=10s -n '$1' get deploy '$2' -o json | jq -e '.status.observedGeneration == .metadata.generation and (.status.availableReplicas // 0) == .spec.replicas and (.status.replicas == .spec.replicas) and (.status.unavailableReplicas // 0) == 0'"
}
# can_i SA NS verb resource [kubectl args]  : would ServiceAccount SA in NS be allowed?
can_i() { local sa=$1 ns=$2; shift 2; [[ $(k auth can-i "$@" -n "$ns" --as="system:serviceaccount:$ns:$sa" 2>/dev/null) == yes ]]; }
cannot_i() { ! can_i "$@"; }
# pod_phase_running NS POD : Running within 60 s
pod_running() { wait_for 60 bash -c "[[ \$(kubectl --request-timeout=10s -n '$1' get pod '$2' -o jsonpath='{.status.phase}') == Running ]]"; }

# pickset VAR K item...  -> VAR = K distinct items (space separated, original order) chosen at random.
# Use it to vary WHICH requirements a question has:  pickset REQ 3 a b c d e   ...   has REQ b && echo "- ..."
pickset() {
  local -n _ps_out=$1; local k=$2; shift 2
  local _ps_a=("$@") _ps_idx=() _ps_i _ps_sel=() _ps_res=()
  for ((_ps_i = 0; _ps_i < ${#_ps_a[@]}; _ps_i++)); do _ps_idx+=("$_ps_i"); done
  shuffle _ps_idx
  readarray -t _ps_sel < <(printf '%s\n' "${_ps_idx[@]:0:k}" | sort -n)
  for _ps_i in "${_ps_sel[@]}"; do _ps_res+=("${_ps_a[_ps_i]}"); done
  _ps_out="${_ps_res[*]}"
}
has() { [[ " ${!1} " == *" $2 "* ]]; }   # has VARNAME item

# ---- AppArmor restriction catalogue shared by the kernel-free AppArmor questions (sh-apparmor-static, sh-apparmor-fix-profile)
# Each key is one thing a profile must deny. aa_params draws the values and REQ (3 keys); aa_say = the sentence for the task,
# aa_rule = the profile rule, aa_wrong = a plausible but wrong rule (for planted faults), aa_re = ERE that accepts any correct spelling.
AA_KEYS=(wdir rfile cap shm etcw xdir rdir netraw ptrace mount procw)
aa_params() {
  pick WDIR /var/tmp /var/log /home /root /srv /opt; pick WDIR2 /mnt /media /usr/local
  pick RFILE /etc/passwd /etc/group /etc/hosts /etc/hostname /etc/shells; pick RFILE2 /etc/fstab /etc/issue /etc/motd
  pick CAP chown setuid setgid dac_override kill mknod fowner; pick CAP2 sys_nice net_raw sys_chroot audit_write
  pick XDIR /tmp /var/tmp /dev/shm /home; pick XDIR2 /opt /srv /mnt
  pick RDIR /root /home /var/log /etc/ssl; pick RDIR2 /srv /mnt /media
  local r=("${AA_KEYS[@]}"); shuffle r; REQ="${r[0]} ${r[1]} ${r[2]}"
}
aa_say() {
  case $1 in
    wdir) echo "no writing anywhere below $WDIR";; rfile) echo "no reading of the file $RFILE";;
    cap) echo "the Linux capability $CAP is denied";; shm) echo "no writing anywhere below /dev/shm";;
    etcw) echo "no writing anywhere below /etc";; xdir) echo "no program below $XDIR may be executed";;
    rdir) echo "no reading anywhere below $RDIR";; netraw) echo "no raw IPv4 sockets (SOCK_RAW) can be created";;
    ptrace) echo "ptrace is denied (no tracing of other processes)";; mount) echo "mounting filesystems is denied";;
    procw) echo "no writing anywhere below /proc/sys";;
  esac
}
aa_rule() {
  case $1 in
    wdir) echo "deny $WDIR/** w";; rfile) echo "deny $RFILE r";; cap) echo "deny capability $CAP";;
    shm) echo "deny /dev/shm/** w";; etcw) echo "deny /etc/** w";; xdir) echo "deny $XDIR/** x";;
    rdir) echo "deny $RDIR/** r";; netraw) echo "deny network inet raw";; ptrace) echo "deny ptrace";;
    mount) echo "deny mount";; procw) echo "deny /proc/sys/** w";;
  esac
}
aa_wrong() {
  case $1 in
    wdir) echo "deny $WDIR2/** w";; rfile) echo "deny $RFILE2 r";; cap) echo "deny capability $CAP2";;
    shm) echo "deny /dev/mqueue/** w";; etcw) echo "deny /etc/ssl/** w";; xdir) echo "deny $XDIR2/** x";;
    rdir) echo "deny $RDIR2/** r";; netraw) echo "deny network inet stream";; ptrace) echo "deny signal";;
    mount) echo "deny umount";; procw) echo "deny /sys/** w";;
  esac
}
_AAP='[rwaxlkm]'
aa_re() {
  local s='[[:space:]]'
  case $1 in
    wdir) echo "deny$s+$WDIR/\\*\\*$s+$_AAP*w$_AAP*$s*,";;
    rfile) echo "deny$s+$RFILE$s+$_AAP*r$_AAP*$s*,";;
    cap) echo "deny$s+capability$s+$CAP$s*,";;
    shm) echo "deny$s+/dev/shm/\\*\\*$s+$_AAP*w$_AAP*$s*,";;
    etcw) echo "deny$s+/etc/\\*\\*$s+$_AAP*w$_AAP*$s*,";;
    xdir) echo "deny$s+$XDIR/\\*\\*$s+$_AAP*x$_AAP*$s*,";;
    rdir) echo "deny$s+$RDIR/\\*\\*$s+$_AAP*r$_AAP*$s*,";;
    netraw) echo "deny$s+network$s+(inet6?$s+)?raw$s*,";;
    ptrace) echo "deny$s+ptrace$s*,";;
    mount) echo "deny$s+mount$s*,";;
    procw) echo "deny$s+/proc/sys/\\*\\*$s+$_AAP*w$_AAP*$s*,";;
  esac
}
