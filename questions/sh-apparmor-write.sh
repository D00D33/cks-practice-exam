# shellcheck shell=bash
TITLE="Write AppArmor profiles from a specification (enforce and complain)"
DOMAIN=SH
TOOLS=(apparmor_parser aa-status)
TOPICS=(apparmor)
POINTS=10
PARAMS=(TAG NS POD POD2 PROF PROF2 WDIR RFILE REQ FLV)
HILITE=(/dev/shm /etc /tmp chown)
STUDY=("AppArmor in Kubernetes|https://kubernetes.io/docs/tutorials/security/apparmor/" "Restrict a Container's Access to Resources with AppArmor|https://kubernetes.io/docs/tutorials/security/apparmor/#securing-a-pod" "AppArmor profile language (upstream wiki)|https://gitlab.com/apparmor/apparmor/-/wikis/AppArmor_Core_Policy_Reference" "apparmor_parser|https://manpages.ubuntu.com/manpages/jammy/man8/apparmor_parser.8.html")
PROFS=/sys/kernel/security/apparmor/profiles

q_available() { command -v apparmor_parser >/dev/null && [[ -d /sys/kernel/security/apparmor ]]; }

# REQ = 3 of 5 restrictions (wdir rfile chown shm etcw), in this order; FLV = second profile: complain | subset
#   complain: same restrictions, COMPLAIN mode      subset: ENFORCE mode, only the FIRST restriction of REQ
q_params() {
  hex TAG 4; pick NS vault sandbox locked; NS=$NS-$TAG; pick POD strict worker; POD2=$POD-audit
  pick PROF "cks-strict-$TAG" "k8s-lock-$TAG"; PROF2=$PROF-second
  pick WDIR /var/tmp /var/log /home /root; pick RFILE /etc/passwd /etc/group /etc/hosts
  local r=(wdir rfile chown shm etcw); shuffle r; REQ="${r[0]} ${r[1]} ${r[2]}"
  pick FLV complain subset
}

q_setup() { k create ns "$NS"; }
q_cleanup() { local p; for p in "$PROF" "$PROF2"; do echo -n "$p" > /sys/kernel/security/apparmor/.remove 2>/dev/null; done; default_cleanup; }

_say() {
  case $1 in
    wdir) echo "no writing anywhere below $WDIR";; rfile) echo "no reading of the file $RFILE";;
    chown) echo "the Linux capability chown is denied";; shm) echo "no writing anywhere below /dev/shm";;
    etcw) echo "no writing anywhere below /etc";;
  esac
}
_rule() {
  case $1 in
    wdir) echo "deny $WDIR/** w";; rfile) echo "deny $RFILE r";; chown) echo "deny capability chown";;
    shm) echo "deny /dev/shm/** w";; etcw) echo "deny /etc/** w";;
  esac
}
_act() { # a command that SUCCEEDS when the restriction is absent
  case $1 in
    wdir) echo "echo x > $WDIR/probe-$TAG";; rfile) echo "cat $RFILE >/dev/null";;
    chown) echo "touch /tmp/c-$TAG && chown 1234 /tmp/c-$TAG";; shm) echo "echo x > /dev/shm/probe-$TAG";;
    etcw) echo "echo x > /etc/probe-$TAG";;
  esac
}
_first() { echo "${REQ%% *}"; }

q_task() {
  local r
  cat <<EOF
Node: $(NODE_NAME) (this node). Write two AppArmor profiles from this specification, load them
into the kernel (apparmor_parser -r; check the mode with aa-status), and use them. Where you keep
the files is up to you; the profile NAME inside the file must be exactly the name below.

  Profile $PROF  (ENFORCE mode)
EOF
  for r in $REQ; do echo "     - $(_say "$r")"; done
  cat <<EOF
     - EVERYTHING else must keep working (e.g. writing to /tmp, reading /etc/hostname)

EOF
  if [[ $FLV == complain ]]; then
    cat <<EOF
  Profile $PROF2  (COMPLAIN mode)
     - the same restrictions, but loaded in complain mode so that violations are
       only logged, not blocked
EOF
  else
    cat <<EOF
  Profile $PROF2  (ENFORCE mode)
     - ONLY the first restriction of $PROF: $(_say "$(_first)")
     - everything else, including the other restrictions of $PROF, must stay allowed
EOF
  fi
  cat <<EOF

In namespace $NS create two pods (image busybox:1.36, command sleep 1d), both on THIS node:
  - $POD   confined by $PROF
  - $POD2  confined by $PROF2
EOF
}

_mode() { grep -qE "^$1 \\($2\\)\$" "$PROFS"; }
_applied() { k -n "$NS" get pod "$1" -o json | jq -e --arg p "$2" '
    (any((.metadata.annotations // {}) | to_entries[]; (.key | startswith("container.apparmor.security.beta.kubernetes.io/")) and .value == "localhost/" + $p))
    or (.spec.securityContext.appArmorProfile.type == "Localhost" and .spec.securityContext.appArmorProfile.localhostProfile == $p)
    or any(.spec.containers[]?; .securityContext.appArmorProfile.type == "Localhost" and .securityContext.appArmorProfile.localhostProfile == $p)'; }
_node() { [[ $(k -n "$NS" get pod "$1" -o jsonpath='{.spec.nodeName}') == "$(NODE_NAME)" ]]; }
_run() { pod_running "$NS" "$1" && _node "$1"; }
_x() { k -n "$NS" exec "$1" -- sh -c "$2"; }
# restriction $2 holds in pod $1; positive control: /tmp writes and /etc/hostname reads still work
_blocked() { pod_running "$NS" "$1" && _x "$1" "touch /tmp/ok-$TAG && cat /etc/hostname >/dev/null && ! ( $(_act "$2") )"; }
_open() { pod_running "$NS" "$1" && _x "$1" "$(_act "$2")"; }
_still() { pod_running "$NS" "$POD" && _x "$POD" "echo x > /tmp/w-$TAG && cat /tmp/w-$TAG >/dev/null && ls / >/dev/null"; }
_p1() { _applied "$POD" "$PROF" && _run "$POD"; }
_p2() { _applied "$POD2" "$PROF2" && _run "$POD2"; }
_all_open() { local r; for r in $REQ; do _open "$POD2" "$r" || return 1; done; }
_rest_open() { local r; for r in ${REQ#* }; do _open "$POD2" "$r" || return 1; done; }
q_check() {
  local r
  chk 1 "profile $PROF is loaded in ENFORCE mode" _mode "$PROF" enforce
  if [[ $FLV == complain ]]; then chk 1 "profile $PROF2 is loaded in COMPLAIN mode" _mode "$PROF2" complain
  else chk 1 "profile $PROF2 is loaded in ENFORCE mode" _mode "$PROF2" enforce; fi
  chk 1 "pod $POD uses localhost/$PROF, Running on this node" _p1
  chk 1 "pod $POD2 uses localhost/$PROF2, Running on this node" _p2
  for r in $REQ; do chk 2 "$POD: $(_say "$r") (while normal writes/reads work)" _blocked "$POD" "$r"; done
  chk 1 "$POD: normal work still possible (not over-restricted)" _still
  if [[ $FLV == complain ]]; then
    chk 2 "$POD2 (complain): nothing is blocked" _all_open
  else
    chk 2 "$POD2: the first restriction ($(_first)) is enforced" _blocked "$POD2" "$(_first)"
    chk 2 "$POD2: the other restrictions are NOT enforced (it is a subset profile)" _rest_open
  fi
}

q_solution() {
  local r
  cat <<EOF
@@ _blocked _still
cat > /etc/apparmor.d/$PROF <<'PROFILE'
#include <tunables/global>
profile $PROF flags=(attach_disconnected) {
  #include <abstractions/base>
  file,
  network,
  capability,
EOF
  for r in $REQ; do echo "  $(_rule "$r"),"; done
  cat <<EOF
}
PROFILE
EOF
  if [[ $FLV == complain ]]; then
    cat <<EOF
@@ _mode _all_open
# $PROF2 (complain): same file, name changed, flags=(attach_disconnected,complain)
cp /etc/apparmor.d/$PROF /etc/apparmor.d/$PROF2
vim /etc/apparmor.d/$PROF2      # rename the profile to $PROF2 on the 'profile ... {' line
                                     # and in the flags add ,complain  ->  flags=(attach_disconnected,complain)
EOF
  else
    cat <<EOF
@@ _mode _blocked _rest_open
# $PROF2 (enforce): same boilerplate but ONLY this rule: $(_rule "$(_first)"),
EOF
  fi
  cat <<EOF
@@ _mode
apparmor_parser -r /etc/apparmor.d/$PROF /etc/apparmor.d/$PROF2
grep -E '$PROF' /sys/kernel/security/apparmor/profiles      # (enforce) / (complain)
@@ _p1 _p2
kubectl -n $NS apply -f - <<YAML
apiVersion: v1
kind: Pod
metadata: {name: $POD}
spec:
  nodeName: $(NODE_NAME)
  securityContext: {appArmorProfile: {type: Localhost, localhostProfile: $PROF}}
  containers: [{name: c, image: "busybox:1.36", command: ["sleep","1d"]}]
---
apiVersion: v1
kind: Pod
metadata: {name: $POD2}
spec:
  nodeName: $(NODE_NAME)
  securityContext: {appArmorProfile: {type: Localhost, localhostProfile: $PROF2}}
  containers: [{name: c, image: "busybox:1.36", command: ["sleep","1d"]}]
YAML
# clusters older than v1.30: use the annotation container.apparmor.security.beta.kubernetes.io/c: localhost/<profile>
EOF
}
