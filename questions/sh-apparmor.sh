# shellcheck shell=bash
TITLE="Repair, load and enforce an AppArmor profile"
DOMAIN=SH
TOOLS=(apparmor_parser aa-status)
TOPICS=(apparmor)
POINTS=8
PARAMS=(TAG NS POD PROF DIR RFILE ERR REQ WL)
HILITE=(/dev/shm /etc /tmp chown)
STUDY=("AppArmor in Kubernetes|https://kubernetes.io/docs/tutorials/security/apparmor/" "AppArmor profile language (upstream wiki)|https://gitlab.com/apparmor/apparmor/-/wikis/AppArmor_Core_Policy_Reference" "apparmor_parser / aa-status|https://manpages.ubuntu.com/manpages/jammy/man8/apparmor_parser.8.html" "Pod and Deployment security context|https://kubernetes.io/docs/tasks/configure-pod-container/security-context/")

q_available() { command -v apparmor_parser >/dev/null && command -v aa-status >/dev/null && [[ -d /sys/kernel/security/apparmor ]]; }

# REQ = 3 of 5 deny rules the profile must contain (tmpw, dirw, etcw, rdf, chown); ERR = what is broken in the file
# (comma | brace | include | name); WL = what carries the profile: pod | deploy
q_params() {
  hex TAG 4; pick NS secure sandbox hardened; NS=$NS-$TAG; pick POD guarded locked app-pod
  pick PROF "cks-deny-$TAG" "k8s-$TAG-nowrite"; pick DIR /var/log /home /root; pick RFILE /etc/passwd /etc/group /etc/hosts
  pick ERR comma brace include name; pickset REQ 3 tmpw dirw etcw rdf chown; pick WL pod deploy
}

_rule() {
  case $1 in
    tmpw) echo "deny /tmp/** w";; dirw) echo "deny $DIR/** w";; etcw) echo "deny /etc/** w";;
    rdf) echo "deny $RFILE r";; chown) echo "deny capability chown";;
  esac
}
_say() {
  case $1 in
    tmpw) echo "no writing anywhere below /tmp";; dirw) echo "no writing anywhere below $DIR";; etcw) echo "no writing anywhere below /etc";;
    rdf) echo "no reading of the file $RFILE";; chown) echo "the Linux capability chown is denied";;
  esac
}
_act() { # a command that SUCCEEDS when the restriction is absent
  case $1 in
    tmpw) echo "echo x > /tmp/probe-$TAG";; dirw) echo "echo x > $DIR/probe-$TAG";; etcw) echo "echo x > /etc/probe-$TAG";;
    rdf) echo "cat $RFILE >/dev/null";; chown) echo "touch /dev/shm/c-$TAG && chown 1234 /dev/shm/c-$TAG";;
  esac
}

q_setup() {
  mkdir -p "$W"
  local r rules=() i n
  for r in $REQ; do rules+=("$(_rule "$r")"); done
  {
    echo '#include <tunables/global>'
    if [[ $ERR == name ]]; then echo "profile ${PROF}_v2 flags=(attach_disconnected) {"; else echo "profile $PROF flags=(attach_disconnected) {"; fi
    if [[ $ERR == include ]]; then echo '  #include <abstractions/bse>'; else echo '  #include <abstractions/base>'; fi
    echo '  file,'
    n=${#rules[@]}
    for ((i = 0; i < n; i++)); do
      if [[ $ERR == comma && $i -eq $((n - 1)) ]]; then echo "  ${rules[i]}"; else echo "  ${rules[i]},"; fi
    done
    [[ $ERR == brace ]] || echo '}'
  } > "$W/$PROF"
  k create ns "$NS"
}
q_cleanup() { apparmor_parser -R "$W/$PROF" 2>/dev/null; echo -n "$PROF" > /sys/kernel/security/apparmor/.remove 2>/dev/null; default_cleanup; }

q_task() {
  local r wl="a Pod $POD (image busybox:1.36, command sleep 1d)" fr="a Pod $POD-free (same image/command)"
  if [[ $WL == deploy ]]; then
    wl="a Deployment $POD (1 replica, pod template label app=$POD, image busybox:1.36, command sleep 1d)"
    fr="a Deployment $POD-free (1 replica, pod template label app=$POD-free, same image/command)"
  fi
  cat <<EOF
Node: $(NODE_NAME) (this node). The AppArmor profile file $W/$PROF must contain a profile named
exactly $PROF that does the following:

EOF
  for r in $REQ; do echo "     - $(_say "$r")"; done
  cat <<EOF

It was edited by hand and is broken. Everything else must stay allowed.

  1. Fix the profile file (keep all of its deny rules) so that it is accepted by apparmor_parser
     (check it with apparmor_parser -Q), then load it into the kernel with apparmor_parser -r and
     confirm with aa-status that $PROF is listed.
  2. In namespace $NS create $wl that runs on
     THIS node and is confined by the profile.
  3. Also create $fr in $NS that is NOT confined by it:
     writing to /tmp must still work there.
EOF
}

_podname() { if [[ $WL == pod ]]; then echo "$1"; else k -n "$NS" get pods -l "app=$1" --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}'; fi; }
_wlkind() { if [[ $WL == pod ]]; then echo pod; else echo deployment; fi; }
_x() { local p; p=$(_podname "$1"); [[ -n $p ]] && pod_running "$NS" "$p" && k -n "$NS" exec "$p" -- sh -c "$2"; }

_aa_content() {
  local r
  for r in $REQ; do
    case $r in
      tmpw) grep -qF '/tmp/' "$W/$PROF" || return 1;; dirw) grep -qF "$DIR/" "$W/$PROF" || return 1;; etcw) grep -qF '/etc/' "$W/$PROF" || return 1;;
      rdf) grep -qF "$RFILE" "$W/$PROF" || return 1;; chown) grep -q 'capability chown' "$W/$PROF" || return 1;;
    esac
  done
  grep -qE "^[[:space:]]*profile $PROF([[:space:]]|\$)" "$W/$PROF"
}
_aa_ok() { apparmor_parser -Q "$W/$PROF" && _aa_content; }
_aa_loaded() { aa-status 2>/dev/null | grep -qw "$PROF"; }
_aa_applied() {
  k -n "$NS" get "$(_wlkind)" "$POD" -o json | jq -e --arg p "$PROF" '
    (if .kind == "Deployment" then .spec.template else . end)
    | (any((.metadata.annotations // {}) | to_entries[]; (.key | startswith("container.apparmor.security.beta.kubernetes.io/")) and .value == "localhost/" + $p))
      or (.spec.securityContext.appArmorProfile.type == "Localhost" and .spec.securityContext.appArmorProfile.localhostProfile == $p)
      or any(.spec.containers[]?; .securityContext.appArmorProfile.type == "Localhost" and .securityContext.appArmorProfile.localhostProfile == $p)'
}
_aa_running() {
  local p; p=$(_podname "$POD"); [[ -n $p ]] && pod_running "$NS" "$p" && [[ $(k -n "$NS" get pod "$p" -o jsonpath='{.spec.nodeName}') == "$(NODE_NAME)" ]]
}
# restriction $1 holds inside the confined workload; control: writing to /dev/shm and reading /etc/hostname work
_aa_blocked() { _x "$POD" "touch /dev/shm/ctl-$TAG && cat /etc/hostname >/dev/null && ! ( $(_act "$1") )"; }
_aa_free() {
  local p; p=$(_podname "$POD-free")
  _x "$POD-free" 'echo x > /tmp/probe' && ! k -n "$NS" get pod "$p" -o json | grep -qi apparmor
}
q_check() {
  local r
  chk 1 "profile file parses (named $PROF) and still has all its deny rules" _aa_ok
  chk 1 "profile $PROF is loaded in the kernel" _aa_loaded
  chk 2 "$(_wlkind) $POD references localhost/$PROF" _aa_applied
  chk 1 "$(_wlkind) $POD Running on $(NODE_NAME)" _aa_running
  for r in $REQ; do chk 1 "inside $POD: $(_say "$r") (control writes still work)" _aa_blocked "$r"; done
  chk 1 "$POD-free runs unconfined and can write /tmp" _aa_free
}

q_solution() {
  local r
  cat <<EOF
@@ _aa_ok _aa_blocked
apparmor_parser -Q $W/$PROF        # shows the problem; this run: $ERR
#   comma = a rule lacks its trailing comma | brace = the closing } is missing
#   include = typo in '#include <abstractions/...>' | name = profile is named ${PROF}_v2 instead of $PROF
vim $W/$PROF
# rules required this run:
EOF
  for r in $REQ; do echo "#   $(_rule "$r"),"; done
  cat <<EOF
@@ _aa_loaded
apparmor_parser -r $W/$PROF && aa-status | grep $PROF
@@ _aa_applied _aa_running
# workload ($WL): pod/deployment on node $(NODE_NAME), container securityContext:
#   appArmorProfile: {type: Localhost, localhostProfile: $PROF}      # k8s >= 1.30
# older clusters: annotation container.apparmor.security.beta.kubernetes.io/<container>: localhost/$PROF
# (for a Deployment put it in spec.template; label app=$POD / app=$POD-free)
@@ _aa_free
# the -free workload has no AppArmor setting at all
EOF
}
