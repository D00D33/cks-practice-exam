# shellcheck shell=bash
TITLE="AppArmor without a kernel: write two profiles and fix a Pod's appArmorProfile (static review)"
DOMAIN=SH
TOOLS=(apparmor_parser)
TOPICS=(apparmor)
POINTS=12
PARAMS=(TAG NS POD PROF PROF2 WDIR RFILE REQ FLV LVL FAULTS)
STUDY=("AppArmor in Kubernetes|https://kubernetes.io/docs/tutorials/security/apparmor/" "Pod securityContext appArmorProfile|https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-v1/#security-context" "AppArmor profile language (apparmor.d)|https://manpages.ubuntu.com/manpages/jammy/man5/apparmor.d.5.html" "apparmor_parser|https://manpages.ubuntu.com/manpages/jammy/man8/apparmor_parser.8.html")

# Works on nodes WITHOUT AppArmor in the kernel (containers, sandboxes): nothing is loaded and no pod is created;
# the grader parses the profile files and reads the manifest.
q_available() { command -v apparmor_parser >/dev/null; }

# REQ    = 3 of 5 restrictions (wdir rfile chown shm etcw), in this order
# FLV    = second profile: complain (same restrictions, complain mode) | subset (enforce, only the FIRST restriction)
# LVL    = where the manifest must set the profile: app (container "app" Localhost, "sidecar" RuntimeDefault) | pod (pod level for both containers)
# FAULTS = 3 of 4 mistakes planted in pod.yaml: name (file name used as profile name) type (RuntimeDefault + localhostProfile)
#          annot (deprecated annotation instead of the field) side (sidecar overrides with Unconfined)
q_params() {
  hex TAG 4; pick NS vault sandbox locked; NS=$NS-$TAG; pick POD strict worker
  pick PROF "cks-strict-$TAG" "k8s-lock-$TAG"; PROF2=$PROF-second
  pick WDIR /var/tmp /var/log /home /root; pick RFILE /etc/passwd /etc/group /etc/hosts
  local r=(wdir rfile chown shm etcw); shuffle r; REQ="${r[0]} ${r[1]} ${r[2]}"
  pick FLV complain subset; pick LVL app pod
  pickset FAULTS 3 name type annot side
}

q_setup() { mkdir -p "$W"; _pod_yaml "$FAULTS" > "$W/pod.yaml"; }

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
_first() { echo "${REQ%% *}"; }
_P='[rwaxlkm]'
_re() {   # extended regex that matches the deny rule for restriction $1 (any permission letter order, extra spaces)
  case $1 in
    wdir) echo "deny[[:space:]]+$WDIR/\\*\\*[[:space:]]+$_P*w$_P*[[:space:]]*,";;
    rfile) echo "deny[[:space:]]+$RFILE[[:space:]]+$_P*r$_P*[[:space:]]*,";;
    chown) echo "deny[[:space:]]+capability[[:space:]]+chown[[:space:]]*,";;
    shm) echo "deny[[:space:]]+/dev/shm/\\*\\*[[:space:]]+$_P*w$_P*[[:space:]]*,";;
    etcw) echo "deny[[:space:]]+/etc/\\*\\*[[:space:]]+$_P*w$_P*[[:space:]]*,";;
  esac
}

# profile text: _prof_text NAME FLAGS RESTRICTION...
_prof_text() {
  local n=$1 fl=$2 r; shift 2
  printf '#include <tunables/global>\nprofile %s flags=(%s) {\n  #include <abstractions/base>\n  file,\n  network,\n  capability,\n' "$n" "$fl"
  for r in "$@"; do echo "  $(_rule "$r"),"; done
  echo "}"
}

# the Pod manifest; $1 = faults to plant (space separated, empty = the correct manifest)
_pod_yaml() {
  local f=" $1 " nm=$PROF good ann="" podsec="" appsec="" sidesec=""
  [[ $f == *" name "* ]] && nm="$PROF.profile"
  good="{type: Localhost, localhostProfile: $nm}"
  [[ $f == *" type "* ]] && good="{type: RuntimeDefault, localhostProfile: $nm}"
  if [[ $f == *" annot "* ]]; then
    ann=$'  annotations:\n    container.apparmor.security.beta.kubernetes.io/app: localhost/'$nm$'\n'
  fi
  if [[ $LVL == pod ]]; then
    [[ $f == *" annot "* ]] || podsec=$'  securityContext:\n    appArmorProfile: '$good$'\n'
    [[ $f == *" side "* ]] && sidesec=$'    securityContext: {appArmorProfile: {type: Unconfined}}\n'
  else
    [[ $f == *" annot "* ]] || appsec=$'    securityContext: {appArmorProfile: '$good$'}\n'
    if [[ $f == *" side "* ]]; then sidesec=$'    securityContext: {appArmorProfile: {type: Unconfined}}\n'
    else sidesec=$'    securityContext: {appArmorProfile: {type: RuntimeDefault}}\n'; fi
  fi
  printf 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: %s\n  namespace: %s\n%sspec:\n%s  containers:\n' "$POD" "$NS" "$ann" "$podsec"
  printf '  - name: app\n    image: busybox:1.36\n    command: ["sleep", "1d"]\n%s' "$appsec"
  printf '  - name: sidecar\n    image: busybox:1.36\n    command: ["sleep", "1d"]\n%s' "$sidesec"
}

q_task() {
  local r
  cat <<EOF
This node cannot load AppArmor profiles into its kernel, so this exercise is checked statically: nothing
is loaded and no Pod may be created (do NOT kubectl apply the Pod; the kubelet would refuse it).
Check each profile's syntax with apparmor_parser in parse-only mode (-Q: it does everything except
load the profile). Judge the result by the exit status (echo $?): 0 = valid. The warning
"Cache read/write disabled: interface file missing" is expected on this node and is harmless. Work in $W.

  1. Write the AppArmor profile $W/$PROF.profile
     The profile NAME inside the file must be exactly  $PROF  (ENFORCE mode) and it must
EOF
  for r in $REQ; do echo "       - $(_say "$r")"; done
  cat <<EOF
       - allow everything else (it must not deny anything beyond the list above)

  2. Write the AppArmor profile $W/$PROF2.profile   (profile NAME exactly  $PROF2)
EOF
  if [[ $FLV == complain ]]; then
    echo "       - the same restrictions as $PROF, but in COMPLAIN mode (violations are logged, not blocked)"
  else
    echo "       - ENFORCE mode, and ONLY the first restriction of $PROF: $(_say "$(_first)")"
    echo "       - everything else, including the other restrictions of $PROF, stays allowed"
  fi
  cat <<EOF

  3. $W/pod.yaml is a draft of Pod $POD (namespace $NS) that is meant to use profile $PROF.
     Some of what it contains is wrong, some is already right: review it and fix it IN PLACE.
EOF
  if [[ $LVL == pod ]]; then
    echo "       - BOTH containers must be confined by $PROF (a profile found on the node, Localhost)"
    echo "       - set it once at pod level; no container may end up with a different profile"
  else
    echo "       - container app must be confined by $PROF (a profile found on the node, Localhost)"
    echo "       - container sidecar must use the container runtime's default profile, set explicitly"
  fi
  cat <<EOF
       - use the current API field, not the deprecated annotation
       - do not change the Pod name, the namespace, the container names or images
EOF
}

# ---- grading helpers (static) ----
_body() { sed 's/#.*//' "$1"; }
_braces() {   # fallback syntax check when apparmor_parser cannot run here: balanced braces, every rule ends in , { or }
  local o c; o=$(_body "$1" | tr -cd '{' | wc -c); c=$(_body "$1" | tr -cd '}' | wc -c)
  [[ $o -gt 0 && $o -eq $c ]] || return 1
  ! _body "$1" | grep -E '[^[:space:]]' | grep -vE '[,{}][[:space:]]*$'
}
_parser_ok() {   # does apparmor_parser -Q work at all in this environment? (probe with a known-good profile)
  local p; p=$(mktemp) || return 1
  printf 'profile cks-probe flags=(complain) {\n  file,\n}\n' > "$p"
  apparmor_parser -QK "$p" >/dev/null 2>&1; local rc=$?; rm -f "$p"; return $rc
}
_parse() { if _parser_ok; then apparmor_parser -QK "$1" >/dev/null 2>&1; else _braces "$1"; fi; }
_named() { _body "$1" | grep -Eq "^[[:space:]]*profile[[:space:]]+$2([[:space:]]|\\{)"; }
_okprof() { [[ -s $1 ]] && _named "$1" "$2" && _parse "$1"; }
_flag() { _body "$1" | grep -Eq 'flags[[:space:]]*=[[:space:]]*\([^)]*complain'; }
_enforce() { ! _flag "$1"; }
_hasrule() { _body "$1" | grep -Eq "$(_re "$2")"; }
_clean() {   # every deny rule in $1 is one of the restrictions $2, and ordinary file access is still allowed
  local line r re ok
  _body "$1" | grep -Eq '^[[:space:]]*(file|/\*\*[[:space:]]+[rwaxlkmpi]+)[[:space:]]*,' || return 1
  while IFS= read -r line; do
    ok=0; for r in $2; do re=$(_re "$r"); [[ $line =~ $re ]] && ok=1; done
    ((ok)) || return 1
  done < <(_body "$1" | grep -E '^[[:space:]]*(audit[[:space:]]+)?deny[[:space:]]')
  return 0
}
_all() { local r; for r in $2; do _hasrule "$1" "$r" || return 1; done; }
_pj() { jq -c . < "$W/pod.yaml" 2>/dev/null || k create --dry-run=client --validate=false -o json -f "$W/pod.yaml" 2>/dev/null; }
_pjq() { _pj | jq -e "${@}"; }
_EFF='def eff($c): ($c.securityContext.appArmorProfile // .spec.securityContext.appArmorProfile);'
_app_ok() {
  _pjq --arg p "$PROF" "$_EFF"' (.spec.containers[]? | select(.name == "app")) as $c | eff($c) | .type == "Localhost" and .localhostProfile == $p'
}
_side_ok() {
  if [[ $LVL == pod ]]; then
    _pjq --arg p "$PROF" "$_EFF"' (.spec.containers[]? | select(.name == "sidecar")) as $c | eff($c) | .type == "Localhost" and .localhostProfile == $p'
  else
    _pjq "$_EFF"' (.spec.containers[]? | select(.name == "sidecar")) as $c | eff($c) | .type == "RuntimeDefault" and (has("localhostProfile") | not)'
  fi
}
_valid_api() {   # the API rule: Localhost needs localhostProfile, the other types must not carry one
  _pjq '[.spec.securityContext.appArmorProfile?, (.spec.containers[]?.securityContext.appArmorProfile?)] | map(select(. != null))
    | length > 0 and all(.[]; (.type == "Localhost" and ((.localhostProfile // "") | length > 0))
        or ((.type == "RuntimeDefault" or .type == "Unconfined") and (has("localhostProfile") | not)))'
}
_intact() {
  _pjq --arg n "$POD" --arg ns "$NS" '
    .metadata.name == $n and .metadata.namespace == $ns
    and ((.metadata.annotations // {}) | keys | map(select(startswith("container.apparmor.security.beta.kubernetes.io/"))) | length == 0)
    and ([.spec.containers[] | [.name, .image]] == [["app","busybox:1.36"],["sidecar","busybox:1.36"]])'
}

_okenf() { _okprof "$1" "$2" && _enforce "$1"; }
_okcomp() { _okprof "$1" "$2" && _flag "$1"; }
_same() { _all "$1" "$2" && _clean "$1" "$2"; }
_only() { _hasrule "$1" "$2" && _clean "$1" "$2"; }

q_check() {
  local r F1=$W/$PROF.profile F2=$W/$PROF2.profile
  chk 1 "$PROF.profile is a valid profile named $PROF (enforce mode)" _okenf "$F1" "$PROF"
  for r in $REQ; do chk 1 "$PROF: $(_say "$r")" _hasrule "$F1" "$r"; done
  chk 1 "$PROF: denies nothing else and still allows normal file access" _clean "$F1" "$REQ"
  if [[ $FLV == complain ]]; then
    chk 1 "$PROF2.profile is a valid profile named $PROF2 in COMPLAIN mode" _okcomp "$F2" "$PROF2"
    chk 1 "$PROF2 has the same restrictions and nothing extra" _same "$F2" "$REQ"
  else
    chk 1 "$PROF2.profile is a valid profile named $PROF2 in ENFORCE mode" _okenf "$F2" "$PROF2"
    chk 1 "$PROF2 denies ONLY the first restriction ($(_first))" _only "$F2" "$(_first)"
  fi
  chk 2 "pod.yaml: container app is confined by Localhost profile $PROF" _app_ok
  if [[ $LVL == pod ]]; then chk 1 "pod.yaml: container sidecar is confined by $PROF too (no override)" _side_ok
  else chk 1 "pod.yaml: container sidecar uses RuntimeDefault" _side_ok; fi
  chk 1 "pod.yaml: every appArmorProfile is valid (Localhost has localhostProfile, others none)" _valid_api
  chk 1 "pod.yaml: no deprecated annotation, names/images unchanged" _intact
}

q_solution() {
  local r rs=() ; for r in $REQ; do rs+=("$r"); done
  echo "@@ *"
  echo "# static exercise: apparmor_parser -Q parses a profile WITHOUT loading it (works inside containers)"
  echo "@@ _okenf _hasrule _clean"
  echo "cat > $W/$PROF.profile <<'PROFILE'"; _prof_text "$PROF" attach_disconnected "${rs[@]}"; echo "PROFILE"
  if [[ $FLV == complain ]]; then
    echo "@@ _okcomp _same"
    echo "cat > $W/$PROF2.profile <<'PROFILE'"; _prof_text "$PROF2" attach_disconnected,complain "${rs[@]}"; echo "PROFILE"
  else
    echo "@@ _okenf _only"
    echo "cat > $W/$PROF2.profile <<'PROFILE'"; _prof_text "$PROF2" attach_disconnected "$(_first)"; echo "PROFILE"
  fi
  cat <<EOF
@@ _okenf _okcomp
apparmor_parser -QK $W/$PROF.profile; echo "exit=$?"; apparmor_parser -QK $W/$PROF2.profile; echo "exit=$?"
# exit=0 means valid. A "Cache read/write disabled: interface file missing" line is only a warning: this node has no AppArmor in the kernel

@@ _app_ok _side_ok _valid_api _intact
# $W/pod.yaml - the profile reference is the profile NAME inside the file ($PROF), never the file name ($PROF.profile).
# 'Localhost' needs localhostProfile; RuntimeDefault/Unconfined must NOT have one; a container-level appArmorProfile
# overrides the pod-level one; the annotation form is deprecated (remove it, use the field):
EOF
  _pod_yaml ""
  echo "# a Localhost profile only works once it is loaded on the node (apparmor_parser -r), so on a real node the Pod would also need that"
}
