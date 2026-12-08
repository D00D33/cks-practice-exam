# shellcheck shell=bash
TITLE="AppArmor: a profile that does not work - find every problem and fix it (static review)"
DOMAIN=SH
TOOLS=(apparmor_parser)
TOPICS=(apparmor)
POINTS=7
PARAMS=(TAG PROF WDIR WDIR2 RFILE RFILE2 REQ FAULTS)
STUDY=("AppArmor in Kubernetes|https://kubernetes.io/docs/tutorials/security/apparmor/" "AppArmor profile language (apparmor.d)|https://manpages.ubuntu.com/manpages/jammy/man5/apparmor.d.5.html" "apparmor_parser|https://manpages.ubuntu.com/manpages/jammy/man8/apparmor_parser.8.html")

# Works without AppArmor in the kernel: the grader parses the file, nothing is loaded.
q_available() { command -v apparmor_parser >/dev/null; }

# REQ    = 3 of 5 restrictions (wdir rfile chown shm etcw) the profile must deny
# FAULTS = 3 of 6 problems planted in the draft: comma (a rule without its comma) include (misspelt #include) name (wrong profile name)
#          complain (complain flag left on) extra (a deny that blocks normal work) wrongpath (the first restriction targets the wrong thing)
q_params() {
  hex TAG 4; pick PROF "cks-strict-$TAG" "k8s-lock-$TAG"
  pick WDIR /var/tmp /var/log /home /root; pick WDIR2 /opt /srv /mnt
  pick RFILE /etc/passwd /etc/group /etc/hosts; pick RFILE2 /etc/hostname /etc/fstab /etc/shells
  local r=(wdir rfile chown shm etcw); shuffle r; REQ="${r[0]} ${r[1]} ${r[2]}"
  pickset FAULTS 3 comma include name complain extra wrongpath
}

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
_wrong() {   # a plausible but wrong version of the rule
  case $1 in
    wdir) echo "deny $WDIR2/** w";; rfile) echo "deny $RFILE2 r";; chown) echo "deny capability chgrp";;
    shm) echo "deny /dev/mqueue/** w";; etcw) echo "deny /etc/ssl/** w";;
  esac
}
_P='[rwaxlkm]'
_re() {
  case $1 in
    wdir) echo "deny[[:space:]]+$WDIR/\\*\\*[[:space:]]+$_P*w$_P*[[:space:]]*,";;
    rfile) echo "deny[[:space:]]+$RFILE[[:space:]]+$_P*r$_P*[[:space:]]*,";;
    chown) echo "deny[[:space:]]+capability[[:space:]]+chown[[:space:]]*,";;
    shm) echo "deny[[:space:]]+/dev/shm/\\*\\*[[:space:]]+$_P*w$_P*[[:space:]]*,";;
    etcw) echo "deny[[:space:]]+/etc/\\*\\*[[:space:]]+$_P*w$_P*[[:space:]]*,";;
  esac
}

# _draft FAULTS : the profile text with the given problems planted (empty = a correct profile)
_draft() {
  local f=" $1 " nm=$PROF flags=attach_disconnected inc=abstractions/base net="  network," r first=1
  [[ $f == *" name "* ]] && nm="$PROF-v1"
  [[ $f == *" complain "* ]] && flags=attach_disconnected,complain
  [[ $f == *" include "* ]] && inc=abstractions/bse
  [[ $f == *" comma "* ]] && net="  network"
  printf '#include <tunables/global>\nprofile %s flags=(%s) {\n  #include <%s>\n  file,\n%s\n  capability,\n' "$nm" "$flags" "$inc" "$net"
  for r in $REQ; do
    if ((first)) && [[ $f == *" wrongpath "* ]]; then echo "  $(_wrong "$r"),"; else echo "  $(_rule "$r"),"; fi
    first=0
  done
  [[ $f == *" extra "* ]] && echo "  deny /tmp/** w,"
  echo "}"
}

q_setup() { mkdir -p "$W"; _draft "$FAULTS" > "$W/$PROF.profile"; }

q_task() {
  local r
  cat <<EOF
This node cannot load AppArmor profiles into its kernel, so this exercise is checked statically (nothing is
loaded). The profile $W/$PROF.profile was written for the specification below
but does not work: the parser may reject it, or it may not do what the specification says.
Find EVERY problem and fix the file in place (same file name). Check the syntax with apparmor_parser in
parse-only mode (-Q skips the kernel load; -K skips the cache). Judge the result by the exit
status (echo $?): 0 = valid. The warning "Cache read/write disabled: interface file missing" is expected on
this node and is harmless.

  Specification
     - profile name exactly  $PROF , ENFORCE mode
EOF
  for r in $REQ; do echo "     - $(_say "$r")"; done
  cat <<EOF
     - everything else keeps working (it must not deny anything beyond the list above)
     - it still uses the standard base abstraction (#include <abstractions/base>)
EOF
}

_body() { sed 's/#.*//' "$1"; }
_braces() {
  local o c; o=$(_body "$1" | tr -cd '{' | wc -c); c=$(_body "$1" | tr -cd '}' | wc -c)
  [[ $o -gt 0 && $o -eq $c ]] || return 1
  ! _body "$1" | grep -E '[^[:space:]]' | grep -vE '[,{}][[:space:]]*$'
}
_parser_ok() {
  local p; p=$(mktemp) || return 1
  printf 'profile cks-probe flags=(complain) {\n  file,\n}\n' > "$p"
  apparmor_parser -QK "$p" >/dev/null 2>&1; local rc=$?; rm -f "$p"; return $rc
}
_includes_ok() {   # every #include <X> must exist (checked on the node; on a machine without /etc/apparmor.d only the well-known names pass)
  local x
  while IFS= read -r x; do
    if [[ -d /etc/apparmor.d/abstractions ]]; then [[ -e /etc/apparmor.d/$x ]] || return 1
    else case $x in tunables/global|abstractions/base|abstractions/nameservice|abstractions/bash|abstractions/consoles|abstractions/python) ;; *) return 1;; esac; fi
  done < <(grep -E '^[[:space:]]*#include[[:space:]]+<' "$1" | sed -E 's/^[[:space:]]*#include[[:space:]]+<([^>]+)>.*/\1/')
}
_parse() { _includes_ok "$1" && if _parser_ok; then apparmor_parser -QK "$1" >/dev/null 2>&1; else _braces "$1"; fi; }
_named() { _body "$1" | grep -Eq "^[[:space:]]*profile[[:space:]]+$2([[:space:]]|\\{)"; }
_flag() { _body "$1" | grep -Eq 'flags[[:space:]]*=[[:space:]]*\([^)]*complain'; }
_enforce() { ! _flag "$1"; }
_base() { grep -Eq '^[[:space:]]*#include[[:space:]]+<abstractions/base>' "$1"; }
_hasrule() { _body "$1" | grep -Eq "$(_re "$2")"; }
_clean() {
  local line r re ok
  _body "$1" | grep -Eq '^[[:space:]]*(file|/\*\*[[:space:]]+[rwaxlkmpi]+)[[:space:]]*,' || return 1
  while IFS= read -r line; do
    ok=0; for r in $2; do re=$(_re "$r"); [[ $line =~ $re ]] && ok=1; done
    ((ok)) || return 1
  done < <(_body "$1" | grep -E '^[[:space:]]*(audit[[:space:]]+)?deny[[:space:]]')
  return 0
}
_good() { _parse "$1" && _base "$1"; }

q_check() {
  local r F=$W/$PROF.profile
  chk 1 "the file parses (apparmor_parser -Q: syntax, commas, includes that exist)" _good "$F"
  chk 1 "the profile is named exactly $PROF" _named "$F" "$PROF"
  chk 1 "the profile is in ENFORCE mode (no complain flag)" _enforce "$F"
  for r in $REQ; do chk 1 "$(_say "$r")" _hasrule "$F" "$r"; done
  chk 1 "nothing else is denied, and ordinary file access is still allowed" _clean "$F" "$REQ"
}

q_solution() {
  cat <<EOF
@@ _good
apparmor_parser -QK $W/$PROF.profile; echo "exit=$?"      # a syntax error prints line number + reason and exits non-zero (missing comma, unknown include...)
# "Cache read/write disabled: interface file missing" is only a warning on a node without AppArmor in the kernel
@@ _good _named _enforce _hasrule _clean
# problems planted in this draft: $FAULTS
#   comma = a rule without its trailing comma   include = #include <abstractions/bse> (no such file)   name = profile name differs from the spec
#   complain = flags=(complain) left on          extra = a deny that blocks normal work (/tmp)        wrongpath = the first restriction targets the wrong thing
# the corrected file:
EOF
  _draft ""
  echo "@@ _good"
  echo "apparmor_parser -QK $W/$PROF.profile && echo valid"
}
