# shellcheck shell=bash
TITLE="Review and fix: a Falco rules file that does not load"
DOMAIN=MLR
TOOLS=(falco)
TOPICS=(falco)
POINTS=10
PARAMS=(TAG NS LIST MAC FLT SHELLS EXT SP RP)
STUDY=("Falco: rules basics (rule, macro, list)|https://falco.org/docs/concepts/rules/basic-elements/" "Falco: conditions and syntax|https://falco.org/docs/concepts/rules/conditions/" "Falco: supported fields|https://falco.org/docs/reference/rules/supported-fields/" "Falco: rules validation (falco -V)|https://falco.org/docs/concepts/rules/style-guide/" "Falco default rules (macros you can use)|https://falco.org/docs/reference/rules/default-rules/")
FALCO_DEFAULT=/etc/falco/falco_rules.yaml

# FLT = 3 or 4 faults out of 7: 1 broken YAML indentation  2 undefined macro name (rule 1)  3 unknown field  4 list name typo
#       5 missing priority (rule 1)  6 invalid priority value (rule 2)  7 undefined macro name (rule 2)
# EXT = 2 extra requirements out of: ev (save validation output) sp (rule 1 priority) rp (rule 2 priority) dis (rule 2 disabled)
q_available() { command -v falco >/dev/null && [[ -f $FALCO_DEFAULT ]]; }

q_params() {
  local all=(sh bash zsh dash ash ksh) nf; shuffle all
  hex TAG 4; pick NS prod web payments; NS=$NS-$TAG; LIST=interactive_shells_$TAG; MAC=trusted_repo_$TAG; SHELLS="${all[0]}, ${all[1]}, ${all[2]}"
  rint nf 3 4; pickset FLT "$nf" 1 2 3 4 5 6 7
  pickset EXT 2 ev sp rp dis; pick SP ERROR CRITICAL; pick RP CRITICAL ALERT
}

q_setup() {
  mkdir -p "$W"
  local sp=spawned_process lref=$LIST fld=proc.name pr="  priority: WARNING" cond_ind="  condition: " ow=open_write pr2="  priority: ERROR"
  has FLT 2 && sp=spawned_proces; has FLT 3 && fld=proc.nam; has FLT 4 && lref=${LIST}s; has FLT 5 && pr=""; has FLT 1 && cond_ind="    condition: "
  has FLT 7 && ow=open_writ; has FLT 6 && pr2="  priority: SEVERE"
  {
    echo "- list: $LIST"
    echo "  items: [$SHELLS]"
    echo
    echo "- macro: $MAC"
    echo "  condition: container.image.repository in (nginx, redis)"
    echo
    echo "- rule: Shell in $NS"
    echo "  desc: an interactive shell was started in namespace $NS"
    if has FLT 1; then echo "  output: \"Shell started (pod=%k8s.pod.name user=%user.name cmd=%proc.cmdline)\""; echo "${cond_ind}$sp and container and $fld in ($lref) and k8s.ns.name = \"$NS\" and not $MAC"
    else echo "${cond_ind}$sp and container and $fld in ($lref) and k8s.ns.name = \"$NS\" and not $MAC"; echo "  output: \"Shell started (pod=%k8s.pod.name user=%user.name cmd=%proc.cmdline)\""; fi
    [[ -n $pr ]] && echo "$pr"
    echo
    echo "- rule: Write below etc in $NS"
    echo "  desc: a container wrote below /etc"
    echo "  condition: $ow and container and fd.name startswith /etc/ and k8s.ns.name = \"$NS\""
    echo "  output: \"Write below etc (file=%fd.name container=%container.id)\""
    echo "$pr2"
  } > "$W/rules.yaml"
}

q_task() {
  cat <<EOF
The Falco rules file $W/rules.yaml was handed over by a colleague and Falco refuses it
(check with:  falco -V $FALCO_DEFAULT -V $W/rules.yaml ). It contains one list, one macro and two
rules. Several different mistakes are in it - some are reported by falco, some may hide behind
the first error. Repair the file in place so that:

  - falco -V accepts it together with the default rules
  - nothing is deleted or renamed: the list, the macro and both rules stay, with their
    original meaning (shell in namespace $NS that is not from a trusted image; write below /etc)
  - every rule has a priority
EOF
  has EXT sp && echo "  - the priority of rule \"Shell in $NS\" is $SP"
  has EXT rp && echo "  - the priority of rule \"Write below etc in $NS\" is $RP"
  has EXT dis && echo "  - rule \"Write below etc in $NS\" stays in the file but is disabled (enabled: false)"
  has EXT ev && echo "  - the output of your final successful falco -V run is saved in $W/validation.txt"
  return 0
}

_valid() { falco -V "$FALCO_DEFAULT" -V "$W/rules.yaml"; }
_shellblk() { awk '/^- rule: Shell in/{f=1} /^- rule: Write below/{f=0} f' "$W/rules.yaml"; }
_writeblk() { awk '/^- rule: Write below/{f=1} f' "$W/rules.yaml"; }
_struct() { [[ $(grep -c '^- rule:' "$W/rules.yaml") == 2 && $(grep -c "^- list: $LIST\$" "$W/rules.yaml") == 1 && $(grep -c "^- macro: $MAC\$" "$W/rules.yaml") == 1 ]]; }
_meaning() { local b w; b=$(_shellblk); w=$(_writeblk); grep -q 'spawned_process' <<< "$b" && grep -Eq "proc\.name +in *\($LIST\)" <<< "$b" && grep -q "k8s.ns.name = \"$NS\"" <<< "$b" && grep -Eq "not +$MAC" <<< "$b" && grep -Eq '(^|[ (])open_write( |$)' <<< "$w" && grep -q 'fd.name startswith /etc/' <<< "$w"; }
_prio() { [[ $(grep -cE '^ +priority: *(EMERGENCY|ALERT|CRITICAL|ERROR|WARNING|NOTICE|INFORMATIONAL|DEBUG) *$' "$W/rules.yaml") == 2 ]]; }
_items() { grep -q "items: \[$SHELLS\]" "$W/rules.yaml"; }
_sp() { _shellblk | grep -Eq "^ +priority: *$SP *\$"; }
_rp() { _writeblk | grep -Eq "^ +priority: *$RP *\$"; }
_dis() { _writeblk | grep -Eq '^ +enabled: *false *$' && _prio; }
_ev() { [[ -s $W/validation.txt ]] && grep -q 'rules.yaml' "$W/validation.txt" && ! grep -qiE 'error|invalid|unknown' "$W/validation.txt" && _valid; }
q_check() {
  chk 3 "falco -V accepts the file with the default rules" _valid
  chk 2 "list, macro and both rules still present" _struct
  chk 2 "both rules keep their meaning (spawned_process, list, namespace, not macro; open_write below /etc)" _meaning
  chk 1 "both rules have a valid priority" _prio
  chk 1 "list items unchanged" _items
  has EXT sp && chk 1 "rule Shell in $NS: priority $SP" _sp
  has EXT rp && chk 1 "rule Write below etc in $NS: priority $RP" _rp
  has EXT dis && chk 1 "rule Write below etc in $NS is disabled (and still present)" _dis
  has EXT ev && chk 1 "validation.txt holds a clean falco -V output" _ev
  return 0
}

q_solution() {
  cat <<EOF
@@ *
falco -V $FALCO_DEFAULT -V $W/rules.yaml        # read the first error, fix, repeat - errors hide each other
# faults in this run: $FLT   (extra requirements: $EXT)
@@ _struct _items
# repair the file in place: do not delete or rename the list, the macro or the rules, and keep the list items [$SHELLS]
@@ _valid _meaning
# 1 indentation of 'condition' (all keys of a rule need the same indent)
# 2 macro 'spawned_proces' -> spawned_process    3 field 'proc.nam' -> proc.name
# 4 list reference '${LIST}s' -> $LIST
# 7 macro 'open_writ' in rule 2 -> open_write
@@ _valid _prio
# 5 rule 1 without priority -> add "priority: WARNING"
# 6 rule 2 priority SEVERE is not a Falco priority (EMERGENCY ALERT CRITICAL ERROR WARNING NOTICE INFORMATIONAL DEBUG)
@@ _sp
# sp (only if listed above): priority: $SP in rule 1
@@ _rp
# rp (only if listed above): priority: $RP in rule 2
@@ _dis
# dis (only if listed above): add "  enabled: false" to rule 2
@@ _ev
# ev (only if listed above): falco -V $FALCO_DEFAULT -V $W/rules.yaml > $W/validation.txt 2>&1
@@ _valid
falco -V $FALCO_DEFAULT -V $W/rules.yaml && echo valid
EOF
}
