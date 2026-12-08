# shellcheck shell=bash
TITLE="Review and fix: a Falco rules file that does not load"
DOMAIN=MLR
POINTS=10
PARAMS=(TAG NS LIST MAC FX FY FZ SHELLS)
STUDY=("Falco: rules basics (rule, macro, list)|https://falco.org/docs/concepts/rules/basic-elements/" "Falco: conditions and syntax|https://falco.org/docs/concepts/rules/conditions/" "Falco: supported fields|https://falco.org/docs/reference/rules/supported-fields/" "Falco: rules validation (falco -V)|https://falco.org/docs/concepts/rules/style-guide/" "Falco default rules (macros you can use)|https://falco.org/docs/reference/rules/default-rules/")
FALCO_DEFAULT=/etc/falco/falco_rules.yaml

# faults (3 of 5): 1 broken YAML indentation   2 undefined macro name   3 unknown field   4 list name typo   5 missing priority
q_available() { command -v falco >/dev/null && [[ -f $FALCO_DEFAULT ]]; }

q_params() {
  local all=(sh bash zsh dash ash ksh) f=(1 2 3 4 5); shuffle all; shuffle f
  hex TAG 4; pick NS prod web payments; NS=$NS-$TAG; LIST=interactive_shells_$TAG; MAC=trusted_repo_$TAG; SHELLS="${all[0]}, ${all[1]}, ${all[2]}"
  FX=${f[0]}; FY=${f[1]}; FZ=${f[2]}
}
_has() { [[ $FX == "$1" || $FY == "$1" || $FZ == "$1" ]]; }

q_setup() {
  mkdir -p "$W"
  local sp=spawned_process lref=$LIST fld=proc.name pr="  priority: WARNING" cond_ind="  condition: "
  _has 2 && sp=spawned_proces; _has 3 && fld=proc.nam; _has 4 && lref=${LIST}s; _has 5 && pr=""; _has 1 && cond_ind="    condition: "
  {
    echo "- list: $LIST"
    echo "  items: [$SHELLS]"
    echo
    echo "- macro: $MAC"
    echo "  condition: container.image.repository in (nginx, redis)"
    echo
    echo "- rule: Shell in $NS"
    echo "  desc: an interactive shell was started in namespace $NS"
    if _has 1; then echo "  output: \"Shell started (pod=%k8s.pod.name user=%user.name cmd=%proc.cmdline)\""; echo "${cond_ind}$sp and container and $fld in ($lref) and k8s.ns.name = \"$NS\" and not $MAC"
    else echo "${cond_ind}$sp and container and $fld in ($lref) and k8s.ns.name = \"$NS\" and not $MAC"; echo "  output: \"Shell started (pod=%k8s.pod.name user=%user.name cmd=%proc.cmdline)\""; fi
    [[ -n $pr ]] && echo "$pr"
    echo
    echo "- rule: Write below etc in $NS"
    echo "  desc: a container wrote below /etc"
    echo "  condition: open_write and container and fd.name startswith /etc/ and k8s.ns.name = \"$NS\""
    echo "  output: \"Write below etc (file=%fd.name container=%container.id)\""
    echo "  priority: ERROR"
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
}

_valid() { falco -V "$FALCO_DEFAULT" -V "$W/rules.yaml"; }
_struct() { [[ $(grep -c '^- rule:' "$W/rules.yaml") == 2 && $(grep -c "^- list: $LIST\$" "$W/rules.yaml") == 1 && $(grep -c "^- macro: $MAC\$" "$W/rules.yaml") == 1 ]]; }
_meaning() { local b; b=$(awk '/^- rule: Shell in/{f=1} /^- rule: Write below/{f=0} f' "$W/rules.yaml"); grep -q 'spawned_process' <<< "$b" && grep -Eq "proc\.name +in *\($LIST\)" <<< "$b" && grep -q "k8s.ns.name = \"$NS\"" <<< "$b" && grep -Eq "not +$MAC" <<< "$b"; }
_prio() { [[ $(grep -cE '^ +priority: *(EMERGENCY|ALERT|CRITICAL|ERROR|WARNING|NOTICE|INFORMATIONAL|DEBUG)' "$W/rules.yaml") == 2 ]]; }
_items() { grep -q "items: \[$SHELLS\]" "$W/rules.yaml"; }
q_check() {
  chk 4 "falco -V accepts the file with the default rules" _valid
  chk 2 "list, macro and both rules still present" _struct
  chk 2 "shell rule keeps its meaning (spawned_process, list, namespace, not macro)" _meaning
  chk 1 "both rules have a priority" _prio
  chk 1 "list items unchanged" _items
}

q_solution() {
  cat <<EOF
falco -V $FALCO_DEFAULT -V $W/rules.yaml        # read the first error, fix, repeat - errors hide each other
# possible faults (this seed: $FX $FY $FZ): 1 indentation of 'condition' (all keys of a rule need the same indent)
# 2 macro 'spawned_proces' -> spawned_process    3 field 'proc.nam' -> proc.name
# 4 list reference '${LIST}s' -> $LIST           5 rule without priority -> add "priority: WARNING"
falco -V $FALCO_DEFAULT -V $W/rules.yaml && echo valid
EOF
}
