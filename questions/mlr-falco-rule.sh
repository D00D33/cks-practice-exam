# shellcheck shell=bash
TITLE="Write Falco rules: a list, a macro and two rules"
DOMAIN=MLR
TOOLS=(falco)
TOPICS=(falco)
POINTS=10
PARAMS=(TAG NS SHELLS LIST MAC IMG RULE1 RULE2 PRIO1 PRIO2)
STUDY=("Falco rules|https://falco.org/docs/concepts/rules/" "Falco: rule elements (rule, macro, list)|https://falco.org/docs/concepts/rules/basic-elements/" "Falco default rules|https://falco.org/docs/reference/rules/default-rules/" "Falco rule fields|https://falco.org/docs/reference/rules/supported-fields/" "Falco rule conditions|https://falco.org/docs/concepts/rules/conditions/")
RF() { echo "/etc/falco/rules.d/cks-$TAG.yaml"; }

q_available() { command -v falco >/dev/null && [[ -f /etc/falco/falco_rules.yaml ]]; }

q_params() {
  local all=(sh bash zsh dash ash ksh csh tcsh) i; shuffle all
  hex TAG 4; pick NS prod payments web; NS=$NS-$TAG
  SHELLS="${all[0]},${all[1]},${all[2]}"; pick LIST "cks_shells_$TAG" "interactive_shells_$TAG"
  pick MAC "trusted_image_$TAG" "approved_repo_$TAG"; pick IMG busybox alpine nginx
  pick RULE1 "Shell in $NS workload" "Interactive shell in $NS"; pick RULE2 "Write below etc in container" "Container modified /etc"
  pick PRIO1 WARNING ERROR NOTICE; pick PRIO2 CRITICAL ERROR WARNING
}

q_setup() { mkdir -p /etc/falco/rules.d; }
q_cleanup() { rm -f "$(RF)"; default_cleanup; }

q_task() {
  cat <<EOF
Falco is installed. Create the rules file $(RF) with exactly this content
(everything else - macros such as spawned_process, container and open_write - comes from the
default ruleset in /etc/falco/falco_rules.yaml):

  A. a list named $LIST containing exactly these three process names: ${SHELLS//,/, }
  B. a macro named $MAC that is true for containers whose image repository
     is "$IMG" (field container.image.repository)
  C. a rule named "$RULE1": a process from the list $LIST is spawned inside a container,
     in Kubernetes namespace $NS (k8s.ns.name), and the container does NOT match macro $MAC.
     Priority $PRIO1. Output must include the pod name, the user name and the full command line.
  D. a rule named "$RULE2": a file is opened for writing below /etc/ in a container
     (macros open_write and container, fd.name startswith /etc/). Priority $PRIO2.
     Output must include the file name (fd.name) and the container id.
The file must pass Falco's own validation (falco -V).
EOF
}

_fa_file() { [[ -f $(RF) ]]; }
_fa_valid() { falco -V /etc/falco/falco_rules.yaml -V "$(RF)"; }
_fa_block() { awk -v pat="$1" '$0 ~ pat {f=1; print; next} f && /^- (rule|list|macro):/ {f=0} f {print}' "$(RF)"; }
_fa_list() { local b s; b=$(_fa_block "^- list: *$LIST *\$"); [[ -n $b ]] || return 1
  for s in ${SHELLS//,/ }; do grep -Eq "(^|[^a-z])$s([^a-z]|\$)" <<< "$b" || return 1; done
  for s in sh bash zsh dash ash ksh csh tcsh; do [[ ,$SHELLS, == *,$s,* ]] && continue; ! grep -Eq "(^|[^a-z])$s([^a-z]|\$)" <<< "$(grep -v '^- list' <<< "$b")" || return 1; done; }
_fa_mac() { local b; b=$(_fa_block "^- macro: *$MAC *\$"); grep -q 'container.image.repository' <<< "$b" && grep -Eq "[\"']?$IMG[\"']?" <<< "$b"; }
_fa_r1() { local b; b=$(_fa_block "^- rule: *\"?$RULE1\"?\$"); [[ -n $b ]] && grep -q 'spawned_process' <<< "$b" && grep -q 'container' <<< "$b" && grep -Eq "proc\.name +in *\(?$LIST" <<< "$b" &&
  grep -Eq "k8s\.ns\.name *= *\"?$NS" <<< "$b" && grep -Eq "not +$MAC" <<< "$b"; }
_fa_r1o() { local b; b=$(_fa_block "^- rule: *\"?$RULE1\"?\$"); grep -Eq "priority: *$PRIO1\$" <<< "$b" && grep -q '%k8s.pod.name' <<< "$b" && grep -q '%user.name' <<< "$b" && grep -q '%proc.cmdline' <<< "$b"; }
_fa_r2() { local b; b=$(_fa_block "^- rule: *\"?$RULE2\"?\$"); [[ -n $b ]] && grep -q 'open_write' <<< "$b" && grep -q 'container' <<< "$b" && grep -Eq 'fd\.name +startswith *"?/etc/' <<< "$b" &&
  grep -Eq "priority: *$PRIO2\$" <<< "$b" && grep -q '%fd.name' <<< "$b" && grep -q '%container.id' <<< "$b"; }
q_check() {
  chk 1 "rules file exists" _fa_file
  chk 3 "falco -V accepts the file together with the default rules" _fa_valid
  chk 1 "list $LIST has exactly ${SHELLS//,/, }" _fa_list
  chk 1 "macro $MAC on container.image.repository = $IMG" _fa_mac
  chk 2 "rule '$RULE1': condition (spawned_process, container, list, namespace, not macro)" _fa_r1
  chk 1 "rule '$RULE1': priority $PRIO1 and pod/user/cmdline in the output" _fa_r1o
  chk 1 "rule '$RULE2': open_write below /etc/, priority $PRIO2, fd.name and container.id in the output" _fa_r2
}

q_solution() {
  cat <<EOF
@@ _fa_file _fa_list
cat > $(RF) <<YAML
- list: $LIST
  items: [${SHELLS//,/, }]
YAML
@@ _fa_mac
cat >> $(RF) <<YAML
- macro: $MAC
  condition: container.image.repository = "$IMG"
YAML
@@ _fa_r1 _fa_r1o
cat >> $(RF) <<YAML
- rule: $RULE1
  desc: shell spawned in namespace $NS
  condition: spawned_process and container and proc.name in ($LIST) and k8s.ns.name = "$NS" and not $MAC
  output: "Shell (pod=%k8s.pod.name user=%user.name cmd=%proc.cmdline)"
  priority: $PRIO1
YAML
@@ _fa_r2
cat >> $(RF) <<YAML
- rule: $RULE2
  desc: write below /etc in a container
  condition: open_write and container and fd.name startswith /etc/
  output: "Write below etc (file=%fd.name container=%container.id)"
  priority: $PRIO2
YAML
@@ _fa_valid
falco -V /etc/falco/falco_rules.yaml -V $(RF)
EOF
}
