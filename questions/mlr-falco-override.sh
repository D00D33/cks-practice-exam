# shellcheck shell=bash
TITLE="Falco: customise default rules (override, exception, disable) and the alert output"
DOMAIN=MLR
POINTS=10
PARAMS=(TAG PRIO IMG EXN DIS LOG JSONOUT)
STUDY=("Falco: customizing rules (override / append)|https://falco.org/docs/concepts/rules/overriding/" "Falco: exceptions|https://falco.org/docs/concepts/rules/exceptions/" "Falco: rules basics|https://falco.org/docs/concepts/rules/basic-elements/" "Falco: outputs and file_output|https://falco.org/docs/concepts/outputs/channels/" "Falco: configuration (falco.yaml, config.d)|https://falco.org/docs/reference/daemon/config-options/" "Falco default rules|https://falco.org/docs/reference/rules/default-rules/")
FALCO_DEFAULT=/etc/falco/falco_rules.yaml

q_available() { command -v falco >/dev/null && grep -q 'rule: Terminal shell in container' "$FALCO_DEFAULT" && grep -q 'rule: Write below etc' "$FALCO_DEFAULT" && grep -q 'rule: Read sensitive file untrusted' "$FALCO_DEFAULT"; }

q_params() {
  hex TAG 4; pick PRIO WARNING ERROR CRITICAL; pick IMG nginx redis busybox alpine; EXN=trusted_image_$TAG
  pick DIS "Write below etc" "Read sensitive file untrusted"; pick LOG "/var/log/falco-$TAG.log" "/var/log/falco/alerts-$TAG.log" "/tmp/falco-alerts-$TAG.log"
  pick JSONOUT true false
}

q_setup() { mkdir -p /etc/falco/rules.d /etc/falco/config.d; }
q_cleanup() {
  local f; for f in /etc/falco/rules.d/*.yaml /etc/falco/falco_rules.local.yaml /etc/falco/config.d/*.yaml; do [[ -f $f ]] && grep -q "$EXN\|$LOG" "$f" && rm -f "$f"; done
  default_cleanup
}

q_task() {
  cat <<EOF
Falco is installed; the default rules are in $FALCO_DEFAULT (do NOT edit that file).
Put your rule changes in /etc/falco/rules.d/ (any file name ending in .yaml) or in
/etc/falco/falco_rules.local.yaml, and your configuration in /etc/falco/config.d/ or
/etc/falco/falco.yaml.

Customise the DEFAULT rule "Terminal shell in container":
  1. its priority becomes $PRIO
  2. its output gets the text  ns=%k8s.ns.name pod=%k8s.pod.name  appended (keep the original output)
  3. it gets an exception named $EXN : no alert when the field container.image.repository
     equals "$IMG"
Disable the DEFAULT rule "$DIS" completely (without editing the default file).

Configure Falco's outputs:
  4. alerts are also written to the file $LOG  (file_output enabled, keep_alive false)
  5. json_output is set to $JSONOUT
All files together with the default rules must pass Falco's validation (falco -V ... ).
EOF
}

_all_rules() { local f; for f in /etc/falco/falco_rules.local.yaml /etc/falco/rules.d/*.yaml /etc/falco/rules.d/*.yml; do [[ -f $f ]] && { cat "$f"; echo; }; done; }
_block() { _all_rules | awk -v pat="^- rule: *[\"']?$1[\"']? *\$" '$0 ~ pat {f=1; print; next} f && /^- (rule|list|macro|required_engine_version|required_plugin_versions):/ {f=0} f {print}'; }
_cfg() { local f; for f in /etc/falco/falco.yaml /etc/falco/config.d/*.yaml /etc/falco/config.d/*.yml; do [[ -f $f ]] && { cat "$f"; echo; }; done; }
_valid() { local a=(-V "$FALCO_DEFAULT") f; for f in /etc/falco/falco_rules.local.yaml /etc/falco/rules.d/*.yaml /etc/falco/rules.d/*.yml; do [[ -f $f ]] && a+=(-V "$f"); done; ((${#a[@]} > 2)) && falco "${a[@]}"; }
_touched() { [[ -n $(_block "Terminal shell in container") ]]; }
_prio() { _block "Terminal shell in container" | grep -Eq "^ *priority: *$PRIO *\$"; }
_out() { local b; b=$(_block "Terminal shell in container"); grep -q '%k8s.ns.name' <<< "$b" && grep -q '%k8s.pod.name' <<< "$b" && grep -Eq 'output: *append|append: *true' <<< "$b"; }
_exc() { local b; b=$(_block "Terminal shell in container"); grep -q "$EXN" <<< "$b" && grep -q 'container.image.repository' <<< "$b" && grep -Eq "[\"']?$IMG[\"']?" <<< "$b" && grep -Eq 'exceptions|append' <<< "$b"; }
_dis() { local b; b=$(_block "$DIS"); [[ -n $b ]] && grep -Eq '^ *enabled: *false *$' <<< "$b"; }
_file() { local c; c=$(_cfg); grep -q "filename: *[\"']\?$LOG[\"']\?" <<< "$c" && awk '/file_output:/{f=1} f&&/enabled: *true/{e=1} END{exit !e}' <<< "$c" && ! grep -Eq 'keep_alive: *true' <<< "$c"; }
_json() { _cfg | grep -Eq "^ *json_output: *$JSONOUT *\$"; }
q_check() {
  chk 3 "falco -V accepts the default rules plus your files" _valid
  chk 1 "Terminal shell in container: priority $PRIO" _prio
  chk 1 "Terminal shell in container: output extended with k8s.ns.name and k8s.pod.name (append)" _out
  chk 1 "Terminal shell in container: exception $EXN on container.image.repository = $IMG" _exc
  chk 1 "rule '$DIS' disabled" _dis
  chk 1 "file_output enabled, filename $LOG, keep_alive not true" _file
  chk 1 "json_output: $JSONOUT" _json
}

q_solution() {
  cat <<EOF
cat > /etc/falco/rules.d/cks-$TAG.yaml <<YAML
- rule: Terminal shell in container
  exceptions:
  - name: $EXN
    fields: [container.image.repository]
    comps: [=]
    values:
    - [$IMG]
  output: " ns=%k8s.ns.name pod=%k8s.pod.name"
  priority: $PRIO
  override:
    exceptions: append
    output: append
    priority: replace

- rule: $DIS
  enabled: false
  override:
    enabled: replace
YAML
cat > /etc/falco/config.d/cks-$TAG.yaml <<YAML
json_output: $JSONOUT
file_output:
  enabled: true
  keep_alive: false
  filename: $LOG
YAML
falco -V /etc/falco/falco_rules.yaml -V /etc/falco/rules.d/cks-$TAG.yaml
# older Falco (< 0.38) uses "append: true" instead of the "override:" block and needs the full
# condition for a replacement; "falco --version" tells you which syntax your node understands.
EOF
}
