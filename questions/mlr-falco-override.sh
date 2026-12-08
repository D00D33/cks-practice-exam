# shellcheck shell=bash
TITLE="Falco: customise default rules (override, exception, disable) and the alert output"
DOMAIN=MLR
TOOLS=(falco)
TOPICS=(falco)
POINTS=10
PARAMS=(TAG TR PRIO IMG EXN DIS LOG JSONOUT OUTTXT REQ)
STUDY=("Falco: customizing rules (override / append)|https://falco.org/docs/concepts/rules/overriding/" "Falco: exceptions|https://falco.org/docs/concepts/rules/exceptions/" "Falco: rules basics|https://falco.org/docs/concepts/rules/basic-elements/" "Falco: outputs and file_output|https://falco.org/docs/concepts/outputs/channels/" "Falco: configuration (falco.yaml, config.d)|https://falco.org/docs/reference/daemon/config-options/" "Falco default rules|https://falco.org/docs/reference/rules/default-rules/")
FALCO_DEFAULT=/etc/falco/falco_rules.yaml

# TR (rule to customise) and DIS (rule to disable) are two different default rules.
# REQ: 4 of 6 requirements: prio out exn dis file json
# default rules this question may customise / disable; only those present in the node's own ruleset are used
FALCO_RULES=("Terminal shell in container" "Write below etc" "Read sensitive file untrusted" "Write below root" "Write below binary dir" "Run shell untrusted" "Launch Privileged Container" "Contact K8S API Server From Container" "Delete or rename shell history" "Clear Log Activities")
_cands() { local r; for r in "${FALCO_RULES[@]}"; do if [[ ! -f $FALCO_DEFAULT ]] || grep -qE "^- rule: $r\$" "$FALCO_DEFAULT"; then echo "$r"; fi; done; }
q_available() { command -v falco >/dev/null && [[ -f $FALCO_DEFAULT ]] && (( $(_cands | wc -l) >= 2 )); }

q_params() {
  local r=(); mapfile -t r < <(_cands); shuffle r
  hex TAG 4; TR=${r[0]}; DIS=${r[1]}
  pick PRIO WARNING ERROR CRITICAL; pick IMG nginx redis busybox alpine; EXN=trusted_image_$TAG
  pick LOG "/var/log/falco-$TAG.log" "/var/log/falco/alerts-$TAG.log" "/tmp/falco-alerts-$TAG.log"
  pick JSONOUT true false
  pick OUTTXT "ns=%k8s.ns.name pod=%k8s.pod.name" "image=%container.image.repository user=%user.name" "container=%container.name pod=%k8s.pod.name"
  pickset REQ 4 prio out exn dis file json
}

q_setup() { mkdir -p /etc/falco/rules.d /etc/falco/config.d; }
q_cleanup() {
  local f; for f in /etc/falco/rules.d/*.yaml /etc/falco/falco_rules.local.yaml /etc/falco/config.d/*.yaml; do [[ -f $f ]] && grep -q "$EXN\|$LOG\|$TR" "$f" && rm -f "$f"; done
  default_cleanup
}

q_task() {
  local n=0
  cat <<EOF
Falco is installed; the default rules are in $FALCO_DEFAULT (do NOT edit that file).
Put your rule changes in /etc/falco/rules.d/ (any file name ending in .yaml) or in
/etc/falco/falco_rules.local.yaml, and your configuration in /etc/falco/config.d/ or
/etc/falco/falco.yaml.
EOF
  if has REQ prio || has REQ out || has REQ exn; then
    echo; echo "Customise the DEFAULT rule \"$TR\":"
    has REQ prio && { n=$((n+1)); echo "  $n. its priority becomes $PRIO"; }
    has REQ out && { n=$((n+1)); echo "  $n. its output gets the text  $OUTTXT  appended (keep the original output)"; }
    has REQ exn && { n=$((n+1)); echo "  $n. it gets an exception named $EXN : no alert when the field container.image.repository"; echo "     equals \"$IMG\""; }
  fi
  if has REQ dis; then echo; echo "Disable the DEFAULT rule \"$DIS\" completely (without editing the default file)."; fi
  if has REQ file || has REQ json; then
    echo; echo "Configure Falco's outputs:"
    has REQ file && { n=$((n+1)); echo "  $n. alerts are also written to the file $LOG  (file_output enabled, keep_alive false)"; }
    has REQ json && { n=$((n+1)); echo "  $n. json_output is set to $JSONOUT"; }
  fi
  echo "All files together with the default rules must pass Falco's validation (falco -V ... )."
}

_all_rules() { local f; for f in /etc/falco/falco_rules.local.yaml /etc/falco/rules.d/*.yaml /etc/falco/rules.d/*.yml; do [[ -f $f ]] && { cat "$f"; echo; }; done; }
_block() { _all_rules | awk -v pat="^- rule: *[\"']?$1[\"']? *\$" '$0 ~ pat {f=1; print; next} f && /^- (rule|list|macro|required_engine_version|required_plugin_versions):/ {f=0} f {print}'; }
_cfg() { local f; for f in /etc/falco/falco.yaml /etc/falco/config.d/*.yaml /etc/falco/config.d/*.yml; do [[ -f $f ]] && { cat "$f"; echo; }; done; }
_valid() { local a=(-V "$FALCO_DEFAULT") f; for f in /etc/falco/falco_rules.local.yaml /etc/falco/rules.d/*.yaml /etc/falco/rules.d/*.yml; do [[ -f $f ]] && a+=(-V "$f"); done; ((${#a[@]} > 2)) && falco "${a[@]}"; }
_prio() { _block "$TR" | grep -Eq "^ *priority: *$PRIO *\$"; }
_out() { local b f; b=$(_block "$TR"); [[ -n $b ]] || return 1; for f in $(grep -o '%[A-Za-z0-9_.]*' <<< "$OUTTXT"); do grep -qF "$f" <<< "$b" || return 1; done; grep -Eq 'output: *append|append: *true' <<< "$b"; }
_exc() { local b; b=$(_block "$TR"); grep -q "$EXN" <<< "$b" && grep -q 'container.image.repository' <<< "$b" && grep -Eq "[\"']?$IMG[\"']?" <<< "$b" && grep -Eq 'exceptions|append' <<< "$b"; }
_dis() { local b; b=$(_block "$DIS"); [[ -n $b ]] && grep -Eq '^ *enabled: *false *$' <<< "$b"; }
_file() { local c; c=$(_cfg); grep -q "filename: *[\"']\?$LOG[\"']\?" <<< "$c" && awk '/file_output:/{f=1} f&&/enabled: *true/{e=1} END{exit !e}' <<< "$c" && ! grep -Eq 'keep_alive: *true' <<< "$c"; }
_json() { _cfg | grep -Eq "^ *json_output: *$JSONOUT *\$"; }
q_check() {
  chk 2 "falco -V accepts the default rules plus your files" _valid
  has REQ prio && chk 2 "$TR: priority $PRIO" _prio
  has REQ out && chk 2 "$TR: output extended with '$OUTTXT' (append)" _out
  has REQ exn && chk 2 "$TR: exception $EXN on container.image.repository = $IMG" _exc
  has REQ dis && chk 2 "rule '$DIS' disabled" _dis
  has REQ file && chk 2 "file_output enabled, filename $LOG, keep_alive not true" _file
  has REQ json && chk 2 "json_output: $JSONOUT" _json
  return 0
}

q_solution() {
  cat <<EOF
# this run: customised rule = "$TR", disabled rule = "$DIS", requirements: $REQ
@@ _prio _out _exc _valid
cat > /etc/falco/rules.d/cks-$TAG.yaml <<YAML
- rule: $TR
  exceptions:                     # only if 'exn' applies
  - name: $EXN
    fields: [container.image.repository]
    comps: [=]
    values:
    - [$IMG]
  output: " $OUTTXT"              # only if 'out' applies (a leading space; appended to the original)
  priority: $PRIO                 # only if 'prio' applies
  override:
    exceptions: append
    output: append
    priority: replace
YAML
@@ _dis _valid
cat >> /etc/falco/rules.d/cks-$TAG.yaml <<YAML
- rule: $DIS                      # only if 'dis' applies
  enabled: false
  override:
    enabled: replace
YAML
@@ _json
cat > /etc/falco/config.d/cks-$TAG.yaml <<YAML      # only the parts for 'json' / 'file'
json_output: $JSONOUT
YAML
@@ _file
cat >> /etc/falco/config.d/cks-$TAG.yaml <<YAML      # only the parts for 'json' / 'file'
file_output:
  enabled: true
  keep_alive: false
  filename: $LOG
YAML
@@ _valid
falco -V /etc/falco/falco_rules.yaml -V /etc/falco/rules.d/cks-$TAG.yaml
@@ _prio _out _exc _dis _valid
# keep ONLY the override keys for the fields you set (override: lists exactly the keys present in the rule).
# older Falco (< 0.38) uses "append: true" instead of the "override:" block and needs the full
# condition for a replacement; "falco --version" tells you which syntax your node understands.
EOF
}
