# shellcheck shell=bash
TITLE="Falco alert log forensics (six questions)"
DOMAIN=MLR
POINTS=10
PARAMS=(TAG NS PODA PODB PODC WPOD WFILE SIMG EARLY NSPOOL SHN CRITN)
STUDY=("Falco: outputs and alert format|https://falco.org/docs/concepts/outputs/" "Falco: default rules and their priorities|https://falco.org/docs/reference/rules/default-rules/" "Falco: supported fields|https://falco.org/docs/reference/rules/supported-fields/" "jq manual|https://jqlang.github.io/jq/manual/")

q_params() {
  local pool=(shop mail web data ops infra batch crm) imgs=(nginx redis busybox alpine postgres memcached)
  hex TAG 4; pick NS payments hr prod; NS=$NS-$TAG
  hex PODA 5; PODA=billing-$PODA; hex PODB 5; PODB=cache-$PODB; hex PODC 5; PODC=billing-$PODC; hex WPOD 5; WPOD=writer-$WPOD
  pick WFILE /etc/cron.d/job-$TAG /etc/ld.so.preload /etc/rc.local /etc/profile.d/x-$TAG.sh /etc/hosts.deny
  shuffle imgs; SIMG=${imgs[0]}
  printf -v EARLY '2026-03-0%dT%02d:%02d:%02d.%06d000Z' $((1 + RANDOM % 4)) $((RANDOM % 24)) $((RANDOM % 60)) $((RANDOM % 60)) $((RANDOM % 1000000))
  shuffle pool; NSPOOL=$(printf '%s\n' "${pool[@]:0:5}" | paste -sd,)
  rint SHN 7 14; rint CRITN 4 11
}

LINES=()
_ts() { printf -v "$1" '2026-03-%02dT%02d:%02d:%02d.%06d000Z' $((6 + RANDOM % 22)) $((RANDOM % 24)) $((RANDOM % 60)) $((RANDOM % 60)) $((RANDOM % 1000000)); }
# _fl PRIORITY RULE TIME POD NS IMAGE FD CMD USER
_fl() {
  local l
  printf -v l '{"hostname":"node-1","output":"%s: %s %s (user=%s pod=%s ns=%s image=%s)","priority":"%s","rule":"%s","source":"syscall","tags":["container","mitre_execution"],"time":"%s","output_fields":{"container.id":"%x%x","container.image.repository":"%s","fd.name":"%s","k8s.ns.name":"%s","k8s.pod.name":"%s","proc.cmdline":"%s","user.name":"%s"}}' \
    "$3" "$1" "$2" "$9" "$4" "$5" "$6" "$1" "$2" "$3" "$RANDOM$RANDOM" "$RANDOM" "$6" "$7" "$5" "$4" "$8" "$9"
  LINES+=("$l")
}

q_setup() {
  mkdir -p "$W"
  LINES=(); local nsl=(${NSPOOL//,/ }) i t ns rules=("Terminal shell in container|Notice|sh -c id|root" "Write below etc|Error|vi /etc/x|root" "Read sensitive file untrusted|Warning|cat /etc/passwd|www-data" "Contact K8S API Server From Container|Notice|curl https://kubernetes.default|app" "Unexpected outbound connection destination|Notice|nc 10.0.0.9 4444|app") r pod img crit_ns
  local imgs=(nginx redis busybox alpine postgres memcached)
  # noise: other namespaces only, never Critical
  for ((i = 0; i < 160; i++)); do
    IFS='|' read -r r pri cmd usr <<< "${rules[RANDOM % 5]}"; ns=${nsl[RANDOM % 5]}; _ts t
    _fl "$pri" "$r" "$t" "pod-$((RANDOM % 12))-$ns" "$ns" "${imgs[RANDOM % 6]}" "/etc/f$((RANDOM % 9))" "$cmd" "$usr"
  done
  # Q1: shell alerts per pod: PODA wins in NS; PODB less; PODC (another namespace) has even more
  for ((i = 0; i < SHN; i++)); do _ts t; _fl Notice "Terminal shell in container" "$t" "$PODA" "$NS" nginx /bin/sh "sh -c id" root; done
  for ((i = 0; i < SHN - 3; i++)); do _ts t; _fl Notice "Terminal shell in container" "$t" "$PODB" "$NS" redis /bin/sh "bash" root; done
  for ((i = 0; i < SHN + 5; i++)); do _ts t; _fl Notice "Terminal shell in container" "$t" "$PODC" "other-$TAG" nginx /bin/sh "sh" root; done
  # Q2/Q5: Critical alerts spread over three namespaces (NS may be one of them)
  local cn=("$NS" "${nsl[0]}" "${nsl[1]}" "${nsl[2]}"); shuffle cn
  for ((i = 0; i < CRITN; i++)); do _ts t; _fl Critical "Launch Privileged Container" "$t" "crit-pod-$i" "${cn[i % 3]}" alpine /dev/null "sh" root; done
  # Q3 + Q6: WPOD in NS: the earliest alert is a harmless one, the write comes later; decoy writes by others
  _fl Notice "Contact K8S API Server From Container" "$EARLY" "$WPOD" "$NS" busybox /dev/null "curl https://kubernetes.default" app
  _ts t; _fl Error "Write below etc" "$t" "$WPOD" "$NS" busybox "$WFILE" "vi $WFILE" root
  _ts t; _fl Notice "Contact K8S API Server From Container" "$t" "$WPOD" "$NS" busybox /dev/null "curl" app
  for ((i = 0; i < 3; i++)); do _ts t; _fl Error "Write below etc" "$t" "other-writer-$i" "${nsl[i]}" busybox "/etc/other-$i" "vi" root; done
  # Q4: the shadow read in NS (one alert); the same file read elsewhere by other images
  _ts t; _fl Warning "Read sensitive file untrusted" "$t" "reader-$TAG" "$NS" "$SIMG" /etc/shadow "cat /etc/shadow" root
  _ts t; _fl Warning "Read sensitive file untrusted" "$t" "reader2-$TAG" "$NS" "$SIMG" /etc/passwd "cat /etc/passwd" root
  for ((i = 0; i < 3; i++)); do _ts t; img=${imgs[(RANDOM % 6)]}; [[ $img == "$SIMG" ]] && img=zz-other; _fl Warning "Read sensitive file untrusted" "$t" "snoop-$i" "${nsl[i]}" "$img" /etc/shadow "cat /etc/shadow" root; done
  shuffle LINES
  printf '%s\n' "${LINES[@]}" > "$W/falco-alerts.json"
}

q_task() {
  cat <<EOF
$W/falco-alerts.json is an export of Falco alerts (JSON, one alert per line; the
interesting fields are .rule, .priority, .time and .output_fields.*).
Write the answers, one per line and in this order, to $W/answers.txt :

  line 1: pod in namespace $NS with the most "Terminal shell in container" alerts
  line 2: total number of alerts with priority Critical (all namespaces)
  line 3: the file (fd.name) that pod $WPOD wrote to below /etc ("Write below etc")
  line 4: container.image.repository of the container that read /etc/shadow in namespace $NS
  line 5: the namespaces that have at least one Critical alert, sorted, unique, comma separated
          without spaces
  line 6: the timestamp, exactly as logged (.time), of the EARLIEST alert of any rule for pod $WPOD
EOF
}

_al() { sed -n "${1}p" "$W/answers.txt" | tr -d '[:space:]'; }
_crit_ns() { local f=$W/falco-alerts.json; ( cd "$W" && jq -rs '[.[] | select(.priority == "Critical") | .output_fields["k8s.ns.name"]] | unique | join(",")' falco-alerts.json ); }
_a1() { [[ $(_al 1) == "$PODA" ]]; }
_a2() { [[ $(_al 2) == "$CRITN" ]]; }
_a3() { [[ $(_al 3) == "$WFILE" ]]; }
_a4() { [[ $(_al 4) == "$SIMG" ]]; }
_a5() { [[ $(_al 5) == "$(_crit_ns)" ]]; }
_a6() { [[ $(_al 6) == "$EARLY" ]]; }
q_check() {
  chk 2 "line 1: busiest shell pod in $NS" _a1
  chk 1 "line 2: number of Critical alerts" _a2
  chk 2 "line 3: file written by $WPOD" _a3
  chk 2 "line 4: image that read /etc/shadow in $NS" _a4
  chk 1 "line 5: namespaces with Critical alerts" _a5
  chk 2 "line 6: earliest alert of $WPOD" _a6
}

q_solution() {
  cat <<EOF
cd $W
jq -rs '[.[] | select(.rule=="Terminal shell in container" and .output_fields["k8s.ns.name"]=="$NS")] | group_by(.output_fields["k8s.pod.name"]) | max_by(length) | .[0].output_fields["k8s.pod.name"]' falco-alerts.json
jq -s '[.[] | select(.priority=="Critical")] | length' falco-alerts.json
jq -r 'select(.rule=="Write below etc" and .output_fields["k8s.pod.name"]=="$WPOD") | .output_fields["fd.name"]' falco-alerts.json
jq -r 'select(.output_fields["fd.name"]=="/etc/shadow" and .output_fields["k8s.ns.name"]=="$NS") | .output_fields["container.image.repository"]' falco-alerts.json
jq -rs '[.[] | select(.priority=="Critical") | .output_fields["k8s.ns.name"]] | unique | join(",")' falco-alerts.json
jq -rs '[.[] | select(.output_fields["k8s.pod.name"]=="$WPOD") | .time] | sort | .[0]' falco-alerts.json
# answers: $PODA / $CRITN / $WFILE / $SIMG / (namespaces) / $EARLY
EOF
}
