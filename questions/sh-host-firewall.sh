# shellcheck shell=bash
TITLE="Host firewall: restrict network access with ufw (without enabling it)"
DOMAIN=SH
TOOLS=(ufw)
TOPICS=(ufw host-firewall host-services)
POINTS=7
PARAMS=(TAG REQ OUTP ADM NET EGR RLO RHI RNG PLPORT PLFORM EV)
HILITE=("ufw enable" "ufw show added" "inactive" /etc/ufw/user.rules)
STUDY=("UFW (Ubuntu community help)|https://help.ubuntu.com/community/UFW" "ufw(8) manual page|https://manpages.ubuntu.com/manpages/jammy/man8/ufw.8.html" "Kubernetes ports and protocols|https://kubernetes.io/docs/reference/networking/ports-and-protocols/" "Securing a cluster (restrict network access)|https://kubernetes.io/docs/tasks/administer-cluster/securing-a-cluster/")

UFW_DEF=/etc/default/ufw; UFW_CONF=/etc/ufw/ufw.conf; UFW_UR=/etc/ufw/user.rules; UFW_UR6=/etc/ufw/user6.rules

# Offered only where ufw is installed and NOT active: the exam must never switch a firewall on (SSH / kubectl access of the student).
q_available() { command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: inactive'; }

# REQ  = 4-5 of 6 jobs: pol (default policies)  ssh (22/tcp only from ADM)  range (tcp port range open to all)
#        egr (deny egress to EGR:443)  k8s (6443+10250/tcp only from NET)  del (a planted over-permissive rule on PLPORT must go)
# OUTP = wanted default policy for outgoing traffic (allow|deny; always allow when egr is asked)
# EV   = yes: $W/rules.txt = output of `ufw show added`        PLFORM = how the planted rule is spelled (tcp | plain)
q_params() {
  local n a b x w f; hex TAG 4
  rint n 4 5; pickset REQ "$n" pol ssh range egr k8s del
  pick OUTP allow deny; has REQ egr && OUTP=allow
  rint a 10 99; ADM=10.$a.0.0/16
  rint b 1 250; NET=192.168.$b.0/24
  rint x 2 250; pick EGR "203.0.113.$x" "198.51.100.$x" 203.0.113.0/24 198.51.100.0/24
  rint RLO 8000 8900; rint w 5 15; RHI=$((RLO + w)); RNG=$RLO:$RHI
  pick PLPORT 2375 3306 5432 6379 27017; pick f tcp plain; [[ $f == tcp ]] && PLFORM=$PLPORT/tcp || PLFORM=$PLPORT
  pick EV yes no
}

# ---- parsing of `ufw show added` (grader side) ----
# Normal form, one line per rule and destination port:  action|direction|iface|proto|from|sport|to|dport
#   action: allow (allow, limit) | deny (deny, reject);  direction: in | out | route;  addresses: "any" or addr/cidr (a /32 is stripped)
# Understands:  ufw allow 22/tcp | ufw allow 8000:8010/tcp | ufw allow 6443,10250/tcp | ufw deny out 25 |
#   ufw allow from A [port P] to B [port Q] [proto tcp] | ufw deny out to B port 443 proto tcp | in/out on IFACE | route | app names | comments
_fw_norm() {
  awk '
  function addr(a) { if (a == "" || a == "any" || a == "Anywhere" || a == "0.0.0.0/0" || a == "::/0") return "any"; sub(/\/32$/, "", a); sub(/\/128$/, "", a); return tolower(a) }
  /^[ \t]*ufw[ \t]/ {
    l = $0; sub(/[ \t]+comment[ \t].*$/, "", l); gsub(/[\047"]/, "", l)
    n = split(l, t, " "); i = 2; dir = "in"; iface = ""; proto = "any"; from = "any"; to = "any"; dport = ""; sport = ""; last = "to"
    if (t[i] == "insert") i += 2
    if (t[i] == "route") { dir = "route"; i++ }
    act = t[i++]; if (act == "reject") act = "deny"; if (act == "limit") act = "allow"
    if (act != "allow" && act != "deny") next
    while (i <= n) {
      k = t[i]
      if (k == "in" || k == "out") { if (dir != "route") dir = k; i++ }
      else if (k == "on") { iface = t[i + 1]; i += 2 }
      else if (k == "from") { from = t[i + 1]; last = "from"; i += 2 }
      else if (k == "to") { to = t[i + 1]; last = "to"; i += 2 }
      else if (k == "port") { if (last == "from") sport = t[i + 1]; else dport = t[i + 1]; i += 2 }
      else if (k == "proto") { proto = t[i + 1]; i += 2 }
      else if (k == "app") { dport = "app:" t[i + 1]; i += 2 }
      else if (k == "log" || k == "log-all") i++
      else if (k ~ /^[0-9:,]+(\/(tcp|udp))?$/) { split(k, q, "/"); dport = q[1]; if (q[2] != "") proto = q[2]; i++ }
      else { dport = "app:" k; i++ }
    }
    m = split(dport, pp, ","); if (dport == "") { m = 1; pp[1] = "" }
    for (j = 1; j <= m; j++) print act "|" dir "|" iface "|" proto "|" addr(from) "|" sport "|" addr(to) "|" pp[j]
  }'
}
# awk helper: does the (normalised) destination port field p cover port n? ("" = every port)
_FW_FN='function hit(p, n,   a) { if (p == "") return 1; if (p ~ /^app:/) return (n == 22 && tolower(p) ~ /^app:(open)?ssh/); if (index(p, ":")) { split(p, a, ":"); return (n + 0 >= a[1] + 0 && n + 0 <= a[2] + 0) } return (p + 0 == n + 0) }
'
_fw_live() { ufw show added 2>/dev/null | grep '^ufw '; }
_fw_tuples() { _fw_live | _fw_norm | sort -u; }
_fw_has() { _fw_tuples | grep -Fxq -- "$1"; }
_fw_policy() { grep -E "^$1=" "$UFW_DEF" | tail -1 | cut -d= -f2 | tr -d "\"' \r"; }
_fw_defaults() { grep -E '^DEFAULT_(INPUT|OUTPUT)_POLICY=' "$UFW_DEF"; }

q_setup() {
  mkdir -p "$W"
  local f l; for f in "$UFW_UR" "$UFW_UR6" "$UFW_CONF" "$UFW_DEF"; do [[ -e $f ]] && backup_file "$f"; done
  # known state: no rules at all (ufw itself deletes them), then the wrong default policies
  while IFS= read -r l; do eval "ufw --force delete ${l#ufw }" </dev/null >/dev/null 2>&1; done < <(ufw show added 2>/dev/null | grep '^ufw ')
  if has REQ pol; then
    ufw default allow incoming >/dev/null 2>&1
    if [[ $OUTP == allow ]]; then ufw default deny outgoing >/dev/null 2>&1; else ufw default allow outgoing >/dev/null 2>&1; fi
  else
    ufw default deny incoming >/dev/null 2>&1; ufw default allow outgoing >/dev/null 2>&1
  fi
  # planted: over-broad rules left by "someone else"
  has REQ ssh && ufw allow 22/tcp >/dev/null 2>&1
  has REQ k8s && ufw allow 10250/tcp >/dev/null 2>&1
  has REQ del && ufw allow "$PLFORM" >/dev/null 2>&1
  _fw_live | sort > "$W/.rules0"; _fw_defaults > "$W/.def0"
  return 0
}

q_task() {
  local n=0 out=""
  if has REQ pol; then
    n=$((n + 1)); out+="  $n. Default policy: deny all incoming traffic by default"
    [[ $OUTP == allow ]] && out+=" and allow outgoing traffic by default." || out+=" and deny outgoing traffic by default as well."
    out+=$'\n'
  fi
  has REQ ssh && { n=$((n + 1)); out+="  $n. SSH (TCP port 22) may only be reached from the admin network $ADM - nobody else may connect to it."$'\n'; }
  has REQ k8s && { n=$((n + 1)); out+="  $n. The Kubernetes API server (6443/tcp) and the kubelet API (10250/tcp) may only be reached from the node network $NET."$'\n'; }
  has REQ range && { n=$((n + 1)); out+="  $n. The TCP port range $RNG (both ends included) is open to everyone."$'\n'; }
  has REQ egr && { n=$((n + 1)); out+="  $n. Outgoing connections to $EGR on TCP port 443 (a telemetry endpoint) must be blocked."$'\n'; }
  local ev=""
  [[ $EV == yes ]] && ev="
Finally write the output of \`ufw show added\` to $W/rules.txt. It is compared with the live rules, so produce it after your last change."
  cat <<EOF
Node $(NODE_NAME): restrict external network access to this host with ufw (the host firewall).

ufw is installed but INACTIVE and it must stay inactive: do NOT run \`ufw enable\`. Activating a firewall on a
control-plane node can cut off your own SSH/kubectl access. Only configure it - the rules are stored and take effect
when the firewall is enabled later. While it is inactive, \`ufw show added\` (or /etc/ufw/user.rules) lists them and
the default policies live in /etc/default/ufw.

Look at what is configured now first - rules that already exist are not exempt. Afterwards the rule set must consist of
exactly the following (TCP only, no UDP) and no other rule may allow anything:

$out$ev
EOF
}

_fw_rchanged() { [[ $(_fw_live | sort) != "$(cat "$W/.rules0")" ]]; }
_fw_off() { ufw status 2>/dev/null | grep -q '^Status: inactive' && grep -Eiq '^ENABLED=["]?no' "$UFW_CONF" && _fw_rchanged; }
_fw_pol() {
  local i o; i=$(_fw_policy DEFAULT_INPUT_POLICY); o=$(_fw_policy DEFAULT_OUTPUT_POLICY)
  [[ $i == DROP || $i == REJECT ]] || return 1
  if [[ $OUTP == allow ]]; then [[ $o == ACCEPT ]]; else [[ $o == DROP || $o == REJECT ]]; fi
}
# offenders PORT CIDR: allow rules that let somebody other than CIDR reach the TCP port
_fw_offenders() { _fw_tuples | awk -F'|' -v p="$1" -v ok="$2" "$_FW_FN"'$1 == "allow" && $2 == "in" && ($4 == "tcp" || $4 == "any") && $5 != ok && hit($8, p)'; }
_fw_ssh() { _fw_has "allow|in||tcp|$ADM||any|22"; }
_fw_ssh_only() { _fw_ssh && [[ -z $(_fw_offenders 22 "$ADM") ]]; }
_fw_k8s() { _fw_has "allow|in||tcp|$NET||any|6443" && _fw_has "allow|in||tcp|$NET||any|10250"; }
_fw_k8s_only() { _fw_k8s && [[ -z $(_fw_offenders 6443 "$NET")$(_fw_offenders 10250 "$NET") ]]; }
_fw_range() { _fw_has "allow|in||tcp|any||any|$RNG"; }
_fw_egr() { _fw_has "deny|out||tcp|any||$EGR|443" || _fw_has "deny|out||any|any||$EGR|443"; }
_fw_del() { ! _fw_tuples | awk -F'|' -v p="$PLPORT" "$_FW_FN"'$1 == "allow" && $8 != "" && hit($8, p) { f = 1 } END { exit !f }'; }
_fw_expect() {
  has REQ ssh && echo "allow|in||tcp|$ADM||any|22"
  has REQ range && echo "allow|in||tcp|any||any|$RNG"
  has REQ k8s && printf '%s\n' "allow|in||tcp|$NET||any|6443" "allow|in||tcp|$NET||any|10250"
  return 0
}
# rules that are neither requested nor already judged by another check (ssh_only / k8s_only / del); extra "deny out" rules are harmless
_fw_extras() {
  local fs fk fd; has REQ ssh && fs=1; has REQ k8s && fk=1; has REQ del && fd=1
  _fw_tuples | EXP=$(_fw_expect) FS=$fs FK=$fk FD=$fd ADM=$ADM NET=$NET PLP=$PLPORT awk -F'|' "$_FW_FN"'
    BEGIN { n = split(ENVIRON["EXP"], e, "\n"); for (i = 1; i <= n; i++) if (e[i] != "") ex[e[i]] = 1 }
    { if ($0 in ex) next
      if ($1 == "deny" && $2 == "out") next
      if ($1 == "allow" && $2 == "in" && ($4 == "tcp" || $4 == "any")) {
        if (ENVIRON["FS"] != "" && $5 != ENVIRON["ADM"] && hit($8, 22)) next
        if (ENVIRON["FK"] != "" && $5 != ENVIRON["NET"] && (hit($8, 6443) || hit($8, 10250))) next
      }
      if (ENVIRON["FD"] != "" && $1 == "allow" && $8 != "" && hit($8, ENVIRON["PLP"])) next
      print }'
}
_fw_exact() {
  [[ -z $(_fw_extras) ]] && { ! has REQ ssh || _fw_ssh; } && { ! has REQ range || _fw_range; } && { ! has REQ k8s || _fw_k8s; } && { ! has REQ egr || _fw_egr; } && _fw_rchanged
}
_fw_ev() {
  [[ -s $W/rules.txt ]] && grep -q '^ufw ' "$W/rules.txt" && [[ $(grep '^ufw ' "$W/rules.txt" | sort -u) == "$(_fw_live | sort -u)" ]]
}

q_check() {
  chk 1 "ufw still inactive after the rules were edited (never enabled)" _fw_off
  has REQ pol && chk 1 "default policy: incoming deny, outgoing $OUTP" _fw_pol
  has REQ ssh && chk 1 "SSH: 22/tcp allowed from $ADM" _fw_ssh
  has REQ ssh && chk 1 "SSH: no other source can reach 22/tcp" _fw_ssh_only
  has REQ k8s && chk 1 "6443/tcp and 10250/tcp allowed from $NET" _fw_k8s
  has REQ k8s && chk 1 "6443/tcp and 10250/tcp: no other source allowed" _fw_k8s_only
  has REQ range && chk 1 "tcp $RNG allowed from anywhere" _fw_range
  has REQ egr && chk 1 "outgoing to $EGR port 443/tcp denied" _fw_egr
  has REQ del && chk 1 "no allow rule left for the unwanted extra port" _fw_del
  chk 1 "rule set is exactly the requested one (no extra allow rules)" _fw_exact
  [[ $EV == yes ]] && chk 1 "rules.txt matches the live rules (ufw show added)" _fw_ev
  return 0
}

q_solution() {
  echo "@@ *"
  echo "ufw status                         # Status: inactive - NEVER run 'ufw enable' here"
  echo "ufw show added                     # what is configured now; delete a rule by repeating its spelling:  ufw delete <rule>"
  echo "@@ _fw_pol"
  if has REQ pol; then echo "ufw default deny incoming"; echo "ufw default $OUTP outgoing"; else echo "# pol: not asked in this variant"; fi
  echo "@@ _fw_ssh _fw_ssh_only"
  if has REQ ssh; then echo "ufw allow from $ADM to any port 22 proto tcp"; echo "ufw delete allow 22/tcp            # the broad rule that was already there ('only' means only)"; else echo "# ssh: not asked in this variant"; fi
  echo "@@ _fw_k8s _fw_k8s_only"
  if has REQ k8s; then echo "ufw allow from $NET to any port 6443,10250 proto tcp"; echo "ufw delete allow 10250/tcp         # the broad rule that was already there"; else echo "# k8s: not asked in this variant"; fi
  echo "@@ _fw_range"
  if has REQ range; then echo "ufw allow $RNG/tcp                 # a port range needs the protocol"; else echo "# range: not asked in this variant"; fi
  echo "@@ _fw_egr"
  if has REQ egr; then echo "ufw deny out to $EGR port 443 proto tcp"; else echo "# egr: not asked in this variant"; fi
  echo "@@ _fw_del"
  if has REQ del; then echo "ufw delete allow $PLFORM           # as spelled in 'ufw show added'"; else echo "# del: not asked in this variant"; fi
  echo "@@ _fw_ev"
  if [[ $EV == yes ]]; then echo "ufw show added > $W/rules.txt      # after the LAST change"; else echo "# evidence file: not asked in this variant"; fi
  echo "@@ _fw_off _fw_exact"
  echo "ufw show added                     # only the requested rules, ufw still inactive:  ufw status"
}
