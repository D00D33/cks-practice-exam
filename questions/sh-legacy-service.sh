# shellcheck shell=bash
TITLE="Remove a rogue listening service, keep the legitimate one"
DOMAIN=SH
TOOLS=(systemctl ss)
TOPICS=(systemd host-services)
POINTS=7
PARAMS=(TAG PORT PORT2 UNIT UNIT2 REQ ID)
STUDY=("Reduce host attack surface|https://kubernetes.io/docs/tasks/administer-cluster/securing-a-cluster/" "systemd units|https://www.freedesktop.org/software/systemd/man/systemd.service.html" "CIS Kubernetes benchmark|https://www.cisecurity.org/benchmark/kubernetes" "ss(8)|https://man7.org/linux/man-pages/man8/ss.8.html")

q_available() { command -v python3 >/dev/null && command -v systemctl >/dev/null && command -v ss >/dev/null; }

# REQ = 2 of 4 extra deliverables: unit (unit.txt) exe (exe.txt) dir (dir.txt) bind (legit service -> 127.0.0.1 only)
# ID  = how the legitimate service is identified: rogue (the rogue port is named) | legit (only the legit port is named)
q_params() {
  local n m; hex TAG 4; rint PORT 20000 24999; rint PORT2 25000 29999
  pick n filedrop legacy-ftp reportd scratch-web; pick m node-exporter-lite metrics-agent healthd
  UNIT=cks-$n-$TAG.service; UNIT2=cks-$m-$TAG.service
  pickset REQ 2 unit exe dir bind; pick ID rogue legit
}

_mkunit() { # name port directory
  cat > "/etc/systemd/system/$1" <<EOF
[Unit]
Description=$1
[Service]
ExecStart=/usr/bin/env python3 -m http.server $2 --directory $3
Restart=always
[Install]
WantedBy=multi-user.target
EOF
}
q_setup() {
  mkdir -p "$W" "$W/pub"; _mkunit "$UNIT" "$PORT" "$W/pub"; _mkunit "$UNIT2" "$PORT2" "$W"
  systemctl daemon-reload; systemctl enable --now "$UNIT" "$UNIT2"; sleep 2
  local pid; pid=$(ss -ltnp "sport = :$PORT" | grep -oE 'pid=[0-9]+' | head -1 | cut -d= -f2)
  readlink -f "/proc/$pid/exe" > "$W/.expected-exe"
}
q_cleanup() { systemctl disable --now "$UNIT" "$UNIT2"; rm -f "/etc/systemd/system/$UNIT" "/etc/systemd/system/$UNIT2"; systemctl daemon-reload; default_cleanup; }

q_task() {
  cat <<EOF
A port scan of this node shows two unexpected listeners: TCP $PORT and TCP $PORT2.
EOF
  if [[ $ID == rogue ]]; then
    cat <<EOF
The monitoring team confirms that the service on port $PORT2 is legitimate and must
keep running (and keep starting at boot). The one on port $PORT is not.
EOF
  else
    cat <<EOF
The monitoring team only confirms that the service on port $PORT2 is legitimate and must
keep running (and keep starting at boot). The other listener ($PORT) is the rogue one.
EOF
  fi
  cat <<EOF

  1. Find the process listening on port $PORT (ss -ltnp) and the systemd unit behind it
     (systemctl). Stop the unit, disable it, delete its unit file and reload systemd.
     Afterwards nothing may listen on $PORT.
EOF
  local n=1
  has REQ unit && { n=$((n + 1)); echo "  $n. Write the unit's name (with .service) to $W/unit.txt"; }
  has REQ exe && { n=$((n + 1)); echo "  $n. Write the absolute, fully resolved path of the executable of the process that was
     listening on $PORT (not a symlink) to $W/exe.txt"; }
  has REQ dir && { n=$((n + 1)); echo "  $n. Write the absolute path of the directory that the rogue service was serving
     (see its command line / unit) to $W/dir.txt"; }
  has REQ bind && { n=$((n + 1)); echo "  $n. Harden the legitimate service on port $PORT2 instead of removing it: it must only be
     reachable from the node itself (listen on 127.0.0.1 only) while staying active and enabled."; }
  n=$((n + 1))
  if has REQ bind; then echo "  $n. Apart from that change, do not touch the service on port $PORT2."
  else echo "  $n. Do not touch the service on port $PORT2."; fi
}

_sv_port() { ! ss -ltn 2>/dev/null | awk '{print $4}' | grep -Eq ":$PORT\$"; }
_sv_unit() { ! systemctl is-active --quiet "$UNIT" && ! systemctl is-enabled --quiet "$UNIT" 2>/dev/null && [[ ! -e /etc/systemd/system/$UNIT ]]; }
_sv_txt() { [[ $(tr -d '[:space:]' < "$W/unit.txt") == "$UNIT" ]]; }
_sv_exe() { [[ $(tr -d '[:space:]' < "$W/exe.txt") == "$(tr -d '[:space:]' < "$W/.expected-exe")" ]]; }
_sv_dir() { [[ $(tr -d '[:space:]' < "$W/dir.txt" | sed 's#/*$##') == "$W/pub" ]]; }
_sv_other() { systemctl is-active --quiet "$UNIT2" && systemctl is-enabled --quiet "$UNIT2" && ss -ltn | awk '{print $4}' | grep -Eq ":$PORT2\$"; }
_sv_bind() { _sv_other && ss -ltn | awk '{print $4}' | grep -Fxq "127.0.0.1:$PORT2" && ! ss -ltn | awk '{print $4}' | grep -E ":$PORT2\$" | grep -vFxq "127.0.0.1:$PORT2"; }
q_check() {
  chk 2 "nothing listens on TCP $PORT" _sv_port
  chk 2 "$UNIT stopped, disabled and its file deleted" _sv_unit
  has REQ unit && chk 1 "unit.txt = $UNIT" _sv_txt
  has REQ exe && chk 1 "exe.txt = resolved executable path" _sv_exe
  has REQ dir && chk 1 "dir.txt = directory the rogue service served" _sv_dir
  if has REQ bind; then
    chk 1 "service on $PORT2 ($UNIT2) active, enabled and listening on 127.0.0.1 only" _sv_bind
  else
    chk 1 "service on $PORT2 ($UNIT2) still active, enabled and listening" _sv_other
  fi
  return 0
}

q_solution() {
  cat <<EOF
@@ *
ss -ltnp | grep -E ':($PORT|$PORT2) '        # pid of the python3 process on :$PORT
systemctl status <pid>                        # -> $UNIT   (or: systemctl list-units 'cks-*')
@@ _sv_exe
readlink -f /proc/<pid>/exe > $W/exe.txt      # resolve BEFORE stopping it (e.g. /usr/bin/python3.x, not /usr/bin/python3)  [exe: $(has REQ exe && echo yes || echo no)]
@@ _sv_dir
tr '\0' ' ' < /proc/<pid>/cmdline             # shows --directory $W/pub                                                   [dir: $(has REQ dir && echo yes || echo no)]
@@ _sv_txt
echo $UNIT > $W/unit.txt                      # [unit: $(has REQ unit && echo yes || echo no)]
@@ _sv_port _sv_unit
systemctl disable --now $UNIT && rm /etc/systemd/system/$UNIT && systemctl daemon-reload
@@ _sv_bind _sv_other
# bind: $(has REQ bind && echo yes || echo no) -> add '--bind 127.0.0.1' to ExecStart of $UNIT2, systemctl daemon-reload && systemctl restart $UNIT2
@@ _sv_port _sv_other
ss -ltn | grep :$PORT     # empty;  :$PORT2 must still be there
EOF
}
