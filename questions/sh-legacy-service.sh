# shellcheck shell=bash
TITLE="Remove a rogue listening service, keep the legitimate one"
DOMAIN=SH
POINTS=7
PARAMS=(TAG PORT PORT2 UNIT UNIT2)
STUDY=("Reduce host attack surface|https://kubernetes.io/docs/tasks/administer-cluster/securing-a-cluster/" "systemd units|https://www.freedesktop.org/software/systemd/man/systemd.service.html" "CIS Kubernetes benchmark|https://www.cisecurity.org/benchmark/kubernetes")

q_available() { command -v python3 >/dev/null && command -v systemctl >/dev/null && command -v ss >/dev/null; }

q_params() {
  local n m; hex TAG 4; rint PORT 20000 24999; rint PORT2 25000 29999
  pick n filedrop legacy-ftp reportd scratch-web; pick m node-exporter-lite metrics-agent healthd
  UNIT=cks-$n-$TAG.service; UNIT2=cks-$m-$TAG.service
}

_mkunit() { # name port
  cat > "/etc/systemd/system/$1" <<EOF
[Unit]
Description=$1
[Service]
ExecStart=/usr/bin/env python3 -m http.server $2 --directory $W
Restart=always
[Install]
WantedBy=multi-user.target
EOF
}
q_setup() {
  mkdir -p "$W"; _mkunit "$UNIT" "$PORT"; _mkunit "$UNIT2" "$PORT2"
  systemctl daemon-reload; systemctl enable --now "$UNIT" "$UNIT2"; sleep 2
  local pid; pid=$(ss -ltnp "sport = :$PORT" | grep -oE 'pid=[0-9]+' | head -1 | cut -d= -f2)
  readlink -f "/proc/$pid/exe" > "$W/.expected-exe"
}
q_cleanup() { systemctl disable --now "$UNIT" "$UNIT2"; rm -f "/etc/systemd/system/$UNIT" "/etc/systemd/system/$UNIT2"; systemctl daemon-reload; default_cleanup; }

q_task() {
  cat <<EOF
A port scan of this node shows two unexpected listeners: TCP $PORT and TCP $PORT2.
The monitoring team confirms that the service on port $PORT2 is legitimate and must
keep running (and keep starting at boot). The one on port $PORT is not.

  1. Find the systemd unit behind port $PORT. Stop it, disable it, delete its unit
     file and reload systemd. Afterwards nothing may listen on $PORT.
  2. Write the unit's name (with .service) to $W/unit.txt
  3. Write the absolute, fully resolved path of the executable of the process that was
     listening on $PORT (not a symlink) to $W/exe.txt
  4. Do not touch the service on port $PORT2.
EOF
}

_sv_port() { ! ss -ltn 2>/dev/null | awk '{print $4}' | grep -Eq ":$PORT\$"; }
_sv_unit() { ! systemctl is-active --quiet "$UNIT" && ! systemctl is-enabled --quiet "$UNIT" 2>/dev/null && [[ ! -e /etc/systemd/system/$UNIT ]]; }
_sv_txt() { [[ $(tr -d '[:space:]' < "$W/unit.txt") == "$UNIT" ]]; }
_sv_exe() { [[ $(tr -d '[:space:]' < "$W/exe.txt") == "$(tr -d '[:space:]' < "$W/.expected-exe")" ]]; }
_sv_other() { systemctl is-active --quiet "$UNIT2" && systemctl is-enabled --quiet "$UNIT2" && ss -ltn | awk '{print $4}' | grep -Eq ":$PORT2\$"; }
q_check() {
  chk 2 "nothing listens on TCP $PORT" _sv_port
  chk 2 "$UNIT stopped, disabled and its file deleted" _sv_unit
  chk 1 "unit.txt = $UNIT" _sv_txt
  chk 1 "exe.txt = resolved executable path" _sv_exe
  chk 1 "service on $PORT2 ($UNIT2) still active, enabled and listening" _sv_other
}

q_solution() {
  cat <<EOF
ss -ltnp | grep -E ':($PORT|$PORT2) '        # pid of the python3 process on :$PORT
systemctl status <pid>                        # -> $UNIT   (or: systemctl list-units 'cks-*')
readlink -f /proc/<pid>/exe > $W/exe.txt      # resolve BEFORE stopping it (e.g. /usr/bin/python3.x, not /usr/bin/python3)
echo $UNIT > $W/unit.txt
systemctl disable --now $UNIT && rm /etc/systemd/system/$UNIT && systemctl daemon-reload
ss -ltn | grep :$PORT     # empty;  :$PORT2 must still be there
EOF
}
