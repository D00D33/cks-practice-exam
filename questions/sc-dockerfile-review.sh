# shellcheck shell=bash
TITLE="Dockerfile review: remove or rewrite every insecure instruction (and CMD to exec-form ENTRYPOINT)"
DOMAIN=SC
TOOLS=(trivy)
TOPICS=(static-analysis dockerfile)
POINTS=8
PARAMS=(TAG LNG BREPO BASEV NAME APPF PORT PFLAG CMDX REQ FROMF SECK SV1 SV2 SVAL KF PIPEF PERMF SUDOF SSHF USERF USRN APPUID APPGID ORD ENT MODE SCAN)
HILITE=(ENTRYPOINT Dockerfile.fixed)
STUDY=("Dockerfile instructions and best practices|https://docs.docker.com/develop/develop-images/instructions/" "Building best practices (pinning, non-root USER, ENTRYPOINT/CMD)|https://docs.docker.com/build/building/best-practices/" "Application security checklist|https://kubernetes.io/docs/concepts/security/application-security-checklist/" "Trivy: misconfiguration scanning (Dockerfile checks)|https://trivy.dev/latest/docs/scanner/misconfiguration/")

# The original Dockerfile is a pure function of the parameters (see _df), so setup, check and solution agree.
# REQ  = the insecure classes planted this run (4-6 of 9): from add pipe secret keyfile perm sudo ssh user
# ENT  = none | shell | exec : the start command must become an exec-form ENTRYPOINT (shell-form CMD / exec-form CMD in the original)
# MODE = plain | uid (the container must run as the given numeric uid:gid), SCAN = trivy | read (tool hint in the task only)
# ORD  = order of the floating blocks in the file; the other values pick the exact spelling of each planted line.
q_params() {
  hex TAG 4; pick LNG python node go
  case $LNG in
    python) BREPO=python; pick BASEV 3.10-slim 3.11-slim 3.12-slim; pick APPF app.py main.py server.py ;;
    node)   BREPO=node; pick BASEV 18-bullseye-slim 20-slim 22-bookworm-slim; pick APPF server.js index.js app.js ;;
    go)     BREPO=golang; pick BASEV 1.21-bookworm 1.22-bookworm 1.23-bookworm; pick APPF main.go server.go ;;
  esac
  pick NAME orders-api ledger-svc catalog-api payments-gw report-svc inventory-api
  rint PORT 3000 9000; pick PFLAG --port -p --listen
  case $LNG in
    python) CMDX="python $APPF $PFLAG $PORT" ;;
    node)   CMDX="node $APPF $PFLAG $PORT" ;;
    go)     CMDX="/usr/local/bin/$NAME $PFLAG $PORT" ;;
  esac
  pick ENT none none none none none none shell shell exec
  pick MODE plain plain uid
  pick SCAN trivy read
  local n; rint n 4 6; pickset REQ "$n" from add pipe secret keyfile perm sudo ssh user
  pick FROMF latest none; pick SECK env arg both
  pick SV1 DB_PASSWORD API_SECRET_KEY ADMIN_TOKEN REDIS_PASSWORD JWT_SECRET
  pick SV2 API_TOKEN NPM_TOKEN GITHUB_TOKEN SERVICE_KEY REGISTRY_PASSWORD
  hex SVAL 8; pick KF id_rsa .env pem key; pick PIPEF curl wget; pick PERMF rec dir ow dep
  pick SUDOF pkg sep sudoers; pick SSHF sep comb tcp
  pick USERF rootmid root none; pick USRN app svc runner worker appuser
  rint APPUID 10000 19999; local g; pick g same other; if [[ $g == same ]]; then APPGID=$APPUID; else rint APPGID 10000 19999; fi
  if [[ $MODE == uid ]]; then has REQ user || REQ="${REQ#* } user"; [[ $USERF == rootmid ]] && USERF=root; fi   # the uid variant always plants USER (count kept)
  local FL=(add key pipe sudo perm); shuffle FL; ORD="${FL[*]}"
}

# ---------------------------------------------------------------------------------------------------------
# generator: _e_<class> prints the lines of one class, insecure when the class is in $BADSET, otherwise the secure counterpart
_isb() { [[ " ${BADSET-} " == *" $1 "* ]]; }
_wd() { if [[ $LNG == go ]]; then echo "/src/$NAME"; else echo "/srv/$NAME"; fi; }
_jarr() { local s="[" t; for t in "$@"; do s+="\"$t\","; done; echo "${s%,}]"; }
_appfiles() { case $LNG in python) echo "requirements.txt $APPF" ;; node) echo "package.json package-lock.json $APPF" ;; go) echo "go.mod $APPF" ;; esac; }
_kfile() { case $KF in id_rsa) echo id_rsa ;; .env) echo .env ;; pem) echo "tls-$TAG.pem" ;; key) echo "deploy-$TAG.key" ;; esac; }
_kdest() { case $KF in id_rsa) echo /root/.ssh/id_rsa ;; .env) echo "$(_wd)/.env" ;; *) echo /etc/ssl/private/ ;; esac; }
_chmodfrag() {   # the chmod part of the permission class
  local wd; wd=$(_wd)
  if _isb perm; then
    case $PERMF in rec | dep) echo "chmod -R 777 $wd" ;; dir) echo "chmod 777 $wd/data" ;; ow) echo "chmod -R o+w $wd/data" ;; esac
  else
    case $PERMF in rec | dep) echo "chmod -R 755 $wd" ;; dir) echo "chmod 755 $wd/data" ;; ow) echo "chmod -R 750 $wd/data" ;; esac
  fi
}

_e_from() { if _isb from; then if [[ $FROMF == latest ]]; then echo "FROM $BREPO:latest"; else echo "FROM $BREPO"; fi; else echo "FROM $BREPO:$BASEV"; fi; }
_e_secret() {
  if _isb secret; then
    [[ $SECK == arg ]] || echo "ENV $SV1=hunter2-$SVAL"
    [[ $SECK == env ]] || echo "ARG $SV2=tok-$SVAL"
  else echo "ENV ${SV1}_FILE=/run/secrets/${SV1,,}"; fi
}
_e_add() { if _isb add; then echo "ADD https://downloads.example.com/agent/agent-2.4.1.tar.gz /opt/agent/"; else echo "COPY agent-$TAG.tar.gz /opt/agent/"; fi; }
_e_key() { _isb keyfile && echo "COPY $(_kfile) $(_kdest)"; return 0; }
_e_pipe() {
  local h=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
  if _isb pipe; then
    if [[ $PIPEF == curl ]]; then echo "RUN curl -fsSL https://get.example.com/install-$TAG.sh | sh"
    else echo "RUN wget -qO- https://get.example.com/setup-$TAG.sh | bash"; fi
  elif [[ $PIPEF == curl ]]; then echo "RUN curl -fsSLo /tmp/install.sh https://get.example.com/install-$TAG.sh && echo \"$h  /tmp/install.sh\" | sha256sum -c - && sh /tmp/install.sh"
  else echo "RUN wget -qO /tmp/setup.sh https://get.example.com/setup-$TAG.sh && echo \"$h  /tmp/setup.sh\" | sha256sum -c - && bash /tmp/setup.sh"; fi
}
_e_sudo() {
  case $SUDOF in
    sep) _isb sudo && echo "RUN apt-get update && apt-get install -y sudo" ;;
    sudoers) if _isb sudo; then echo "RUN useradd -m deploy && echo \"deploy ALL=(ALL) NOPASSWD:ALL\" >> /etc/sudoers"; else echo "RUN useradd -m deploy"; fi ;;
  esac
  return 0
}
_e_perm() {
  case $PERMF in
    rec) echo "RUN $(_chmodfrag)" ;;
    dir | ow) echo "RUN mkdir -p $(_wd)/data && $(_chmodfrag)" ;;
  esac
}
_e_ssh() {
  if _isb ssh; then
    case $SSHF in sep) echo "EXPOSE 22"; echo "EXPOSE $PORT" ;; comb) echo "EXPOSE $PORT 22" ;; tcp) echo "EXPOSE 22/tcp"; echo "EXPOSE $PORT" ;; esac
  else echo "EXPOSE $PORT"; fi
}
_e_user_early() { [[ $USERF == rootmid ]] && { echo "RUN useradd -r -u $APPUID -m $USRN"; echo "USER $USRN"; }; return 0; }
_e_user_late() {
  if _isb user; then
    case $USERF in rootmid | root) echo "USER root" ;; esac
  elif [[ $USERF != rootmid ]]; then
    if [[ $MODE == uid ]]; then echo "USER $APPUID:$APPGID"; else echo "RUN useradd -r -u $APPUID -m $USRN"; echo "USER $USRN"; fi
  fi
  return 0
}
_e_cmd() {   # _e_cmd [fix] : the start command; fix converts it to an exec-form ENTRYPOINT in the entry variants
  if [[ ${1-} == fix && $ENT != none ]]; then echo "ENTRYPOINT $(_jarr $CMDX)"
  elif [[ $ENT == shell ]]; then echo "CMD $CMDX"
  else echo "CMD $(_jarr $CMDX)"; fi
}
_df() {   # _df [BADSET] [fix] : the whole Dockerfile (default: as handed in)
  local BADSET=${1-$REQ} wd b; wd=$(_wd)
  _e_from
  case $LNG in python) echo "ENV PYTHONUNBUFFERED=1" ;; node) echo "ENV NODE_ENV=production" ;; go) echo "ENV CGO_ENABLED=0" ;; esac
  _e_secret
  echo "WORKDIR $wd"
  echo "# system packages"
  echo "RUN apt-get update \\"
  echo "    && apt-get install -y curl ca-certificates$(_isb sudo && [[ $SUDOF == pkg ]] && echo ' sudo') \\"
  echo "    && rm -rf /var/lib/apt/lists/*"
  echo "# legacy: curl -fsSL https://get.example.com/old.sh | sh   (removed, do not re-add)"
  case $LNG in
    python) echo "COPY requirements.txt ./"; echo -n "RUN pip install --no-cache-dir -r requirements.txt" ;;
    node)   echo "COPY package.json package-lock.json ./"; echo -n "RUN npm ci --omit=dev" ;;
    go)     echo "COPY go.mod ./"; echo -n "RUN go mod download" ;;
  esac
  if [[ $PERMF == dep ]]; then echo " \\"; echo "    && $(_chmodfrag)"; else echo; fi
  echo "COPY $APPF ./"
  [[ $LNG == go ]] && echo "RUN go build -o /usr/local/bin/$NAME ."
  _e_user_early
  for b in $ORD; do _e_$b; done
  _e_ssh
  _e_user_late
  _e_cmd "${2-}"
}

q_setup() {
  mkdir -p "$W/.orig"
  _df > "$W/Dockerfile"; cp "$W/Dockerfile" "$W/.orig/Dockerfile"
  echo "x" > "$W/agent-$TAG.tar.gz"
  case $LNG in
    python)
      echo "flask==3.0.3" > "$W/requirements.txt"
      cat > "$W/$APPF" <<'EOF'
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok\n")


HTTPServer(("0.0.0.0", int(sys.argv[2])), Handler).serve_forever()
EOF
      ;;
    node)
      printf '{"name":"%s","version":"1.0.0","main":"%s"}\n' "$NAME" "$APPF" > "$W/package.json"
      printf '{"name":"%s","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{}}\n' "$NAME" > "$W/package-lock.json"
      cat > "$W/$APPF" <<'EOF'
const http = require("http");
const port = parseInt(process.argv[3], 10);
http.createServer((req, res) => res.end("ok\n")).listen(port);
EOF
      ;;
    go)
      printf 'module %s\n\ngo 1.21\n' "$NAME" > "$W/go.mod"
      cat > "$W/$APPF" <<'EOF'
package main

import (
	"flag"
	"fmt"
	"net/http"
)

func main() {
	port := flag.String("port", "8080", "listen port")
	flag.Parse()
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	http.ListenAndServe(":"+*port, nil)
}
EOF
      ;;
  esac
  # the secret material that the planted COPY line would bake into the image
  has REQ keyfile && { mkdir -p "$W/$(dirname "$(_kfile)")"; echo "dummy-secret-$TAG" > "$W/$(_kfile)"; }
  return 0
}

q_task() {
  local lang files extra="" scan
  case $LNG in python) lang="Python" ;; node) lang="Node.js" ;; go) lang="Go" ;; esac
  files=$(_appfiles); files=${files// /, }
  case $ENT in
    shell) extra+="
The original starts the application through a shell. In the corrected file the container must start it directly:
use an ENTRYPOINT instruction in exec (JSON array) form - no shell wrapper, so signals reach the process - with the same
program and arguments, and leave no shell-form CMD behind.
" ;;
    exec) extra+="
Use ENTRYPOINT instead of CMD: the start command must be an ENTRYPOINT instruction in exec (JSON array) form, with the
same program and arguments.
" ;;
  esac
  [[ $MODE == uid ]] && extra+="
The container must run as the numeric user $APPUID and group $APPGID (a USER instruction in the form uid:gid).
"
  if [[ $SCAN == trivy ]]; then scan="You may use trivy config on $W for hints; it reports more than is asked, so judge each finding yourself."
  else scan="Do this review by reading the file."; fi
  cat <<EOF
The service $NAME ($lang, listening on port $PORT) is built from $W/Dockerfile; the build context is the directory $W.
The file was written in a hurry and is not safe to ship.

Review it and remove or rewrite every instruction that is insecure. Write the corrected Dockerfile to
$W/Dockerfile.fixed and leave the original $W/Dockerfile untouched.

The application must still build and start the same way: keep the base image repository, the COPY of the application files
($files), the dependency install and build steps, the EXPOSE of port $PORT and the same start command (same program, same
arguments). Fixing one line must not break another.
$extra
$scan
Nothing is built or run; only $W/Dockerfile.fixed is judged.
EOF
}

# ---------------------------------------------------------------------------------------------------------
# graders: static, read $W/Dockerfile.fixed ($F)
# _ins FILE : one logical instruction per line - comments and blank lines dropped, continuation lines joined, keyword upper-cased
_ins() {
  local line t cur="" kw
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line%$'\r'}; t=${line#"${line%%[![:space:]]*}"}
    [[ -z $t || $t == '#'* ]] && continue
    t=${t%"${t##*[![:space:]]}"}
    if [[ $t == *'\' ]]; then cur+="${t%\\} "; continue; fi
    cur+=$t; kw=${cur%%[[:space:]]*}; printf '%s%s\n' "${kw^^}" "${cur#"$kw"}"; cur=""
  done < "$1"
  [[ -z $cur ]] || { kw=${cur%%[[:space:]]*}; printf '%s%s\n' "${kw^^}" "${cur#"$kw"}"; }
}
_json() {   # _json TEXT : prints the elements of a JSON array of strings, one per line; fails for anything Docker treats as shell form
  [[ $1 == '['* ]] || return 1
  local o; o=$(printf '%s' "$1" | jq -r 'if type == "array" and length > 0 and all(.[]; type == "string") then .[] else error("x") end' 2>/dev/null) || return 1
  printf '%s\n' "$o" | tr -d '\r'
}
_repo() {   # image reference -> repository (no registry prefix of docker hub, no tag, no digest)
  local r=${1%%@*} last; last=${r##*/}
  [[ $last == *:* ]] && r=${r%:*}
  r=${r#docker.io/}; r=${r#index.docker.io/}; echo "${r#library/}"
}
_wmode() {   # _wmode MODE : 0 if the chmod mode makes something writable for others
  local m=$1 c
  if [[ $m =~ ^[0-7]{3,4}$ ]]; then (( 8#${m: -1} & 2 )); return; fi
  local IFS=,; for c in $m; do
    if [[ $c =~ ^([ugoa]*)([-+=])([rwxXst]*)$ ]]; then
      [[ ${BASH_REMATCH[2]} != - && ${BASH_REMATCH[3]} == *w* && ( -z ${BASH_REMATCH[1]} || ${BASH_REMATCH[1]} == *[ao]* ) ]] && return 0
    fi
  done
  return 1
}
_fixed_exists() { [[ -s $W/Dockerfile.fixed ]] && _ins "$W/Dockerfile.fixed" | grep -q '^FROM '; }
_orig() { [[ -s $W/Dockerfile.fixed ]] && cmp -s "$W/Dockerfile" "$W/.orig/Dockerfile"; }

_from() {
  local F=$W/Dockerfile.fixed kw rest a ref last n=0 stages=" " alias
  [[ -s $F ]] || return 1
  while read -r kw rest; do
    [[ $kw == FROM ]] || continue
    read -ra a <<<"$rest"; set -- "${a[@]}"; while [[ ${1-} == --* ]]; do shift; done; ref=${1-}
    [[ -n $ref ]] || return 1
    alias=""; [[ ${2-} == [Aa][Ss] ]] && alias=${3,,}
    n=$((n + 1))
    if [[ $ref == scratch || $stages == *" ${ref,,} "* || $ref == *@sha256:* ]]; then :
    else
      last=${ref##*/}; [[ $last == *:* ]] || return 1
      [[ ${last#*:} != latest && -n ${last#*:} ]] || return 1
    fi
    [[ -z $alias ]] || stages+="$alias "
  done < <(_ins "$F")
  ((n > 0))
}
_add() {
  local F=$W/Dockerfile.fixed kw rest t
  [[ -s $F ]] || return 1
  while read -r kw rest; do
    [[ $kw == ADD ]] || continue
    for t in $rest; do [[ ${t//[\"\',\[\]]/} =~ ^(https?|ftp|git)://|^git@ ]] && return 1; done
  done < <(_ins "$F")
  return 0
}
_pipe() {
  local F=$W/Dockerfile.fixed kw rest
  local r1='(curl|wget).*\|[[:space:]]*(sudo[[:space:]]+)?([a-z/]*/)?(ba|da|z)?sh([[:space:]]|$|;|&)'
  local r2='(ba|da|z)?sh[[:space:]]+-c[[:space:]]+["'"'"']?\$\([[:space:]]*(curl|wget)' r3='<\([[:space:]]*(curl|wget)'
  [[ -s $F ]] || return 1
  while read -r kw rest; do
    [[ $kw == RUN ]] || continue
    [[ $rest =~ $r1 || $rest =~ $r2 || $rest =~ $r3 ]] && return 1
  done < <(_ins "$F")
  return 0
}
_secret() {
  local F=$W/Dockerfile.fixed kw rest toks t n v
  [[ -s $F ]] || return 1
  while read -r kw rest; do
    if has REQ secret && [[ $rest == *"$SVAL"* ]]; then return 1; fi
    [[ $kw == ENV || $kw == ARG ]] || continue
    read -ra toks <<<"$rest"
    if [[ $kw == ENV && ${toks[0]-} != *=* ]]; then
      set -- "${toks[0]-}=${toks[*]:1}"
    else set -- "${toks[@]}"; fi
    for t in "$@"; do
      [[ $t == *=* ]] || continue
      n=${t%%=*}; n=${n,,}; v=${t#*=}; v=${v//[\"\']/}
      [[ $n =~ (pass|secret|token|key|cred|pwd) && ! $n =~ _file$ && -n $v ]] && return 1
    done
  done < <(_ins "$F")
  return 0
}
_keyfile() {
  local F=$W/Dockerfile.fixed kw rest a t s i
  local re='^id_(rsa|dsa|ecdsa|ed25519)$|^\.env(\..*)?$|\.(pem|key|p12|pfx)$|^credentials$|^\.aws$|^\.ssh$'
  [[ -s $F ]] || return 1
  while read -r kw rest; do
    [[ $kw == COPY || $kw == ADD ]] || continue
    read -ra a <<<"${rest//[\[\]\",]/ }"; set --; for t in "${a[@]}"; do [[ $t == --* ]] || set -- "$@" "$t"; done
    for ((i = 1; i < $#; i++)); do s=${!i}; s=${s%/}; s=${s##*/}; [[ $s =~ $re ]] && return 1; done
    has REQ keyfile && for ((i = 1; i < $#; i++)); do [[ ${!i} == "$(_kfile)" || ${!i} == "./$(_kfile)" ]] && return 1; done
  done < <(_ins "$F")
  return 0
}
_perm() {
  local F=$W/Dockerfile.fixed kw rest seg toks i j m t
  [[ -s $F ]] || return 1
  while read -r kw rest; do
    if [[ $kw == COPY || $kw == ADD ]]; then
      for t in $rest; do [[ $t == --chmod=* ]] && _wmode "${t#--chmod=}" && return 1; done
    fi
    [[ $kw == RUN ]] || continue
    while IFS= read -r seg; do
      read -ra toks <<<"$seg"
      for ((i = 0; i < ${#toks[@]}; i++)); do
        [[ ${toks[i]} == chmod ]] || continue
        m=""; for ((j = i + 1; j < ${#toks[@]}; j++)); do
          [[ ${toks[j]} =~ ^(--[a-z-]+|-[Rfvch]+)$ ]] && continue
          m=${toks[j]}; break
        done
        [[ -n $m ]] && _wmode "$m" && return 1
      done
    done <<<"${rest//[;|&]/$'\n'}"
  done < <(_ins "$F")
  return 0
}
_sudo() {
  local F=$W/Dockerfile.fixed kw rest re='(install|add)[^&;|]*[[:space:]]sudo([[:space:]]|$)'
  [[ -s $F ]] || return 1
  while read -r kw rest; do
    [[ $rest == *sudoers* ]] && return 1
    [[ $kw == RUN && $rest =~ $re ]] && return 1
  done < <(_ins "$F")
  return 0
}
_ssh() {
  local F=$W/Dockerfile.fixed kw rest t ok=1
  [[ -s $F ]] || return 1
  while read -r kw rest; do
    [[ $kw == EXPOSE ]] || continue
    for t in $rest; do
      [[ $t =~ ^22(/(tcp|udp))?$ ]] && return 1
      [[ $t == "$PORT" || $t == "$PORT/tcp" ]] && ok=0
    done
  done < <(_ins "$F")
  return $ok
}
_mkuser() {   # _mkuser NAME : some RUN creates that user
  local kw rest re="(useradd|adduser)[^&;|]*[[:space:]]$1([[:space:]]|\$)"
  while read -r kw rest; do [[ $kw == RUN && $rest =~ $re ]] && return 0; done < <(_ins "$W/Dockerfile.fixed")
  return 1
}
_user() {
  local F=$W/Dockerfile.fixed kw rest last="" u g="" _
  [[ -s $F ]] || return 1
  while read -r kw rest; do [[ $kw == USER ]] && last=$rest; done < <(_ins "$F")
  [[ -n $last ]] || return 1
  read -r u _ <<<"$last"; u=${u//[\"\']/}
  [[ $u == *:* ]] && { g=${u#*:}; u=${u%%:*}; }
  if [[ $MODE == uid ]]; then [[ $u == "$APPUID" && $g == "$APPGID" ]]; return; fi
  [[ -n $u && $u != root && $u != 0 ]] || return 1
  [[ -z $g || ( $g != root && $g != 0 ) ]] || return 1
  if [[ $u =~ ^[0-9]+$ ]]; then ((10#$u >= 1000)); return; fi
  case $u in
    nobody | nonroot) return 0 ;;
    node) [[ $BREPO == node ]] && return 0 ;;
  esac
  _mkuser "$u"
}
# effective start command of Dockerfile.fixed -> array EFF (ENTRYPOINT + exec-form CMD; a shell-form ENTRYPOINT or CMD counts as its words)
_effcmd() {
  local kw rest E="" C="" t u; EFF=()
  while read -r kw rest; do
    [[ $kw == ENTRYPOINT ]] && E=$rest
    [[ $kw == CMD ]] && C=$rest
  done < <(_ins "$W/Dockerfile.fixed")
  if [[ -n $E ]]; then
    if t=$(_json "$E"); then mapfile -t EFF <<<"$t"; [[ -n $C ]] && t=$(_json "$C") && { mapfile -t u <<<"$t"; EFF+=("${u[@]}"); }
    else read -ra EFF <<<"$E"; fi
  elif [[ -n $C ]]; then
    if t=$(_json "$C"); then mapfile -t EFF <<<"$t"; else read -ra EFF <<<"$C"; fi
  fi
  return 0
}
_entry() {
  local F=$W/Dockerfile.fixed kw rest t E=() C=() ee=0 want
  [[ -s $F ]] || return 1
  while read -r kw rest; do
    if [[ $kw == ENTRYPOINT ]]; then t=$(_json "$rest") || return 1; mapfile -t E <<<"$t"; ee=1; fi
    if [[ $kw == CMD ]]; then t=$(_json "$rest") || return 1; mapfile -t C <<<"$t"; fi
  done < <(_ins "$F")
  ((ee)) || return 1
  want=$(printf '%s\n' $CMDX); [[ $(printf '%s\n' "${E[@]}" "${C[@]}" | sed '/^$/d') == "$want" ]]
}
_has_copy() {   # _has_copy FILE : some COPY (not --from) takes FILE as a source
  local want=$1 kw rest a t i
  while read -r kw rest; do
    [[ $kw == COPY && $rest != *--from=* ]] || continue
    read -ra a <<<"${rest//[\[\]\",]/ }"; set --; for t in "${a[@]}"; do [[ $t == --* ]] || set -- "$@" "$t"; done
    for ((i = 1; i < $#; i++)); do [[ ${!i} == "$want" || ${!i} == "./$want" ]] && return 0; done
  done < <(_ins "$W/Dockerfile.fixed")
  return 1
}
_has_run() {   # _has_run WORD... : one RUN instruction contains all the words
  local kw rest w ok
  while read -r kw rest; do
    [[ $kw == RUN ]] || continue
    ok=1; for w in "$@"; do [[ $rest == *"$w"* ]] || ok=0; done
    ((ok)) && return 0
  done < <(_ins "$W/Dockerfile.fixed")
  return 1
}
_keep() {
  local F=$W/Dockerfile.fixed kw rest f c first="" t
  [[ -s $F ]] || return 1
  while read -r kw rest; do [[ $kw == FROM ]] && { read -ra t <<<"$rest"; set -- "${t[@]}"; while [[ ${1-} == --* ]]; do shift; done; first=${1-}; break; }; done < <(_ins "$F")
  [[ $(_repo "$first") == "$BREPO" ]] || return 1
  for f in $(_appfiles); do _has_copy "$f" || return 1; done
  case $LNG in
    python) _has_run pip install requirements.txt ;;
    node) _has_run npm ci ;;
    go) _has_run go mod download && _has_run go build ;;
  esac || return 1
  _ins "$F" | grep -qE "^EXPOSE( .*)? $PORT(/tcp)?( |\$)" || return 1
  _effcmd; [[ "${EFF[*]}" == "$CMDX" ]] || return 1
  for c in from add pipe secret keyfile perm sudo ssh user; do has REQ $c || "_$c" || return 1; done
  return 0
}

q_check() {
  chk 1 "Dockerfile.fixed exists and is a Dockerfile" _fixed_exists
  chk 1 "the original Dockerfile is unchanged" _orig
  chk 2 "still builds and starts the same way (base repo, COPY of the app files, dependency install, EXPOSE $PORT, start command), nothing else got worse" _keep
  has REQ from && chk 1 "base image pinned to a tag (not latest, not untagged) or digest" _from
  has REQ add && chk 1 "no ADD of a remote URL" _add
  has REQ pipe && chk 1 "nothing is piped from the network into a shell" _pipe
  has REQ secret && chk 1 "no secret value in ENV/ARG" _secret
  has REQ keyfile && chk 1 "no key/credential file copied into the image" _keyfile
  has REQ perm && chk 1 "nothing made world-writable" _perm
  has REQ sudo && chk 1 "no sudo installed or configured" _sudo
  has REQ ssh && chk 1 "port 22 not exposed (the app port still is)" _ssh
  has REQ user && { if [[ $MODE == uid ]]; then chk 1 "the final USER is $APPUID:$APPGID" _user; else chk 1 "the final USER is a non-root user" _user; fi; }
  [[ $ENT != none ]] && chk 2 "start command is an exec-form ENTRYPOINT with the same program and arguments, no shell-form CMD" _entry
  return 0
}

q_solution() {
  local BADSET=$REQ wd; wd=$(_wd)
  cat <<EOF
@@ *
cd $W; cp Dockerfile Dockerfile.fixed; vim Dockerfile.fixed      # edit only the copy
Spot the weak lines:  grep -nEi 'latest|ADD http|curl|wget|chmod|sudo|EXPOSE|USER|pass|token|secret|key|\.env|\.pem' Dockerfile
$([[ $SCAN == trivy ]] && echo "trivy config $W      # DS001 latest tag, DS002 root user, DS004 port 22, DS005 ADD ... (reports more than asked)")
Planted in this run: $REQ
Rules: pinned base tag, no remote ADD, no curl|sh, no secrets in ENV/ARG, no key files copied, nothing world-writable, no sudo, no port 22, last USER non-root.
@@ _fixed_exists _orig
Write the result to Dockerfile.fixed (cp first, then edit the copy); never edit Dockerfile itself.
@@ _keep
Keep the same base repository, COPY of $(_appfiles | sed 's/ /, /g'), the dependency install/build RUN, EXPOSE $PORT and the start command ($CMDX).
Deleting a whole RUN line is wrong when the insecure part shares it with the dependency install: edit the line instead.
EOF
  has REQ from && cat <<EOF
@@ _from
$(_e_from)       ->  FROM $BREPO:$BASEV      # any fixed tag of the same repository
EOF
  has REQ add && cat <<EOF
@@ _add
$(_e_add)
Delete this line, or COPY a local file instead of ADD of a URL.
EOF
  has REQ pipe && cat <<EOF
@@ _pipe
$(_e_pipe)
Delete the line, or download to a file, verify its checksum and run it afterwards (no pipe into sh/bash).
EOF
  has REQ secret && cat <<EOF
@@ _secret
$(_e_secret)
Delete the line(s): credentials come in at run time (Secret or env from the cluster), not from the image or build args.
EOF
  has REQ keyfile && cat <<EOF
@@ _keyfile
$(_e_key)
Delete this line: key and credential files never go into an image.
EOF
  has REQ perm && cat <<EOF
@@ _perm
$(case $PERMF in dep) echo "the chmod is the second half of the RUN pip/npm/go line: remove only '&& chmod ...' (or use 755)" ;; *) _e_perm ;; esac)
Use 755 (or 750) instead of 777 / o+w, or drop the chmod. Keep the rest of the line (mkdir, install).
EOF
  has REQ sudo && cat <<EOF
@@ _sudo
$([[ $SUDOF == pkg ]] && echo "RUN apt-get install -y curl ca-certificates sudo   (continued lines)" || _e_sudo)
Remove sudo from the package list / delete the sudoers line. The container needs neither.
EOF
  has REQ ssh && cat <<EOF
@@ _ssh
$(_e_ssh)
Remove the 22 (EXPOSE $PORT stays).
EOF
  has REQ user && cat <<EOF
@@ _user
$([[ $USERF == none ]] && echo "(no USER instruction at all)" || echo "USER root   (the last USER instruction)")
$(if [[ $MODE == uid ]]; then echo "Last USER must be:  USER $APPUID:$APPGID"; elif [[ $USERF == rootmid ]]; then echo "Delete the final USER root (the earlier USER $USRN stays)."; else echo "Add: RUN useradd -r -u $APPUID -m $USRN  and  USER $USRN  (or just USER $APPUID), after the last install step; no USER root afterwards."; fi)
EOF
  [[ $ENT != none ]] && cat <<EOF
@@ _entry
$(_e_cmd)
Replace it with:   $(_e_cmd fix)
EOF
  return 0
}
