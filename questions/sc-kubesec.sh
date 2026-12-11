# shellcheck shell=bash
TITLE="Static analysis: scan manifests with kubesec and harden them to a target score"
DOMAIN=SC
TOOLS=(kubesec)
TOPICS=(static-analysis kubesec securitycontext)
POINTS=9
PARAMS=(TAG SC TK NPOD NDEP NTHI IPOD IDEP ITHI PLP PLD PLT ALLF FIX FX FY FZ REQ N)
HILITE=(score.txt critical.txt)
STUDY=("kubesec: security risk analysis for Kubernetes resources|https://kubesec.io/" "Pod Security Standards|https://kubernetes.io/docs/concepts/security/pod-security-standards/" "Configure a Security Context|https://kubernetes.io/docs/tasks/configure-pod-container/security-context/" "Resource limits|https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/")

q_available() { command -v kubesec >/dev/null; }

# SC   = which files are handed in: pd (pod + deployment), all (+ statefulset/daemonset TK), hold (all three, but the third must stay untouched)
# PLx  = weaknesses planted per file (pod, deployment, third):
#   one critical base  priv sysadm sock   + 1-2 of  hnet hpid ape   + 4-5 of  caps nonroot uid rofs lim sa
#   (priv privileged, sysadm CAP SYS_ADMIN, sock docker.sock hostPath, hnet/hpid host namespaces, ape allowPrivilegeEscalation true,
#    caps no drop ALL, nonroot/uid/rofs runAsNonRoot/runAsUser/readOnlyRootFilesystem missing, lim no requests+limits, sa no serviceAccountName)
# REQ  = 2-3 of: score (FX reaches N)  orig (original score of FY into score.txt)  ids (original critical ids of FZ into critical.txt)
# N    = target score of FX: base (what the file scores once its criticals are gone) + 2 ... max-1, so criticals alone never reach it
q_params() {
  hex TAG 4; pick SC pd all hold; pick TK statefulset daemonset
  pick NPOD probe agent debugger; pick NDEP web api gateway; pick NTHI collector logger exporter
  pick IPOD busybox:1.36 alpine:3.19; pick IDEP nginx:1.25-alpine httpd:2.4-alpine; pick ITHI redis:7.2-alpine memcached:1.6-alpine
  _plan PLP; _plan PLD; _plan PLT
  ALLF="pod.yaml deployment.yaml $TK.yaml"; FIX=$ALLF
  case $SC in pd) ALLF="pod.yaml deployment.yaml"; FIX=$ALLF ;; hold) FIX="pod.yaml deployment.yaml" ;; esac
  pickset REQ $((2 + RANDOM % 2)) score orig ids
  pick FX $FIX; pick FY $ALLF; pick FZ $ALLF
  local weak=0 c lo hi
  for c in $(_f_plan "$FX"); do weak=$((weak + $(_pts "$c"))); done
  lo=$((12 - weak + 2)); hi=10; ((lo < 6)) && lo=6; ((lo > hi)) && lo=$hi
  rint N "$lo" "$hi"
}
_plan() {   # _plan VAR
  local x y z
  pickset x 1 priv sysadm sock; pickset y $((1 + RANDOM % 2)) hnet hpid ape; pickset z $((4 + RANDOM % 2)) caps nonroot uid rofs lim sa
  printf -v "$1" '%s' "$x $y $z"
}
# points kubesec awards for the advice behind each weakness (the sum over all six is 12)
_pts() { case $1 in caps) echo 2 ;; nonroot|uid|rofs) echo 1 ;; lim) echo 4 ;; sa) echo 3 ;; *) echo 0 ;; esac; }

_f_kind() { case $1 in pod.yaml) echo Pod ;; deployment.yaml) echo Deployment ;; statefulset.yaml) echo StatefulSet ;; *) echo DaemonSet ;; esac; }
_f_name() { case $1 in pod.yaml) echo "$NPOD" ;; deployment.yaml) echo "$NDEP" ;; *) echo "$NTHI" ;; esac; }
_f_img()  { case $1 in pod.yaml) echo "$IPOD" ;; deployment.yaml) echo "$IDEP" ;; *) echo "$ITHI" ;; esac; }
_f_plan() { case $1 in pod.yaml) echo "$PLP" ;; deployment.yaml) echo "$PLD" ;; *) echo "$PLT" ;; esac; }

# ---- manifest generator ----
_w() { [[ " $_PL " == *" $1 "* ]]; }   # is the weakness planted in the file being generated?
_body() {   # _body NAME IMAGE INDENT  : the pod spec
  local n=$1 i=$2 p=$3
  _w hnet && echo "${p}hostNetwork: true" || :
  _w hpid && echo "${p}hostPID: true" || :
  _w sa || echo "${p}serviceAccountName: $n-sa"
  echo "${p}containers:"; echo "${p}- name: app"; echo "${p}  image: $i"; echo "${p}  securityContext:"
  _w priv && echo "${p}    privileged: true" || :
  if _w ape; then echo "${p}    allowPrivilegeEscalation: true"; else echo "${p}    allowPrivilegeEscalation: false"; fi
  if _w sysadm; then
    if _w caps; then echo "${p}    capabilities: {add: [SYS_ADMIN]}"; else echo "${p}    capabilities: {add: [SYS_ADMIN], drop: [ALL]}"; fi
  elif ! _w caps; then echo "${p}    capabilities: {drop: [ALL]}"; fi
  _w nonroot || echo "${p}    runAsNonRoot: true"
  if _w uid; then echo "${p}    runAsUser: 1000"; else echo "${p}    runAsUser: 10001"; fi
  if _w rofs; then echo "${p}    readOnlyRootFilesystem: false"; else echo "${p}    readOnlyRootFilesystem: true"; fi
  if ! _w lim; then echo "${p}  resources:"; echo "${p}    requests: {cpu: 100m, memory: 64Mi}"; echo "${p}    limits: {cpu: 500m, memory: 128Mi}"; fi
  if _w sock; then
    echo "${p}  volumeMounts:"; echo "${p}  - {name: sock, mountPath: /var/run/docker.sock}"
    echo "${p}volumes:"; echo "${p}- name: sock"; echo "${p}  hostPath: {path: /var/run/docker.sock}"
  fi
  return 0
}
_gen() {   # _gen FILE : the manifest of FILE with the weaknesses of its plan
  local f=$1 kind n i; kind=$(_f_kind "$f"); n=$(_f_name "$f"); i=$(_f_img "$f"); _PL=$(_f_plan "$f")
  if [[ $kind == Pod ]]; then
    printf 'apiVersion: v1\nkind: Pod\nmetadata:\n  name: %s\n  labels: {app: %s}\nspec:\n' "$n" "$n"; _body "$n" "$i" "  "
  else
    local api=apps/v1 extra="  replicas: 1"
    [[ $kind == StatefulSet ]] && extra="  serviceName: $n
  replicas: 1"
    [[ $kind == DaemonSet ]] && extra=""
    printf 'apiVersion: %s\nkind: %s\nmetadata:\n  name: %s\n  labels: {app: %s}\nspec:\n' "$api" "$kind" "$n" "$n"
    [[ -n $extra ]] && echo "$extra"
    printf '  selector:\n    matchLabels: {app: %s}\n  template:\n    metadata:\n      labels: {app: %s}\n    spec:\n' "$n" "$n"
    _body "$n" "$i" "      "
  fi
}

q_setup() {
  mkdir -p "$W/.truth" "$W/.orig"; local f
  for f in $ALLF; do _gen "$f" > "$W/$f"; cp "$W/$f" "$W/.orig/$f"; done
  # truth about the ORIGINAL files comes from the kubesec the student will use (rule sets and points differ between versions)
  # max = what the file can score at best: every positive rule, except those that need annotations/PVCs that this question never asks for
  for f in $ALLF; do
    kubesec scan "$W/$f" 2>/dev/null | jq -c '.[0] | {score: .score, crit: ([.scoring.critical[]?.id] | sort), max: ([(.scoring.passed[]?, .scoring.advise[]?) | select(.points > 0) | select(((.id // "") + (.selector // "")) | test("seccomp|apparmor|selinux|volumeclaim"; "i") | not) | .points] | add // 0)}' > "$W/.truth/$f.json" 2>/dev/null || rm -f "$W/.truth/$f.json"
  done
  return 0
}

_and() { local a=("$@") o="" i; for ((i = 0; i < ${#a[@]}; i++)); do o+=${a[i]}; ((i < ${#a[@]} - 2)) && o+=", "; ((i == ${#a[@]} - 2)) && o+=" and "; done; echo "$o"; }
q_task() {
  local n=1 intro
  case $SC in
    pd)   intro="The two manifests $(_and $ALLF) in $W were handed in for a security review." ;;
    all)  intro="The three manifests $(_and $ALLF) in $W were handed in for a security review." ;;
    hold) intro="The three manifests $(_and $ALLF) in $W were handed in for a security review. $TK.yaml belongs to another team: you may read and scan it, but it must stay byte-for-byte unchanged." ;;
  esac
  cat <<EOF
$intro
Scan them with kubesec (kubesec scan FILE; nothing is applied to a cluster) and edit the manifests in place.
Afterwards:

  1. kubesec reports no critical finding for $(_and $FIX).
EOF
  has REQ score && { n=$((n + 1)); echo "  $n. $FX reaches a kubesec score of at least $N."; }
  has REQ orig && { n=$((n + 1)); echo "  $n. $W/score.txt contains the score kubesec gave $FY as it was handed in (the number only)."; }
  has REQ ids && { n=$((n + 1)); echo "  $n. $W/critical.txt contains the ids of the critical findings kubesec reported for $FZ as it was handed in,"; echo "     sorted, one per line."; }
  cat <<EOF

Every workload keeps its kind, name and container image: removing a workload or swapping its image is
not a fix. Anything about the files as they were handed in has to be read before you start editing.
EOF
}

# ---- kubesec access, with a static fallback if its output is missing or has a different shape ----
_kjson() { kubesec scan "$W/$1" 2>/dev/null; }
_usable() { jq -e '.[0] | (.score | type) == "number" and (.scoring | type) == "object" and (.scoring | length) > 0' <<< "$1" >/dev/null 2>&1; }
_st_body() { grep -v '^[[:space:]]*#' "$W/$1"; }
_st_nocrit() { ! _st_body "$1" | grep -Eq 'privileged: *"?true|SYS_ADMIN|docker\.sock|hostNetwork: *"?true|hostPID: *"?true|hostIPC: *"?true|allowPrivilegeEscalation: *"?true'; }
_st_score() {   # rough re-implementation of the scoring table, only used when kubesec itself cannot answer
  local t s=0 r; t=$(_st_body "$1")
  _g() { grep -Eq "$1" <<< "$t"; }
  _g 'privileged: *"?true' && s=$((s - 30)); _g 'SYS_ADMIN' && s=$((s - 30)); _g 'docker\.sock' && s=$((s - 30))
  _g 'hostNetwork: *"?true' && s=$((s - 9)); _g 'hostPID: *"?true' && s=$((s - 9)); _g 'allowPrivilegeEscalation: *"?true' && s=$((s - 7))
  _g 'readOnlyRootFilesystem: *"?true' && s=$((s + 1)); _g 'runAsNonRoot: *"?true' && s=$((s + 1)); _g 'runAsUser: *[0-9]{5,}' && s=$((s + 1))
  _g 'drop:' && s=$((s + 1)); { _g 'drop:' && _g '\bALL\b'; } && s=$((s + 1)); _g 'serviceAccountName: *[a-z]' && s=$((s + 3))
  r=$(awk '/limits:/{f="l"} /requests:/{f="r"} /cpu:/{c[f]=1} /memory:/{m[f]=1} END{print c["l"]+m["l"]+c["r"]+m["r"]}' <<< "$t")
  echo $((s + r))
}
_need() {   # the target score, never above what kubesec says the file can reach at all
  local n=$N m; m=$(jq -r '.max' 2>/dev/null < "$W/.truth/$FX.json")
  [[ $m =~ ^[0-9]+$ ]] && ((m > 0 && m < n)) && n=$m
  echo "$n"
}

_nocrit() {
  local j; j=$(_kjson "$1")
  jq -e '.[0].valid == false' <<< "$j" >/dev/null 2>&1 && return 1       # kubesec cannot parse the file
  if _usable "$j"; then jq -e '(.[0].scoring.critical // []) | length == 0' <<< "$j"
  else _st_nocrit "$1" && grep -q '^kind:' "$W/$1"; fi
}
_score_ge() {
  local j s need; j=$(_kjson "$1"); need=$(_need)
  jq -e '.[0].valid == false' <<< "$j" >/dev/null 2>&1 && return 1
  if _usable "$j"; then s=$(jq -r '.[0].score | floor' <<< "$j"); else s=$(_st_score "$1"); fi
  [[ $s =~ ^-?[0-9]+$ ]] && ((s >= need))
}
_orig() {
  local want; want=$(jq -r '.score' 2>/dev/null < "$W/.truth/$FY.json")
  [[ $want =~ ^-?[0-9]+$ ]] && [[ $(tr -d '[:space:]' < "$W/score.txt" 2>/dev/null) == "$want" ]]
}
_ids() {
  local exp got; exp=$(jq -r '.crit[]' 2>/dev/null < "$W/.truth/$FZ.json" | tr -d '\r' | LC_ALL=C sort -u)
  [[ -n $exp ]] || return 1
  got=$(tr -d '\r' < "$W/critical.txt" 2>/dev/null | sed 's/^[[:space:]]*//; s/[[:space:]]*$//; /^$/d')
  [[ $(LC_ALL=C sort -u <<< "$got") == "$exp" ]] && [[ $got == "$exp" || $got == "$(sort <<< "$exp")" ]]   # exactly these ids, no duplicates, sorted
}
_keep() {
  local f=$1 k n i j; k=$(_f_kind "$f"); n=$(_f_name "$f"); i=$(_f_img "$f")
  grep -Eq "^kind: *$k *$" "$W/$f" && grep -Eq "^ *name: *$n *$|name: *$n[,} ]" "$W/$f" && grep -Eq "image: *$i *$" "$W/$f" || return 1
  j=$(_kjson "$f")
  if jq -e '.[0].object | type == "string"' <<< "$j" >/dev/null 2>&1; then jq -e --arg o "$k/$n." '.[0].valid == true and (.[0].object | startswith($o))' <<< "$j"; fi
}
_keep_all() { local f; for f in $ALLF; do _keep "$f" || return 1; done; }
_hold() { cmp -s "$W/$TK.yaml" "$W/.orig/$TK.yaml"; }

q_check() {
  local f
  for f in $FIX; do chk 2 "$f: kubesec reports no critical finding" _nocrit "$f"; done
  has REQ score && chk 3 "$FX reaches a kubesec score of at least $N" _score_ge "$FX"
  has REQ orig && chk 2 "score.txt holds the score of $FY as handed in" _orig
  has REQ ids && chk 2 "critical.txt holds the critical ids of $FZ as handed in, sorted" _ids
  chk 1 "every workload keeps its kind, name and image" _keep_all
  [[ $SC == hold ]] && chk 1 "$TK.yaml is unchanged" _hold
  return 0
}

_fix_txt() {
  case $1 in
    priv) echo "delete 'privileged: true' (or set false)" ;;
    sysadm) echo "capabilities: remove SYS_ADMIN from add" ;;
    sock) echo "remove the docker.sock hostPath volume AND its volumeMount" ;;
    hnet) echo "delete 'hostNetwork: true'" ;; hpid) echo "delete 'hostPID: true'" ;;
    ape) echo "allowPrivilegeEscalation: false" ;;
    caps) echo "capabilities: {drop: [ALL]}                 # +2 (drop, drop ALL)" ;;
    nonroot) echo "runAsNonRoot: true                           # +1" ;;
    uid) echo "runAsUser: 10001                             # +1 (needs > 10000)" ;;
    rofs) echo "readOnlyRootFilesystem: true                  # +1" ;;
    lim) echo "resources: requests and limits, cpu AND memory # +4" ;;
    sa) echo "serviceAccountName: <anything>                # +3" ;;
  esac
}
q_solution() {
  local f c t s ids
  cat <<EOF
@@ *
kubesec scan FILE | jq '.[0].scoring'        # critical[] = what must go (negative points), advise[] = what each extra fix earns
# this run: scope $SC, asked: $REQ$(has REQ score && echo ", target $FX >= $N")
EOF
  if has REQ orig || has REQ ids; then
    echo "@@ _orig _ids"
    echo "# read these BEFORE the first edit (the files change under you)"
    if has REQ orig; then
      s=$(jq -r '.score' 2>/dev/null < "$W/.truth/$FY.json")
      echo "kubesec scan $FY | jq '.[0].score' > $W/score.txt        # this run: ${s:-?}"
    fi
    if has REQ ids; then
      ids=$(jq -r '.crit | join(" ")' 2>/dev/null < "$W/.truth/$FZ.json")
      echo "kubesec scan $FZ | jq -r '.[0].scoring.critical[].id' | sort > $W/critical.txt        # this run: ${ids:-?}"
    fi
  fi
  echo "@@ _nocrit"
  echo "# the criticals have negative points; remove them in the pod spec / securityContext of each file:"
  for f in $FIX; do
    echo "vim $f"
    for c in $(_f_plan "$f"); do [[ $(_pts "$c") == 0 ]] && echo "  $(_fix_txt "$c")"; done
  done
  if has REQ score; then
    echo "@@ _score_ge"
    echo "# $FX needs $N: after the criticals only the advise items can add points"
    echo "kubesec scan $FX | jq '.[0].scoring.advise[] | [.id, .points]' -c"
    echo "vim $FX"
    for c in $(_f_plan "$FX"); do [[ $(_pts "$c") != 0 ]] && echo "  $(_fix_txt "$c")"; done
    echo "kubesec scan $FX | jq '.[0].score'"
  fi
  echo "@@ _keep_all"
  echo "# edit the manifests, never delete a workload or change its image (kind, name and image stay)"
  [[ $SC == hold ]] && { echo "@@ _hold"; echo "# $TK.yaml is only scanned (scan = read-only), never opened for writing"; }
  return 0
}
