#!/usr/bin/env bash
# Offline self-test: no cluster needed. Needs bash 4.3+, jq, openssl.
#   tests/selftest.sh
set -u
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
export ROOT=$(cd "$HERE/.." && pwd)
export CKS_TEST=1 CKS_ASSUME_AVAILABLE=1 CKS_FAST=1
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export CKS_HOME=$T/home CKS_WORK=$T/work
mkdir -p "$CKS_WORK"
fails=0
ok()   { printf '  ok    %s\n' "$1"; }
bad()  { printf '  FAIL  %s\n' "$1"; fails=$((fails + 1)); }
t()    { if "$@"; then ok "$DESC"; else bad "$DESC"; fi; }
for c in jq openssl; do command -v $c >/dev/null || { echo "missing $c"; exit 2; }; done

echo "== syntax"
for f in "$ROOT"/bin/cks-exam "$ROOT"/lib/*.sh "$ROOT"/questions/*.sh "$ROOT"/install.sh; do
  bash -n "$f" 2>/dev/null && : || bad "bash -n $f"
done
ok "bash -n on all scripts"

echo "== every question: metadata, params, task and solution render for 20 seeds (set -u)"
qtest() {
  (
    set -u; source "$ROOT/lib/common.sh"; source "$ROOT/questions/$1.sh"
    for v in TITLE DOMAIN POINTS; do [[ -n ${!v:-} ]] || { echo "$1: $v unset"; exit 1; }; done
    [[ ${DOMAIN} =~ ^(CS|CH|SH|MMV|SC|MLR)$ ]] || { echo "$1: bad DOMAIN"; exit 1; }
    ((${#PARAMS[@]} > 0 && ${#STUDY[@]} > 0)) || { echo "$1: PARAMS/STUDY empty"; exit 1; }
    for f in q_params q_setup q_task q_check q_solution; do declare -F $f >/dev/null || { echo "$1: missing $f"; exit 1; }; done
    for seed in $(seq 1 20); do
      RANDOM=$seed; q_params
      W=$CKS_WORK/${TAG:-x}
      for p in "${PARAMS[@]}"; do [[ -n ${!p:-} ]] || { echo "$1 seed $seed: param $p empty"; exit 1; }; done
      a=$(q_task; q_solution) || exit 1
      [[ -n $a ]] || { echo "$1: empty task"; exit 1; }
      RANDOM=$seed; sigA=$(for p in "${PARAMS[@]}"; do echo "${!p}"; done)
      q_params; sigB=$(for p in "${PARAMS[@]}"; do echo "${!p}"; done)
      [[ $sigA == "$sigB" ]] || { echo "$1: params not deterministic per seed"; exit 1; }
    done
    ((${#TOPICS[@]} > 0)) || { echo "$1: TOPICS metadata missing"; exit 1; }
    ((${#TOOLS[@]} > 0)) || { echo "$1: TOOLS metadata missing"; exit 1; }
    # the task text itself must vary in structure (what is asked), not only in names: mask every parameter value and count distinct texts
    declare -A tv=(); alltk=""; for seed in $(seq 1 30); do
      RANDOM=$seed; q_params; W=$CKS_WORK/${TAG:-x}; tk=$(q_task); alltk+=$tk$'\n'
      while read -r v; do [[ -n $v ]] && ((${#v} >= 2)) && tk=${tk//"$v"/§}; done < <(for p in "${PARAMS[@]}"; do echo "${!p}"; done | awk '{print length($0) "\t" $0}' | sort -rn | cut -f2-)
      tv[$tk]=1
    done
    for tl in "${TOOLS[@]}"; do [[ $tl == kubectl ]] && continue; grep -qw -- "$tl" <<< "$alltk" || { echo "$1: the task text must name the tool '$tl' (TOOLS metadata)"; exit 1; }; done
    ((${#tv[@]} >= 3)) || { echo "$1: only ${#tv[@]} structural task variants in 30 seeds (need >= 3: vary WHAT is asked, e.g. with pickset)"; exit 1; }
    # the solution is split into parts, one per check function ("@@ fn1 fn2" lines): the report shows only the parts of missed checks
    allm=""; fnf=$(mktemp); for seed in $(seq 1 12); do
      RANDOM=$seed; q_params; W=$CKS_WORK/${TAG:-x}
      allm+=$(q_solution | grep '^@@ ' | sed 's/^@@ //')$'\n'
      ( set +u; chk() { shift 2; echo "$1" >> "$fnf"; }; wait_for() { :; }; q_check ) >/dev/null 2>&1 || true
    done
    set -f   # the marker "@@ *" must not glob
    [[ -n ${allm//[[:space:]]/} ]] || { echo "$1: q_solution has no '@@ check_function' part markers"; exit 1; }
    for tok in $allm; do [[ $tok == '*' ]] && continue; declare -F "$tok" >/dev/null || { echo "$1: solution marker names unknown function '$tok'"; exit 1; }; done
    for fn in $(sort -u "$fnf"); do [[ " $(echo $allm) " == *" $fn "* ]] || { echo "$1: no solution part covers check function '$fn' (add it to an '@@' marker line)"; exit 1; }; done
    # exam-speed solutions: no long jq/awk/sed/regex filters (length measured from the tool onward, trailing comment ignored)
    for seed in 3 8; do
      RANDOM=$seed; q_params; W=$CKS_WORK/${TAG:-x}
      long=$(q_solution 2>/dev/null | grep -v '^@@ ' | sed 's/  *#.*$//' | awk 'match($0, /(^|[ |])(jq|awk|sed|perl) |grep -[a-zA-Z]*[EP]/) && length($0) - RSTART > 125 { print length($0) - RSTART ": " substr($0, RSTART, 90) "..." }' | head -1)
      [[ -z $long ]] || { echo "$1: solution line too long/complex for an exam ($long) - use grep/cut/sort/uniq or kubectl custom-columns, jq only for short paths"; exit 1; }
    done
    rm -f "$fnf"; set +f
    # randomisation actually varies
    declare -A seen=(); for seed in $(seq 1 20); do RANDOM=$seed; q_params; s=""; for p in "${PARAMS[@]}"; do [[ $p == TAG ]] && continue; s+="${!p}|"; done; seen[$s]=1; done
    ((${#seen[@]} >= 4)) || { echo "$1: only ${#seen[@]} distinct variants in 20 seeds"; exit 1; }
  )
}
n=0
for f in "$ROOT"/questions/*.sh; do
  id=$(basename "$f" .sh); n=$((n + 1))
  [[ -n ${QTEST_IDS:-} && " $QTEST_IDS " != *" $id "* ]] && continue
  out=$(qtest "$id" 2>&1) && ok "$id" || { bad "$id"; echo "$out" | sed 's/^/        /'; }
done
[[ -n ${QTEST_IDS:-} ]] && { echo "(qtest of: $QTEST_IDS)"; exit 0; }
DESC="bank has >= 42 questions ($n)"; t test "$n" -ge 42
[[ -n ${QTEST_ONLY:-} ]] && { echo "(qtest only)"; exit 0; }
for f in "$ROOT"/questions/*.sh; do ( source "$f"; (( ${#STUDY[@]} >= 2 )) && [[ ${STUDY[0]} == *"|https://"* ]] ) || { bad "$(basename "$f"): needs >= 2 STUDY links"; }; done

echo "== selection"
source "$ROOT/bin/cks-exam"
select_questions 1234; A=("${SELECTED[@]}")
select_questions 1234; B=("${SELECTED[@]}")
select_questions 4321; C=("${SELECTED[@]}")
DESC="17 questions picked"; t test ${#A[@]} -eq 17
DESC="no duplicates"; t test "$(printf '%s\n' "${A[@]}" | sort -u | wc -l)" -eq 17
DESC="same seed -> same exam"; t test "${A[*]}" == "${B[*]}"
DESC="different seed -> different exam"; t test "${A[*]}" != "${C[*]}"
declare -A cnt=(); for id in "${A[@]}"; do d=$(qinfo "$id" domain); cnt[$d]=$(( ${cnt[$d]:-0} + 1 )); done
DESC="domain quotas 2/3/3/3/3/3"; t test "${cnt[CS]}${cnt[CH]}${cnt[SH]}${cnt[MMV]}${cnt[SC]}${cnt[MLR]}" == 233333
declare -A union=(); for s in $(seq 1 20); do select_questions $s; for id in "${SELECTED[@]}"; do union[$id]=1; done; done
DESC="the two audit questions never share an exam"; ok_=1; for s in $(seq 1 40); do select_questions $s; c=0; for id in "${SELECTED[@]}"; do [[ $id == mlr-audit-policy* ]] && c=$((c+1)); done; ((c <= 1)) || ok_=0; done; t test $ok_ -eq 1
DESC="30 seeds cover the whole bank (${#union[@]}/$n)"; t test ${#union[@]} -eq "$n"

echo "== grading logic on the questions that run offline"
score() { awk -F'|' '{t+=$1; if ($2=="P") e+=$1} END{print e+0, t+0}' "$RESULT_FILE"; }
offline() { # offline ID  setup_cmd  solve_cmd
  local id=$1 seed=$2
  ( source "$ROOT/lib/common.sh"; source "$ROOT/questions/$id.sh"
    RANDOM=$seed; q_params; W=$CKS_WORK/$TAG; RESULT_FILE=$T/res-$id; STATE=$T/st
    # the Windows/MSYS test volume has no POSIX modes: report 444 as 555 so the mode check can be exercised
    [[ $(uname -o) == Msys ]] && stat() { command stat "$@" | sed "s/^444\$/${MODE:-0555}/; s/^0//"; }
    if [[ $id == sh-apparmor-static || $id == sh-apparmor-fix-attach ]]; then
      kubectl() { local a f=""; while (($#)); do [[ $1 == -f ]] && f=$2; shift; done; "$PYY" "$(cygpath -m "$ROOT/tests/yaml2json.py" 2>/dev/null || echo "$ROOT/tests/yaml2json.py")" < "$f"; }
    fi
    q_setup >/dev/null 2>&1
    : > "$RESULT_FILE"; q_check; read -r e t < <(score)
    ((e < t)) || { echo "$id: untouched state already scores $e/$t"; exit 1; }
    solve_$id
    : > "$RESULT_FILE"; q_check; read -r e t < <(score)
    ((e == t)) || { echo "$id: solved state scores $e/$t"; cat "$RESULT_FILE"; exit 1; }
  )
}
# sh-apparmor-static reads its manifest through kubectl (yaml -> json); offline that needs PyYAML: tests/yaml2json.py stands in
PYY=""; for _p in "${CKS_TEST_PYTHON:-}" python3 python; do [[ -n $_p ]] && "$_p" -c 'import yaml' >/dev/null 2>&1 && { PYY=$_p; break; }; done
solve_sh-apparmor-static() {
  local r rs=(); for r in $REQ; do rs+=("$r"); done
  _prof_text "$PROF" attach_disconnected "${rs[@]}" > "$W/$PROF.profile"
  if [[ $FLV == complain ]]; then _prof_text "$PROF2" attach_disconnected,complain "${rs[@]}" > "$W/$PROF2.profile"
  else _prof_text "$PROF2" attach_disconnected "$(_first)" > "$W/$PROF2.profile"; fi
  _pod_yaml "" > "$W/pod.yaml"
}
solve_sh-apparmor-fix-profile() { _draft "" > "$W/$PROF.profile"; }
solve_sh-apparmor-fix-attach() {
  echo "$PROF" > "$W/profile-name.txt"; has ASK count && echo 3 > "$W/enforce-count.txt"
  has ASK others && printf '%s\n%s\n' "$CPLX" "$DB" | sort > "$W/others.txt"
  _wl_yaml "" > "$W/workload.yaml"
}
solve_cs-verify-binaries() {
  local g=N$GOOD i n; g=${!g}
  for i in 1 2 3 4; do n=N$i; [[ ${!n} != "$g" ]] && rm -f "$W/v1.$KV/${!n}"; done
  mkdir -p "$W/verified"; mv "$W/v1.$KV/$g" "$W/verified/"; chmod "$MODE" "$W/verified/$g"
  has REQ txt && echo "$g" > "$W/genuine.txt"
  has REQ hashtxt && "${ALGO}sum" "$W/verified/$g" | cut -d' ' -f1 > "$W/genuine.hash"
  has REQ olddir && rm -rf "$W/v1.$DV" "$W/v1.$DV.$ALGO"
  return 0
}
solve_mlr-audit-log-analysis() {
  # recompute every asked answer from the log with jq, independently of the generator's parameters
  cd "$W" || return 1; local f=audit.log it   # relative path: native jq.exe cannot read MSYS /tmp paths
  [[ $(wc -l < "$f") -gt 300 ]] || { echo "log too short"; return 1; }
  [[ -z $(grep -c '^$' "$f" | grep -v '^0$') ]] || { echo "blank lines in log"; return 1; }
  : > "$W/answers.txt"
  for it in del c403 busy nspods c404 ips; do
    has REQ "$it" || continue
    case $it in
      del) jq -r 'select(.verb=="delete" and .objectRef.resource=="secrets" and .objectRef.name=="'$SECRET'" and .objectRef.namespace=="'$NS'") | .user.username, .sourceIPs[0], .requestReceivedTimestamp' "$f" ;;
      c403) jq -s '[.[] | select(.user.username=="'$EVE'" and .responseStatus.code==403)] | length' "$f" ;;
      busy) jq -rs 'group_by(.user.username) | map({u: .[0].user.username, n: length}) | sort_by(-.n) | .[0].u' "$f" ;;
      nspods) jq -rs '[.[] | select(.user.username=="'$EVE'" and .verb=="create" and .objectRef.resource=="pods") | .objectRef.namespace] | unique | join(",")' "$f" ;;
      c404) jq -s '[.[] | select(.user.username=="'$EVE'" and .responseStatus.code==404)] | length' "$f" ;;
      ips) jq -s '[.[] | select(.user.username=="'$EVE'") | .sourceIPs[0]] | unique | length' "$f" ;;
    esac | tr -d '\r' >> "$W/answers.txt"
  done
  [[ $(wc -l < "$W/answers.txt") -ge 4 ]] || { echo "jq produced $(wc -l < "$W/answers.txt") answers"; return 1; }
}
solve_mlr-falco-log-analysis() {
  cd "$W" || return 1; local f=falco-alerts.json it
  [[ $(wc -l < "$f") -gt 200 ]] || { echo "log too short"; return 1; }
  : > "$W/answers.txt"
  for it in shell crit wfile simg critns early nw shn; do
    has REQ "$it" || continue
    case $it in
      shell) jq -rs '[.[] | select(.rule=="Terminal shell in container" and .output_fields["k8s.ns.name"]=="'$NS'")] | group_by(.output_fields["k8s.pod.name"]) | sort_by(-length) | .[0][0].output_fields["k8s.pod.name"]' "$f" ;;
      crit) jq -s '[.[] | select(.priority=="Critical")] | length' "$f" ;;
      wfile) jq -r 'select(.rule=="Write below etc" and .output_fields["k8s.pod.name"]=="'$WPOD'") | .output_fields["fd.name"]' "$f" ;;
      simg) jq -r 'select(.output_fields["fd.name"]=="/etc/shadow" and .output_fields["k8s.ns.name"]=="'$NS'") | .output_fields["container.image.repository"]' "$f" ;;
      critns) jq -rs '[.[] | select(.priority=="Critical") | .output_fields["k8s.ns.name"]] | unique | join(",")' "$f" ;;
      early) jq -rs '[.[] | select(.output_fields["k8s.pod.name"]=="'$WPOD'") | .time] | sort | .[0]' "$f" ;;
      nw) jq -s '[.[] | select(.rule=="Write below etc" and .output_fields["k8s.ns.name"]=="'$NS'") | .output_fields["k8s.pod.name"]] | unique | length' "$f" ;;
      shn) jq -s '[.[] | select(.rule=="Terminal shell in container" and .output_fields["k8s.pod.name"]=="'$PODA'")] | length' "$f" ;;
    esac | tr -d '\r' >> "$W/answers.txt"
  done
  [[ $(wc -l < "$W/answers.txt") == 4 ]] || { echo "jq produced $(wc -l < "$W/answers.txt") answers"; cat "$W/answers.txt"; return 1; }
}
solve_sc-static-analysis() {
  local d1 d2; read -r d1 d2 <<< "$DIS"
  { echo "FROM $BASE:$(_pin)"; echo "RUN apt-get update && apt-get install -y curl"; echo "COPY app-$TAG.tar.gz /app/"; echo "COPY . /app"; echo "EXPOSE 8080"; echo "RUN useradd -u 10001 app"; echo "USER 10001"; echo 'CMD ["/app/run.sh"]'; } > "$W/Dockerfile"
  printf '.git\n%s\n%s\n' "$d1" "$d2" > "$W/.dockerignore"
  cat > "$W/deployment.yaml" <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: {name: app-$TAG}
spec:
  replicas: 1
  selector: {matchLabels: {app: app-$TAG}}
  template:
    metadata: {labels: {app: app-$TAG}}
    spec:
      containers:
      - name: app
        image: registry.example.com/app:$VER
        resources: {limits: {cpu: 500m, memory: 256Mi}}
        securityContext: {allowPrivilegeEscalation: false, runAsNonRoot: true, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}
YAML
}
for s in 7 99 2024; do
  for id in cs-verify-binaries mlr-audit-log-analysis mlr-falco-log-analysis sc-static-analysis sh-apparmor-static sh-apparmor-fix-profile sh-apparmor-fix-attach; do
    [[ ( $id == sh-apparmor-static || $id == sh-apparmor-fix-attach ) && -z $PYY ]] && { ok "$id seed $s: skipped (no python with PyYAML; set CKS_TEST_PYTHON)"; continue; }
    out=$(offline "$id" "$s" 2>&1) && ok "$id seed $s: fails untouched, passes solved" || { bad "$id seed $s"; echo "$out" | sed 's/^/        /'; }
  done
done

echo "== full exam flow against a stub kubectl (start -> list -> q -> submit -> reset)"
mkdir -p "$T/bin"; printf '#!/bin/sh\n[ -t 0 ] || cat >/dev/null 2>/dev/null\nexit 0\n' > "$T/bin/kubectl"; chmod +x "$T/bin/kubectl"
unset CKS_ASSUME_AVAILABLE
export PATH=$T/bin:$PATH
EX=$ROOT/bin/cks-exam
out=$("$EX" start --seed 5 2>&1); rc=$?
DESC="start exits 0 (rc=$rc)"; t test $rc -eq 0
DESC="start prints question 1"; t grep -q 'Question 1/' <<< "$out"
DESC="list shows 17 questions"; t test "$("$EX" list | grep -cE '^ *[0-9]+\.')" -eq 17
DESC="q 17 renders"; t grep -q 'Question 17/17' <<< "$("$EX" q 17)"
DESC="solutions locked during exam"; t bash -c "! '$EX' solution 1 >/dev/null 2>&1"
DESC="second start refused"; t bash -c "! '$EX' start >/dev/null 2>&1"
out=$("$EX" submit --yes 2>&1); rc=$?
DESC="submit exits 0 and prints a score"; t grep -q '^Score: ' <<< "$out"
rep=$(ls "$CKS_HOME"/reports/report-*.txt 2>/dev/null | head -1)
DESC="jq -e on empty input fails (old-jq guard)"; t bash -c "source '$ROOT/lib/common.sh'; ! { printf '' | jq -e '.a == 1'; }"
DESC="untouched exam scores 0 (no credit for vacuous/guard checks)"; t grep -qE '^Score: 0(\.0)? / ' <<< "$out"
DESC="colour highlighting never changes the text (tool/command names must survive)"; hl_ok=1
for n in $(seq 1 17); do
  a=$("$EX" q "$n" 2>&1 | sed 's/time left [0-9:]*/time left X/'); c=$(CKS_FORCE_COLOR=1 "$EX" q "$n" 2>&1 | sed $'s/\x1b\\[[0-9;]*m//g; s/time left [0-9:]*/time left X/')
  [[ "$a" == "$c" ]] || { hl_ok=0; echo "        Q$n differs after stripping colour"; diff <(echo "$a") <(echo "$c") | head -4; }
done; t test $hl_ok -eq 1
DESC="report file written"; t test -s "$rep"
DESC="report is plain text (no markdown/html) with scores, solutions and study plan"; t bash -c "grep -q 'WHAT TO STUDY NEXT' '$rep' && grep -q 'HOW TO FIX WHAT YOU MISSED' '$rep' && grep -q 'SCORE BY EXAM DOMAIN' '$rep' && grep -q 'SCORE BY QUESTION' '$rep' && ! grep -qE '^#+ |(^| )[*][*][A-Za-z]|<details>|[]]\(http' '$rep' && ! awk 'length(\$0) > 400' '$rep' | grep -q ."
DESC="solutions unlocked after submit"; t bash -c "'$EX' solution 1 | grep -q 'Solution 1'"
"$EX" reset >/dev/null 2>&1
DESC="reset removes state"; t test ! -d "$CKS_HOME/state"
DESC="same seed reproduces the same exam"; "$EX" start --seed 5 >/dev/null 2>&1; l1=$("$EX" list | tail -n +2 | sed 's/^ *[0-9]*\. //'); "$EX" reset >/dev/null 2>&1
"$EX" start --seed 5 >/dev/null 2>&1; l2=$("$EX" list | tail -n +2 | sed 's/^ *[0-9]*\. //'); "$EX" reset >/dev/null 2>&1; t test "$l1" == "$l2"

echo "== drill mode (5 questions on one topic)"
DESC="doctor explains unavailable questions"; t bash -c "'$EX' doctor | grep -q 'unavailable:'"
DESC="topics lists rbac"; t bash -c "'$EX' topics | grep -q '^ *rbac '"
out=$("$EX" drill ch --seed 3 2>&1); rc=$?
DESC="drill ch starts (rc=$rc)"; t test $rc -eq 0
DESC="drill ch draws 5 questions"; t test "$("$EX" list | grep -cE '^ *[0-9]+\.')" -eq 5
DESC="all drill questions are from the topic's domain"; t bash -c "[[ \$(grep -c '^ch-' '$CKS_HOME/state/questions') -eq 5 ]]"
"$EX" reset >/dev/null 2>&1; "$EX" drill rbac --seed 3 >/dev/null 2>&1
DESC="drill rbac: ONLY rbac questions, however many exist (fewer than 5 is fine)"; t bash -c "n=\$(wc -l < '$CKS_HOME/state/questions'); [[ \$n -ge 3 && \$n -le 5 && \$(grep -c -F -f <(grep -l '^TOPICS=.*rbac' '$ROOT'/questions/*.sh | xargs -n1 basename | sed 's/[.]sh\$//') '$CKS_HOME/state/questions') -eq \$n ]]"
"$EX" reset >/dev/null 2>&1; CKS_ASSUME_AVAILABLE=1 "$EX" drill apparmor --seed 5 >/dev/null 2>&1
DESC="drill apparmor: only apparmor questions (no seccomp or other fillers)"; t bash -c "n=\$(wc -l < '$CKS_HOME/state/questions'); [[ \$n -eq 5 && \$(grep -c apparmor '$CKS_HOME/state/questions') -eq \$n ]]"
"$EX" reset >/dev/null 2>&1; "$EX" drill ch --seed 3 >/dev/null 2>&1
DESC="drill is practice mode: solution unlocked"; t bash -c "'$EX' solution 1 | grep -q 'Solution 1'"
DESC="drill time limit is 8 min per question"; t grep -q 'started: 5 questions, 40 minutes' <<< "$out"
"$EX" reset >/dev/null 2>&1
DESC="drill with an unknown topic fails"; t bash -c "! '$EX' drill nosuchtopic >/dev/null 2>&1"
"$EX" reset >/dev/null 2>&1
DESC="drill --strict locks the solutions"; "$EX" drill sh --count 3 --strict --seed 2 >/dev/null 2>&1; t bash -c "! '$EX' solution 1 >/dev/null 2>&1 && [[ \$(grep -c '^sh-' '$CKS_HOME/state/questions') -eq 3 ]]"
"$EX" reset >/dev/null 2>&1
DESC="drill --seed reproduces the same questions"; "$EX" drill netpol --seed 9 >/dev/null 2>&1; d1=$(cat "$CKS_HOME/state/questions"); "$EX" reset >/dev/null 2>&1; "$EX" drill netpol --seed 9 >/dev/null 2>&1; d2=$(cat "$CKS_HOME/state/questions"); "$EX" reset >/dev/null 2>&1; t test -n "$d1" -a "$d1" == "$d2"
DESC="general topic by exam-domain name: drill \"System Hardening\""; "$EX" drill "System Hardening" --count 3 --seed 2 >/dev/null 2>&1; t bash -c "[[ \$(grep -c '^sh-' '$CKS_HOME/state/questions') -eq 3 ]]"
"$EX" reset >/dev/null 2>&1
DESC="unquoted multi-word topic: drill supply chain security"; "$EX" drill supply chain security --count 2 --seed 2 >/dev/null 2>&1; t bash -c "[[ \$(grep -c '^sc-' '$CKS_HOME/state/questions') -eq 2 ]]"
"$EX" reset >/dev/null 2>&1
DESC="two general topics at once"; "$EX" drill "Cluster Hardening,Cluster Setup" --count 6 --seed 4 >/dev/null 2>&1; t bash -c "[[ \$(grep -cE '^(ch|cs)-' '$CKS_HOME/state/questions') -eq 6 ]]"
"$EX" reset >/dev/null 2>&1
DESC="topics lists the general topics with their domain code"; t bash -c "'$EX' topics | grep -q 'Supply Chain Security  *sc'"

echo
if ((fails)); then echo "$fails FAILED"; exit 1; fi
echo "all passed"
