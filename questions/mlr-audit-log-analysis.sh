# shellcheck shell=bash
TITLE="Investigate a Kubernetes audit log (six questions)"
DOMAIN=MLR
POINTS=10
PARAMS=(TAG NS SECRET WHO IP EVE EVECOUNT TS TOP NSLIST)
STUDY=("Auditing|https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/" "jq manual|https://jqlang.github.io/jq/manual/")

q_params() {
  local users=(alice bob carol dave erin frank grace heidi) pool=(dev test prod staging ops infra web data) n
  hex TAG 4; pick NS payments hr prod; NS=$NS-$TAG; pick SECRET db-password api-token signing-key
  shuffle users; WHO=${users[0]}; EVE=${users[1]}; TOP=${users[2]}
  rint IP 2 250; IP=10.0.$(( IP % 8 )).$IP; rint EVECOUNT 6 19
  printf -v TS '2026-03-%02dT%02d:%02d:%02dZ' $((1 + RANDOM % 28)) $((RANDOM % 24)) $((RANDOM % 60)) $((RANDOM % 60))
  shuffle pool; rint n 2 4; NSLIST=$(printf '%s\n' "${pool[@]:0:n}" | sort | paste -sd,)
}

# _ev VERB RESOURCE NAMESPACE NAME USER IP CODE [TIMESTAMP] -> appends one event to LINES (no subshell: keeps RANDOM advancing)
LINES=()
_ev() {
  local l ts=${8:-}
  [[ -n $ts ]] || printf -v ts '2026-03-%02dT%02d:%02d:%02dZ' $((1 + RANDOM % 28)) $((RANDOM % 24)) $((RANDOM % 60)) $((RANDOM % 60))
  printf -v l '{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"%s-%s","stage":"ResponseComplete","requestURI":"/api/v1/namespaces/%s/%s/%s","verb":"%s","user":{"username":"%s","groups":["system:authenticated"]},"sourceIPs":["%s"],"objectRef":{"resource":"%s","namespace":"%s","name":"%s","apiVersion":"v1"},"responseStatus":{"code":%s},"requestReceivedTimestamp":"%s"}' \
    "$TAG" "$RANDOM" "$3" "$2" "$4" "$1" "$5" "$6" "$2" "$3" "$4" "$7" "$ts"
  LINES+=("$l")
}

q_setup() {
  mkdir -p "$W"
  local users=(alice bob carol dave erin frank grace heidi) verbs=(get list watch) res=(pods configmaps services nodes) i u pool=(dev test prod staging ops infra web data)
  LINES=()
  for ((i = 0; i < 220; i++)); do
    u=${users[RANDOM % 8]}
    _ev "${verbs[RANDOM % 3]}" "${res[RANDOM % 4]}" "ns-$((RANDOM % 5))" "obj-$((RANDOM % 40))" "$u" "10.0.1.$((RANDOM % 250 + 2))" 200
  done
  for ((i = 0; i < 70; i++)); do _ev get "${res[RANDOM % 4]}" "ns-$((RANDOM % 5))" "obj-$((RANDOM % 40))" "$TOP" "10.0.3.$((RANDOM % 250 + 2))" 200; done
  # the real deletion, plus decoys: same secret name in another namespace, another secret here, a read of this secret
  _ev delete secrets "$NS" "$SECRET" "$WHO" "$IP" 200 "$TS"
  _ev delete secrets "other-$TAG" "$SECRET" "$EVE" "10.0.9.9" 200
  _ev delete secrets "$NS" "unrelated-$TAG" "$EVE" "10.0.9.10" 200
  _ev get secrets "$NS" "$SECRET" "$EVE" "10.0.9.11" 200
  # EVE: rejected requests (403), a different failure code, and pod creations in the namespaces of NSLIST
  for ((i = 0; i < EVECOUNT; i++)); do _ev get secrets "ns-$((RANDOM % 5))" "s-$i" "$EVE" "10.0.9.11" 403; done
  for ((i = 0; i < 12; i++)); do u=${users[RANDOM % 8]}; [[ $u == "$EVE" ]] && continue; _ev list secrets "ns-$((RANDOM % 5))" "s-$i" "$u" "10.0.2.$i" 403; done
  for ((i = 0; i < 5; i++)); do _ev get pods ns-1 "p-$i" "$EVE" "10.0.9.11" 404; done
  local n; for n in ${NSLIST//,/ }; do _ev create pods "$n" "job-$RANDOM" "$EVE" "10.0.9.11" 201; _ev create pods "$n" "job-$RANDOM" "$EVE" "10.0.9.11" 201; done
  _ev create configmaps decoy-ns "cm-$TAG" "$EVE" "10.0.9.11" 201          # not pods: its namespace must not be listed
  _ev create pods decoy-ns "pod-$TAG" "$TOP" "10.0.9.12" 201                # pods, but another user
  shuffle LINES
  printf '%s\n' "${LINES[@]}" > "$W/audit.log"
}

q_task() {
  cat <<EOF
The file $W/audit.log is an excerpt of the Kubernetes audit log (one JSON event per line).
Write the answers, one per line and in this order, to $W/answers.txt :

  line 1: the username that DELETED the Secret "$SECRET" in namespace $NS
  line 2: the source IP address of that delete request
  line 3: the timestamp (requestReceivedTimestamp, exactly as logged) of that delete request
  line 4: how many requests by user "$EVE" were rejected with HTTP status 403
  line 5: the username with the most events in the whole log
  line 6: the namespaces in which user "$EVE" CREATED pods, sorted alphabetically,
          unique, separated by commas without spaces (e.g.  dev,ops)
EOF
}

_al() { sed -n "${1}p" "$W/answers.txt" | tr -d '[:space:]'; }
_a1() { [[ $(_al 1) == "$WHO" ]]; }
_a2() { [[ $(_al 2) == "$IP" ]]; }
_a3() { [[ $(_al 3) == "$TS" ]]; }
_a4() { [[ $(_al 4) == "$EVECOUNT" ]]; }
_a5() { [[ $(_al 5) == "$TOP" ]]; }
_a6() { [[ $(_al 6) == "$NSLIST" ]]; }
q_check() {
  chk 2 "line 1: who deleted $SECRET in $NS" _a1
  chk 1 "line 2: source IP of the delete" _a2
  chk 2 "line 3: timestamp of the delete" _a3
  chk 2 "line 4: number of 403s for $EVE" _a4
  chk 1 "line 5: busiest user" _a5
  chk 2 "line 6: namespaces where $EVE created pods" _a6
}

q_solution() {
  cat <<EOF
cd $W
jq -c 'select(.verb=="delete" and .objectRef.resource=="secrets" and .objectRef.name=="$SECRET" and .objectRef.namespace=="$NS")
       | [.user.username, .sourceIPs[0], .requestReceivedTimestamp]' audit.log
jq -s '[.[] | select(.user.username=="$EVE" and .responseStatus.code==403)] | length' audit.log
jq -s 'group_by(.user.username) | map({u: .[0].user.username, n: length}) | max_by(.n)' audit.log
jq -rs '[.[] | select(.user.username=="$EVE" and .verb=="create" and .objectRef.resource=="pods") | .objectRef.namespace] | unique | join(",")' audit.log
printf '%s\n' $WHO $IP $TS $EVECOUNT $TOP $NSLIST > answers.txt
EOF
}
