# shellcheck shell=bash
TITLE="Investigate a Kubernetes audit log"
DOMAIN=MLR
TOOLS=(jq)
TOPICS=(audit forensics)
POINTS=10
PARAMS=(TAG NS SECRET WHO IP EVE EVECOUNT TS TOP NSLIST N404 IPSN REQ)
STUDY=("Auditing|https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/" "Audit event structure (audit.k8s.io/v1)|https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/#audit-k8s-io-v1-Event" "jq manual|https://jqlang.github.io/jq/manual/")

# REQ = which questions are asked (4 of 6): del (3 answer lines) c403 busy nspods c404 ips
q_params() {
  local users=(alice bob carol dave erin frank grace heidi) pool=(dev test prod staging ops infra web data) n
  hex TAG 4; pick NS payments hr prod; NS=$NS-$TAG; pick SECRET db-password api-token signing-key
  shuffle users; WHO=${users[0]}; EVE=${users[1]}; TOP=${users[2]}
  rint IP 2 250; IP=10.0.$(( IP % 8 )).$IP; rint EVECOUNT 6 19; rint N404 3 9; rint IPSN 2 4
  printf -v TS '2026-03-%02dT%02d:%02d:%02dZ' $((1 + RANDOM % 28)) $((RANDOM % 24)) $((RANDOM % 60)) $((RANDOM % 60))
  shuffle pool; rint n 2 4; NSLIST=$(printf '%s\n' "${pool[@]:0:n}" | sort | paste -sd,)
  pickset REQ 4 del c403 busy nspods c404 ips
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
  local users=(alice bob carol dave erin frank grace heidi) verbs=(get list watch) res=(pods configmaps services nodes) i u eips=(10.0.9.11 10.0.9.12 10.0.9.13 10.0.9.14)
  LINES=()
  for ((i = 0; i < 220; i++)); do
    u=${users[RANDOM % 8]}; [[ $u == "$EVE" ]] && u=$WHO      # EVE only appears in the planted events (keeps her IP/status counts exact)
    _ev "${verbs[RANDOM % 3]}" "${res[RANDOM % 4]}" "ns-$((RANDOM % 5))" "obj-$((RANDOM % 40))" "$u" "10.0.1.$((RANDOM % 250 + 2))" 200
  done
  for ((i = 0; i < 70; i++)); do _ev get "${res[RANDOM % 4]}" "ns-$((RANDOM % 5))" "obj-$((RANDOM % 40))" "$TOP" "10.0.3.$((RANDOM % 250 + 2))" 200; done
  # the real deletion, plus decoys: same secret name in another namespace, another secret here, a read of this secret
  _ev delete secrets "$NS" "$SECRET" "$WHO" "$IP" 200 "$TS"
  _ev delete secrets "other-$TAG" "$SECRET" "$EVE" "${eips[0]}" 200
  _ev delete secrets "$NS" "unrelated-$TAG" "$EVE" "${eips[0]}" 200
  _ev get secrets "$NS" "$SECRET" "$EVE" "${eips[0]}" 200
  # EVE: rejected requests (403), 404s, pod creations; every EVE event uses one of the first IPSN addresses
  for ((i = 0; i < EVECOUNT; i++)); do _ev get secrets "ns-$((RANDOM % 5))" "s-$i" "$EVE" "${eips[i % IPSN]}" 403; done
  for ((i = 0; i < 12; i++)); do u=${users[RANDOM % 8]}; [[ $u == "$EVE" ]] && continue; _ev list secrets "ns-$((RANDOM % 5))" "s-$i" "$u" "10.0.2.$i" 403; done
  for ((i = 0; i < N404; i++)); do _ev get pods ns-1 "p-$i" "$EVE" "${eips[i % IPSN]}" 404; done
  local n; for n in ${NSLIST//,/ }; do _ev create pods "$n" "job-$RANDOM" "$EVE" "${eips[0]}" 201; _ev create pods "$n" "job-$RANDOM" "$EVE" "${eips[1 % IPSN]}" 201; done
  _ev create configmaps decoy-ns "cm-$TAG" "$EVE" "${eips[0]}" 201          # not pods: its namespace must not be listed
  _ev create pods decoy-ns "pod-$TAG" "$TOP" "10.0.9.12" 201                # pods, but another user
  shuffle LINES
  printf '%s\n' "${LINES[@]}" > "$W/audit.log"
}

# line number of the first answer of item $1 in answers.txt
_pos() { local n=0 it; for it in del c403 busy nspods c404 ips; do has REQ "$it" || continue; [[ $it == "$1" ]] && { echo $((n + 1)); return; }; [[ $it == del ]] && n=$((n + 3)) || n=$((n + 1)); done; }

q_task() {
  local out="" n=0 it
  for it in del c403 busy nspods c404 ips; do
    has REQ "$it" || continue
    case $it in
      del) out+="  line $((n + 1)): the username that DELETED the Secret \"$SECRET\" in namespace $NS"$'\n'
           out+="  line $((n + 2)): the source IP address of that delete request"$'\n'
           out+="  line $((n + 3)): the timestamp (requestReceivedTimestamp, exactly as logged) of that delete request"$'\n'; n=$((n + 3)) ;;
      c403) n=$((n + 1)); out+="  line $n: how many requests by user \"$EVE\" were rejected with HTTP status 403"$'\n' ;;
      busy) n=$((n + 1)); out+="  line $n: the username with the most events in the whole log"$'\n' ;;
      nspods) n=$((n + 1)); out+="  line $n: the namespaces in which user \"$EVE\" CREATED pods, sorted alphabetically, unique,"$'\n'"          separated by commas without spaces (e.g.  dev,ops)"$'\n' ;;
      c404) n=$((n + 1)); out+="  line $n: how many requests by user \"$EVE\" got HTTP status 404 (not found)"$'\n' ;;
      ips) n=$((n + 1)); out+="  line $n: from how many DISTINCT source IP addresses did user \"$EVE\" send requests"$'\n' ;;
    esac
  done
  cat <<EOF
The file $W/audit.log is an excerpt of the Kubernetes audit log (one JSON event per line).
Use jq to analyse it. Write the answers, one per line and in this order, to $W/answers.txt :

$out
EOF
}

_al() { sed -n "${1}p" "$W/answers.txt" | tr -d '[:space:]'; }
_c() { [[ $(_al "$1") == "$2" ]]; }
q_check() {
  local p
  if has REQ del; then p=$(_pos del)
    chk 2 "line $p: who deleted $SECRET in $NS" _c "$p" "$WHO"
    chk 1 "line $((p + 1)): source IP of the delete" _c "$((p + 1))" "$IP"
    chk 2 "line $((p + 2)): timestamp of the delete" _c "$((p + 2))" "$TS"
  fi
  has REQ c403 && chk 2 "number of 403s for $EVE" _c "$(_pos c403)" "$EVECOUNT"
  has REQ busy && chk 1 "busiest user" _c "$(_pos busy)" "$TOP"
  has REQ nspods && chk 2 "namespaces where $EVE created pods" _c "$(_pos nspods)" "$NSLIST"
  has REQ c404 && chk 2 "number of 404s for $EVE" _c "$(_pos c404)" "$N404"
  has REQ ips && chk 2 "distinct source IPs of $EVE" _c "$(_pos ips)" "$IPSN"
}

q_solution() {
  cat <<EOF
@@ *
cd $W
@@ _c
jq -c 'select(.verb=="delete" and .objectRef.resource=="secrets" and .objectRef.name=="$SECRET" and .objectRef.namespace=="$NS")
       | [.user.username, .sourceIPs[0], .requestReceivedTimestamp]' audit.log          # (decoys: same name in other-$TAG, another secret, a get)
jq -s '[.[] | select(.user.username=="$EVE" and .responseStatus.code==403)] | length' audit.log
jq -s '[.[] | select(.user.username=="$EVE" and .responseStatus.code==404)] | length' audit.log
jq -s '[.[] | select(.user.username=="$EVE") | .sourceIPs[0]] | unique | length' audit.log
jq -s 'group_by(.user.username) | map({u: .[0].user.username, n: length}) | max_by(.n)' audit.log
jq -rs '[.[] | select(.user.username=="$EVE" and .verb=="create" and .objectRef.resource=="pods") | .objectRef.namespace] | unique | join(",")' audit.log
@@ *
# this run asks: $REQ    answers:  del=$WHO $IP $TS  c403=$EVECOUNT  busy=$TOP  nspods=$NSLIST  c404=$N404  ips=$IPSN
EOF
}
