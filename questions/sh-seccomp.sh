# shellcheck shell=bash
TITLE="Seccomp: block a syscall for one Deployment, default-harden another"
DOMAIN=SH
POINTS=9
PARAMS=(TAG NS DA DB DC PROF BLOCK)
STUDY=("Restrict syscalls with seccomp|https://kubernetes.io/docs/tutorials/security/seccomp/" "Configure a Security Context (seccomp)|https://kubernetes.io/docs/tasks/configure-pod-container/security-context/#set-the-seccomp-profile-for-a-container" "Seccomp profile fields|https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-v1/#security-context")
SECCOMP_DIR=/var/lib/kubelet/seccomp/profiles

q_params() {
  hex TAG 4; pick NS batch jobs svc backend; NS=$NS-$TAG; pick DA uploader importer converter; pick DB reporter exporter
  DC=legacy-$TAG; pick PROF "block-$TAG" "deny-$TAG"; pick BLOCK chmod mkdir
}

q_setup() {
  mkdir -p "$W"
  local names='"chmod","fchmod","fchmodat"'; [[ $BLOCK == mkdir ]] && names='"mkdir","mkdirat"'
  cat > "$W/$PROF.json" <<EOF
{
  "defaultAction": "SCMP_ACT_ALLOW",
  "syscalls": [ { "names": [$names], "action": "SCMP_ACT_ERRNO" } ]
}
EOF
  k create ns "$NS"
  local d; for d in "$DA" "$DB" "$DC"; do k -n "$NS" create deploy "$d" --image=busybox:1.36 -- sleep 1d; done
}
q_cleanup() { rm -f "$SECCOMP_DIR/$PROF.json"; default_cleanup; }

q_task() {
  cat <<EOF
Namespace: $NS has Deployments $DA, $DB and $DC (busybox, one replica each).
The file $W/$PROF.json is a seccomp profile that makes the $BLOCK syscalls fail.

  1. Install the profile where the kubelet can use it as a Localhost profile
     (kubelet root /var/lib/kubelet, sub-directory seccomp/profiles).
  2. Deployment $DA must run with that Localhost profile for all its containers.
     Inside its container the command "$( [[ $BLOCK == chmod ]] && echo 'touch /tmp/t; chmod 600 /tmp/t' || echo 'mkdir /tmp/d' )" must fail.
  3. Deployment $DB must use the container runtime's default seccomp profile (RuntimeDefault).
  4. Deployment $DC must NOT be changed.
Both changed Deployments must finish rolling out.
EOF
}

_probe() { if [[ $BLOCK == chmod ]]; then echo 'touch /tmp/t && chmod 600 /tmp/t'; else echo 'rm -rf /tmp/d; mkdir /tmp/d'; fi; }
_sc_file() { cmp -s "$SECCOMP_DIR/$PROF.json" "$W/$PROF.json"; }
_sc_spec() { # $1 deploy $2 type [$3 localhostProfile]
  k -n "$NS" get deploy "$1" -o json | jq -e --arg t "$2" --arg f "${3:-}" '
    ([.spec.template.spec.securityContext.seccompProfile?, (.spec.template.spec.containers[] | .securityContext.seccompProfile?)] | map(select(. != null))) as $s
    | ($s | length) > 0 and all($s[]; .type == $t and (if $f != "" then .localhostProfile == $f else true end))'
}
_sc_blocked() { ! k -n "$NS" exec "deploy/$DA" -- sh -c "$(_probe)"; }
_sc_works() { k -n "$NS" exec "deploy/$1" -- sh -c "$(_probe)"; }
_sc_untouched() { [[ -z $(k -n "$NS" get deploy "$DC" -o jsonpath='{.spec.template.spec.securityContext.seccompProfile}') && $(k -n "$NS" get deploy "$DC" -o jsonpath='{.metadata.generation}') == 1 ]]; }
q_check() {
  chk 1 "profile installed at $SECCOMP_DIR/$PROF.json" _sc_file
  chk 2 "$DA: seccompProfile Localhost profiles/$PROF.json" _sc_spec "$DA" Localhost "profiles/$PROF.json"
  chk 1 "$DA rolled out" dep_ready "$NS" "$DA"
  chk 2 "$DA: $BLOCK is blocked inside the container" _sc_blocked
  chk 1 "$DB: seccompProfile RuntimeDefault" _sc_spec "$DB" RuntimeDefault
  chk 1 "$DB rolled out and $BLOCK still works there" bash -c "$(declare -f dep_ready wait_for k _sc_works _probe); NS=$NS BLOCK=$BLOCK; dep_ready $NS $DB && _sc_works $DB"
  chk 1 "$DC untouched" _sc_untouched
}

q_solution() {
  cat <<EOF
mkdir -p $SECCOMP_DIR && cp $W/$PROF.json $SECCOMP_DIR/
kubectl -n $NS patch deploy $DA -p '{"spec":{"template":{"spec":{"securityContext":{"seccompProfile":{"type":"Localhost","localhostProfile":"profiles/$PROF.json"}}}}}}'
kubectl -n $NS patch deploy $DB -p '{"spec":{"template":{"spec":{"securityContext":{"seccompProfile":{"type":"RuntimeDefault"}}}}}}'
# localhostProfile is RELATIVE to /var/lib/kubelet/seccomp
kubectl -n $NS rollout status deploy/$DA; kubectl -n $NS rollout status deploy/$DB
kubectl -n $NS exec deploy/$DA -- sh -c '$(_probe)'     # Operation not permitted
EOF
}
