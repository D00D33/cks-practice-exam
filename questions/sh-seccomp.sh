# shellcheck shell=bash
TITLE="Seccomp: choose the right profile mode for each Deployment"
DOMAIN=SH
TOOLS=(kubectl)
TOPICS=(seccomp)
POINTS=10
PARAMS=(TAG NS DA DB DC DD DE PROF BLOCK REQ)
STUDY=("Restrict syscalls with seccomp|https://kubernetes.io/docs/tutorials/security/seccomp/" "Configure a Security Context (seccomp)|https://kubernetes.io/docs/tasks/configure-pod-container/security-context/#set-the-seccomp-profile-for-a-container" "Seccomp profile fields|https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-v1/#security-context" "Seccomp: node configuration (kubelet seccomp root)|https://kubernetes.io/docs/reference/node/seccomp/")
SECCOMP_DIR=/var/lib/kubelet/seccomp/profiles

# REQ = 3 of 4 jobs: loc (Localhost profile for DA, pod level)  rd (RuntimeDefault for DB)  ctr (Localhost profile only for container "main" of DD)  unc (DE is Unconfined: fix it)
q_params() {
  hex TAG 4; pick NS batch jobs svc backend; NS=$NS-$TAG; pick DA uploader importer converter; pick DB reporter exporter; pick DD gateway ingester; pick DE scheduler fetcher
  DC=legacy-$TAG; pick PROF "block-$TAG" "deny-$TAG"; pick BLOCK chmod mkdir symlink
  pickset REQ 3 loc rd ctr unc
}

_names() { case $BLOCK in chmod) echo '"chmod","fchmod","fchmodat"' ;; mkdir) echo '"mkdir","mkdirat"' ;; symlink) echo '"symlink","symlinkat"' ;; esac; }
_neg() { case $BLOCK in chmod) echo "touch /tmp/p-$TAG && ! chmod 600 /tmp/p-$TAG" ;; mkdir) echo "! mkdir /tmp/d-$TAG" ;; symlink) echo "touch /tmp/s-$TAG && ! ln -s /tmp/s-$TAG /tmp/l-$TAG" ;; esac; }
_pos() { case $BLOCK in chmod) echo "touch /tmp/p2-$TAG && chmod 600 /tmp/p2-$TAG" ;; mkdir) echo "rm -rf /tmp/d2-$TAG; mkdir /tmp/d2-$TAG" ;; symlink) echo "touch /tmp/s2-$TAG && ln -sf /tmp/s2-$TAG /tmp/l2-$TAG" ;; esac; }
_cmd() { case $BLOCK in chmod) echo 'touch /tmp/t; chmod 600 /tmp/t' ;; mkdir) echo 'mkdir /tmp/d' ;; symlink) echo 'touch /tmp/s; ln -s /tmp/s /tmp/l' ;; esac; }

q_setup() {
  mkdir -p "$W"
  printf '{\n  "defaultAction": "SCMP_ACT_ALLOW",\n  "syscalls": [ { "names": [%s], "action": "SCMP_ACT_ERRNO" } ]\n}\n' "$(_names)" > "$W/$PROF.json"
  k create ns "$NS"
  local d; for d in $(has REQ loc && echo "$DA") $(has REQ rd && echo "$DB") "$DC"; do k -n "$NS" create deploy "$d" --image=busybox:1.36 -- sleep 1d; done
  has REQ ctr && cat <<EOF | k apply -f -
apiVersion: apps/v1
kind: Deployment
metadata: {name: $DD, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: $DD}}
  template:
    metadata: {labels: {app: $DD}}
    spec:
      containers:
      - {name: main, image: "busybox:1.36", command: ["sleep","1d"]}
      - {name: side, image: "busybox:1.36", command: ["sleep","1d"]}
EOF
  has REQ unc && cat <<EOF | k apply -f -
apiVersion: apps/v1
kind: Deployment
metadata: {name: $DE, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: $DE}}
  template:
    metadata: {labels: {app: $DE}}
    spec:
      securityContext: {seccompProfile: {type: Unconfined}}
      containers: [{name: main, image: "busybox:1.36", command: ["sleep","1d"]}]
EOF
}
q_cleanup() { rm -f "$SECCOMP_DIR/$PROF.json"; default_cleanup; }

q_task() {
  local n=0 out=""
  has REQ loc && out+="  - Deployment $DA must run with that Localhost profile for all its containers (pod level). Inside its container the command \"$(_cmd)\" must fail."$'\n'
  has REQ rd && out+="  - Deployment $DB must use the container runtime's default seccomp profile (RuntimeDefault)."$'\n'
  has REQ ctr && out+="  - Deployment $DD has containers \"main\" and \"side\": only \"main\" gets the Localhost profile (set it on that container, not on the pod); \"side\" must stay as it is."$'\n'
  has REQ unc && out+="  - Deployment $DE explicitly disables seccomp (Unconfined). Make it use the runtime's default profile."$'\n'
  local need=""; { has REQ loc || has REQ ctr; } && need="
The file $W/$PROF.json is a seccomp profile that makes the $BLOCK syscalls fail. Install it where the kubelet
can use it as a Localhost profile (kubelet root /var/lib/kubelet, sub-directory seccomp/profiles)."
  cat <<EOF
Namespace: $NS. Deployments and what has to change (kubectl):$need

$out  - Deployment $DC must NOT be changed.
Every changed Deployment must finish rolling out.
EOF
}

_sc_file() { cmp -s "$SECCOMP_DIR/$PROF.json" "$W/$PROF.json"; }
_sc_spec() { # $1 deploy $2 type [$3 localhostProfile]   (pod level or all containers)
  k -n "$NS" get deploy "$1" -o json | jq -e --arg t "$2" --arg f "${3:-}" '
    ([.spec.template.spec.securityContext.seccompProfile?, (.spec.template.spec.containers[] | .securityContext.seccompProfile?)] | map(select(. != null))) as $s
    | ($s | length) > 0 and all($s[]; .type == $t and (if $f != "" then .localhostProfile == $f else true end))'
}
_sc_ctr() { k -n "$NS" get deploy "$DD" -o json | jq -e --arg f "profiles/$PROF.json" '
    (.spec.template.spec.containers[] | select(.name == "main") | .securityContext.seccompProfile) as $m
    | (.spec.template.spec.containers[] | select(.name == "side") | .securityContext.seccompProfile) as $s
    | ($m.type == "Localhost" and $m.localhostProfile == $f) and ($s == null) and (.spec.template.spec.securityContext.seccompProfile == null)'; }
_blocked() { dep_ready "$NS" "$DA" && k -n "$NS" exec "deploy/$DA" -- sh -c "ls / >/dev/null && $(_neg)"; }
_works_db() { dep_ready "$NS" "$DB" && k -n "$NS" exec "deploy/$DB" -- sh -c "$(_pos)"; }
_ctr_blocked() { dep_ready "$NS" "$DD" && k -n "$NS" exec "deploy/$DD" -c main -- sh -c "ls / >/dev/null && $(_neg)"; }
_side_free() { k -n "$NS" exec "deploy/$DD" -c side -- sh -c "$(_pos)"; }
_unc_ok() { _sc_spec "$DE" RuntimeDefault && dep_ready "$NS" "$DE"; }
_sc_untouched() { [[ -z $(k -n "$NS" get deploy "$DC" -o jsonpath='{.spec.template.spec.securityContext.seccompProfile}') && $(k -n "$NS" get deploy "$DC" -o jsonpath='{.metadata.generation}') == 1 ]]; }
_dep_a() { _sc_spec "$DA" Localhost "profiles/$PROF.json"; }
_dep_b() { _sc_spec "$DB" RuntimeDefault; }
q_check() {
  { has REQ loc || has REQ ctr; } && chk 1 "profile installed at $SECCOMP_DIR/$PROF.json" _sc_file
  has REQ loc && chk 2 "$DA: seccompProfile Localhost profiles/$PROF.json" _dep_a
  has REQ loc && chk 1 "$DA rolled out" dep_ready "$NS" "$DA"
  has REQ loc && chk 2 "$DA: $BLOCK is blocked inside the container (ls still works)" _blocked
  has REQ rd && chk 1 "$DB: seccompProfile RuntimeDefault" _dep_b
  has REQ rd && chk 1 "$DB rolled out and $BLOCK still works there" _works_db
  has REQ ctr && chk 2 "$DD: Localhost profile on container main only (not on side, not on the pod)" _sc_ctr
  has REQ ctr && chk 1 "$DD: $BLOCK blocked in main" _ctr_blocked
  has REQ ctr && chk 1 "$DD: side still allowed to $BLOCK" _side_free
  has REQ unc && chk 2 "$DE: RuntimeDefault instead of Unconfined, rolled out" _unc_ok
  chk 1 "$DC untouched" _sc_untouched
}

q_solution() {
  cat <<EOF
$( { has REQ loc || has REQ ctr; } && echo "@@ _sc_file _blocked _ctr_blocked" && echo "mkdir -p $SECCOMP_DIR && cp $W/$PROF.json $SECCOMP_DIR/     # localhostProfile is RELATIVE to /var/lib/kubelet/seccomp" )
$( has REQ loc && echo "@@ _dep_a dep_ready _blocked" && echo "kubectl -n $NS patch deploy $DA -p '{\"spec\":{\"template\":{\"spec\":{\"securityContext\":{\"seccompProfile\":{\"type\":\"Localhost\",\"localhostProfile\":\"profiles/$PROF.json\"}}}}}}'" )
$( has REQ rd && echo "@@ _dep_b _works_db dep_ready" && echo "kubectl -n $NS patch deploy $DB -p '{\"spec\":{\"template\":{\"spec\":{\"securityContext\":{\"seccompProfile\":{\"type\":\"RuntimeDefault\"}}}}}}'" )
$( has REQ ctr && echo "@@ _sc_ctr _ctr_blocked _side_free" && echo "kubectl -n $NS edit deploy $DD     # containers[name=main].securityContext.seccompProfile: {type: Localhost, localhostProfile: profiles/$PROF.json}; nothing on the pod or on side" )
$( has REQ unc && echo "@@ _unc_ok" && echo "kubectl -n $NS patch deploy $DE -p '{\"spec\":{\"template\":{\"spec\":{\"securityContext\":{\"seccompProfile\":{\"type\":\"RuntimeDefault\"}}}}}}'     # replaces Unconfined" )
@@ _blocked _ctr_blocked _works_db _side_free
# test: kubectl -n $NS exec deploy/<name> -- sh -c '$(_cmd)'      -> Operation not permitted where the profile is active
@@ _sc_untouched
# do not touch Deployment $DC
@@ *
# this run: $REQ
EOF
}
