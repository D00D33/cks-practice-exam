# shellcheck shell=bash
TITLE="Enable Kubernetes API audit logging with a rule-ordered policy"
DOMAIN=MLR
TOOLS=(kubectl)
TOPICS=(audit)
POINTS=11
EXCL=audit
PARAMS=(TAG NS LOGDIR LOGFILE AGE BACKUP)
STUDY=("Auditing|https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/" "Audit policy reference|https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/" "kube-apiserver flags (audit)|https://kubernetes.io/docs/reference/command-line-tools-reference/kube-apiserver/" "Static Pods (editing the manifest)|https://kubernetes.io/docs/tasks/configure-pod-container/static-pod/")
APISERVER=/etc/kubernetes/manifests/kube-apiserver.yaml
POLICY=/etc/kubernetes/audit/policy.yaml

q_params() {
  hex TAG 4; pick NS shop mail web; NS=$NS-$TAG
  pick LOGDIR /var/log/kubernetes/audit /var/log/k8s-audit /var/log/apiserver-audit
  LOGFILE=$LOGDIR/audit-$TAG.log; rint AGE 5 40; rint BACKUP 2 9
}

q_setup() { backup_file "$APISERVER"; k create ns "$NS"; mkdir -p "$LOGDIR"; }
q_cleanup() { rm -rf /etc/kubernetes/audit; default_cleanup; }

q_task() {
  cat <<EOF
Enable audit logging on the kube-apiserver of this cluster.

  - Policy file:  $POLICY   (you write it and mount it into the API server pod)
  - Log file:     $LOGFILE   (mount the directory $LOGDIR)
  - Keep log files for $AGE days and at most $BACKUP rotated files.

Policy, evaluated first match wins (mind the order!):
  1. Never log requests made by the user system:kube-proxy.
  2. Deployments in namespace $NS: level RequestResponse.
  3. Secrets in ALL namespaces: level Metadata (never log secret contents).
  4. Everything else: level None.
  And skip the RequestReceived stage for all requests (omitStages).
The API server must be healthy afterwards.
EOF
}

_au_flag() { grep -q -- "--audit-policy-file=$POLICY" "$APISERVER" && grep -q -- "--audit-log-path=$LOGFILE" "$APISERVER"; }
_au_ret() { grep -q -- "--audit-log-maxage=$AGE\$" "$APISERVER" && grep -q -- "--audit-log-maxbackup=$BACKUP\$" "$APISERVER"; }
_au_mount() { grep -Eq "mountPath: *$POLICY|mountPath: */etc/kubernetes/audit" "$APISERVER" && grep -Eq "mountPath: *$LOGDIR|mountPath: *$LOGFILE" "$APISERVER"; }
_ev() { grep -a "\"name\":\"$1\"" "$LOGFILE" | jq -e "select($2)" >/dev/null 2>&1; }
_au_secret() { local n=probe-$RANDOM; k -n "$NS" create secret generic "$n" --from-literal=a=b; sleep 4
  grep -a "\"name\":\"$n\"" "$LOGFILE" | jq -e 'select(.objectRef.resource == "secrets" and .verb == "create") | (.level == "Metadata") and (.requestObject == null)' | grep -q true; }
_au_dep() { local n=probe-$RANDOM; k -n "$NS" create deploy "$n" --image=busybox:1.36 -- sleep 5; sleep 4
  grep -a "\"name\":\"$n\"" "$LOGFILE" | jq -e 'select(.objectRef.resource == "deployments" and .verb == "create") | .level == "RequestResponse"' | grep -q true; }
_au_none() { local n=probe-$RANDOM; k -n "$NS" create cm "$n"; k -n "$NS" run "p-$n" --image=busybox:1.36 -- sleep 5; sleep 4
  ! grep -aq "\"name\":\"$n\"" "$LOGFILE" && ! grep -aq "\"name\":\"p-$n\"" "$LOGFILE"; }
_au_proxy() { sleep 3; ! tail -n 2000 "$LOGFILE" | grep -aq '"username":"system:kube-proxy"' && [[ -s $LOGFILE ]]; }
_au_stage() { [[ -s $LOGFILE ]] && ! grep -aq '"stage":"RequestReceived"' "$LOGFILE" && grep -aq '"stage":"ResponseComplete"' "$LOGFILE"; }
_au_order() { awk '/system:kube-proxy/{p=NR} /deployments/{d=NR} /secrets/{s=NR} /^- level: None *$|^  *- level: None *$/{n=NR} END{exit !(p && d && s && n && p < d && d < s && s < n)}' "$POLICY"; }
q_check() {
  wait_for 120 api_ready
  chk 1 "--audit-policy-file and --audit-log-path set" _au_flag
  chk 1 "--audit-log-maxage=$AGE and --audit-log-maxbackup=$BACKUP" _au_ret
  chk 1 "policy file and log directory mounted" _au_mount
  chk 1 "API server healthy" api_ready
  chk 1 "policy rules in the required order (kube-proxy, deployments, secrets, None)" _au_order
  chk 2 "Secret create logged at Metadata, no request body" _au_secret
  chk 2 "Deployment create in $NS logged at RequestResponse" _au_dep
  chk 1 "no events from system:kube-proxy in the log" _au_proxy
  chk 1 "ConfigMaps and Pods in $NS not logged (level None)" _au_none
  chk 1 "no RequestReceived stage entries (omitStages)" _au_stage
}

q_solution() {
  cat <<EOF
@@ *
mkdir -p /etc/kubernetes/audit $LOGDIR
@@ _au_order _au_secret _au_dep _au_proxy _au_none _au_stage
cat > $POLICY <<YAML
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: ["RequestReceived"]
rules:
- level: None
  users: ["system:kube-proxy"]
- level: RequestResponse
  namespaces: ["$NS"]
  resources: [{group: "apps", resources: ["deployments"]}]
- level: Metadata
  resources: [{group: "", resources: ["secrets"]}]
- level: None
YAML
@@ _au_flag
# $APISERVER
#   command:
#   - --audit-policy-file=$POLICY
#   - --audit-log-path=$LOGFILE
@@ _au_ret
# $APISERVER
#   command:
#   - --audit-log-maxage=$AGE
#   - --audit-log-maxbackup=$BACKUP
@@ _au_mount api_ready
# $APISERVER
#   volumeMounts:
#   - {name: audit-policy, mountPath: $POLICY, readOnly: true}
#   - {name: audit-log, mountPath: $LOGDIR}
#   volumes:
#   - {name: audit-policy, hostPath: {path: $POLICY, type: File}}
#   - {name: audit-log, hostPath: {path: $LOGDIR, type: DirectoryOrCreate}}
@@ api_ready
tail -f $LOGFILE | jq .      # after the API server restarts
EOF
}
