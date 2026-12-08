# shellcheck shell=bash
TITLE="Audit logging, variant B: five behaviours, log rotation and managed fields"
DOMAIN=MLR
TOOLS=(kubectl)
TOPICS=(audit)
POINTS=12
EXCL=audit
PARAMS=(TAG NS LOGDIR LOGFILE POLICY MAXSIZE MAXAGE LV_RBAC)
STUDY=("Auditing (policy, levels, stages)|https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/" "Audit policy API reference|https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/" "kube-apiserver flags (audit)|https://kubernetes.io/docs/reference/command-line-tools-reference/kube-apiserver/" "Static Pods (editing the manifest)|https://kubernetes.io/docs/tasks/configure-pod-container/static-pod/")
APISERVER=/etc/kubernetes/manifests/kube-apiserver.yaml

q_params() {
  hex TAG 4; pick NS shop mail web; NS=$NS-$TAG
  pick LOGDIR /var/log/kubernetes/audit /var/log/k8s-audit /var/log/apiserver-audit
  LOGFILE=$LOGDIR/audit-$TAG.log; pick POLICY /etc/kubernetes/audit/policy-$TAG.yaml /etc/kubernetes/audit-$TAG/audit.yaml /etc/kubernetes/auditing/rules-$TAG.yaml
  rint MAXSIZE 20 90; rint MAXAGE 3 30; pick LV_RBAC Request RequestResponse
}

q_setup() { backup_file "$APISERVER"; k create ns "$NS"; mkdir -p "$LOGDIR"; }
q_cleanup() { rm -rf "$(dirname "$POLICY")"; default_cleanup; }

q_task() {
  cat <<EOF
Enable audit logging on the kube-apiserver of this cluster.

  - Policy file: $POLICY (you create it and mount it into the API server pod)
  - Log file:    $LOGFILE (mount the directory $LOGDIR); rotate at $MAXSIZE MB and keep files for $MAXAGE days
The policy, first matching rule wins (mind the order):
  1. Never log the non-resource URLs /healthz*, /livez*, /readyz* and /version.
  2. Never log get, list and watch requests on pods and services (core API group, any namespace).
  3. ConfigMaps in namespace $NS: level RequestResponse. The log must NOT contain the
     managedFields of the objects (use the policy-wide option for it).
  4. roles, rolebindings, clusterroles and clusterrolebindings (rbac.authorization.k8s.io):
     level $LV_RBAC.
  5. Everything else: level Metadata (so that e.g. creating a pod is still logged, without bodies).
  Skip the RequestReceived stage for all requests.
The API server must be healthy afterwards.
EOF
}

_flag() { grep -q -- "--audit-policy-file=$POLICY\$" "$APISERVER" && grep -q -- "--audit-log-path=$LOGFILE\$" "$APISERVER"; }
_ret() { grep -q -- "--audit-log-maxsize=$MAXSIZE\$" "$APISERVER" && grep -q -- "--audit-log-maxage=$MAXAGE\$" "$APISERVER"; }
_mount() { grep -Eq "mountPath: *($POLICY|$(dirname "$POLICY"))" "$APISERVER" && grep -Eq "mountPath: *($LOGDIR|$LOGFILE)" "$APISERVER"; }
_stamp() { date -u +%Y-%m-%dT%H:%M:%S; }
_events() { grep -a '"auditID"' "$LOGFILE" | jq -c --arg m "$1" 'select(.requestReceivedTimestamp > $m)'; }
_alive() { [[ -s $LOGFILE ]]; }
_url() { local m; m=$(_stamp); sleep 1; k get --raw /healthz >/dev/null; k get --raw /version >/dev/null; k create cm "probe-alive-$RANDOM" -n "$NS" >/dev/null; sleep 4
  _events "$m" | jq -e 'select(.verb == "create")' >/dev/null && ! _events "$m" | grep -aq '"requestURI":"/\(healthz\|version\)"'; }
_get() { local m; m=$(_stamp); sleep 1; k -n default get svc kubernetes >/dev/null; k -n kube-system get pods >/dev/null; k create cm "probe-alive2-$RANDOM" -n "$NS" >/dev/null; sleep 4
  _events "$m" | jq -e 'select(.verb == "create")' >/dev/null && ! _events "$m" | jq -e 'select(.verb == "get" or .verb == "list") | select(.objectRef.resource == "pods" or .objectRef.resource == "services")' >/dev/null; }
_cm() { local n=probe-cm-$RANDOM m; m=$(_stamp); sleep 1; k -n "$NS" create cm "$n" --from-literal=a=b >/dev/null; sleep 4
  _events "$m" | jq -e --arg n "$n" 'select(.objectRef.resource == "configmaps" and .verb == "create" and .objectRef.name == $n) | (.level == "RequestResponse") and (.requestObject != null) and (.responseObject != null)' | grep -q true; }
_mf() { local n=probe-mf-$RANDOM m; m=$(_stamp); sleep 1; k -n "$NS" create cm "$n" --from-literal=a=b >/dev/null; sleep 4
  _events "$m" | jq -e --arg n "$n" 'select(.objectRef.resource == "configmaps" and .verb == "create" and .objectRef.name == $n) | .responseObject != null and (.responseObject.metadata.managedFields == null) and (.requestObject.metadata.managedFields == null)' | grep -q true; }
_rbac() { local n=probe-role-$RANDOM m; m=$(_stamp); sleep 1; k -n "$NS" create role "$n" --verb=get --resource=pods >/dev/null; sleep 4
  _events "$m" | jq -e --arg n "$n" --arg l "$LV_RBAC" 'select(.objectRef.resource == "roles" and .verb == "create" and .objectRef.name == $n) | (.level == $l) and ((.responseObject != null) == ($l == "RequestResponse"))' | grep -q true; }
_def() { local n=probe-sa-$RANDOM m; m=$(_stamp); sleep 1; k -n "$NS" create sa "$n" >/dev/null; k -n "$NS" run "p-$n" --image=busybox:1.36 --restart=Never -- sleep 5 >/dev/null; sleep 4
  _events "$m" | jq -e --arg n "$n" 'select((.objectRef.name == $n and .objectRef.resource == "serviceaccounts") or (.objectRef.name == ("p-" + $n) and .objectRef.resource == "pods")) | select(.verb == "create") | (.level == "Metadata") and (.requestObject == null)' | grep -c true | grep -q '^[2-9]'; }
_healthy() { api_ready && _alive; }
_stage() { [[ -s $LOGFILE ]] && ! grep -aq '"stage":"RequestReceived"' "$LOGFILE" && grep -aq '"stage":"ResponseComplete"' "$LOGFILE"; }
q_check() {
  wait_for 120 api_ready
  chk 1 "--audit-policy-file=$POLICY and --audit-log-path=$LOGFILE" _flag
  chk 1 "--audit-log-maxsize=$MAXSIZE and --audit-log-maxage=$MAXAGE" _ret
  chk 1 "policy and log directory mounted into the pod" _mount
  chk 1 "API server healthy and the log is being written" _healthy
  chk 1 "no events for /healthz and /version" _url
  chk 1 "get/list on pods and services are not logged (rest still is)" _get
  chk 2 "ConfigMap create in $NS: RequestResponse with bodies" _cm
  chk 1 "managedFields omitted from the logged objects" _mf
  chk 1 "role create: level $LV_RBAC" _rbac
  chk 1 "serviceaccount and pod creates: Metadata, no bodies" _def
  chk 1 "no RequestReceived stage entries" _stage
}

q_solution() {
  cat <<EOF
@@ *
mkdir -p $(dirname "$POLICY") $LOGDIR
@@ _url _get _cm _mf _rbac _def _stage
cat > $POLICY <<YAML
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: ["RequestReceived"]
omitManagedFields: true
rules:
- level: None
  nonResourceURLs: ["/healthz*", "/livez*", "/readyz*", "/version"]
- level: None
  verbs: ["get", "list", "watch"]
  resources: [{group: "", resources: ["pods", "services"]}]
- level: RequestResponse
  namespaces: ["$NS"]
  resources: [{group: "", resources: ["configmaps"]}]
- level: $LV_RBAC
  resources: [{group: "rbac.authorization.k8s.io", resources: ["roles", "rolebindings", "clusterroles", "clusterrolebindings"]}]
- level: Metadata
YAML
@@ _flag
# $APISERVER
#   command: - --audit-policy-file=$POLICY
#            - --audit-log-path=$LOGFILE
@@ _ret
# $APISERVER
#   command: - --audit-log-maxsize=$MAXSIZE
#            - --audit-log-maxage=$MAXAGE
@@ _mount _healthy
# $APISERVER
#   volumeMounts: - {name: audit-policy, mountPath: $POLICY, readOnly: true}
#                 - {name: audit-log, mountPath: $LOGDIR}
#   volumes:      - {name: audit-policy, hostPath: {path: $POLICY, type: File}}
#                 - {name: audit-log, hostPath: {path: $LOGDIR, type: DirectoryOrCreate}}
@@ _healthy
# check the result:  tail -n 20 $LOGFILE | jq -c '[.level, .verb, .objectRef.resource]'
EOF
}
