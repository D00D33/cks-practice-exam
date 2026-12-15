# shellcheck shell=bash
TITLE="Shrink a hostPath mount: one directory, read-only, no host namespaces"
DOMAIN=SH
TOOLS=(kubectl)
TOPICS=(hostpath securitycontext)
POINTS=10
PARAMS=(TAG NS DEP DEP2 APP FILE LINE REQ KIND HNS)
STUDY=("Volumes: hostPath|https://kubernetes.io/docs/concepts/storage/volumes/#hostpath" "Pod Security Standards (baseline: host namespaces, hostPath)|https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline" "Configure a Security Context|https://kubernetes.io/docs/tasks/configure-pod-container/security-context/" "Pod spec: hostPID / hostNetwork|https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-v1/#hosts-namespaces")

# The hostPath narrowed to one directory is always required. REQ = 3 of: type ro ns priv sa
#   type = hostPath type Directory   ro = BOTH containers read-only   ns = host namespaces removed
#   priv = no privileged container   sa  = no service account token mounted
# KIND = deployment | daemonset (the workload that has to be fixed); HNS = which host namespace settings the setup uses
q_params() {
  hex TAG 4; pick NS logs obs support; NS=$NS-$TAG; pick DEP log-reader audit-viewer tailer; DEP2=$DEP-shipper
  pick APP payments mailer checkout; pick FILE app.log service.log events.log; hex LINE 12; LINE=entry-$LINE
  pickset REQ 3 type ro ns priv sa; pick KIND deployment daemonset; pick HNS hostPID hostNetwork hostIPC both
}

_hostlines() { case $HNS in both) echo "      hostPID: true"; echo "      hostNetwork: true";; *) echo "      $HNS: true";; esac; }
_hns_text() { case $HNS in both) echo "hostPID and hostNetwork";; *) echo "$HNS";; esac; }

q_setup() {
  mkdir -p "/var/log/$APP-$TAG"; echo "$LINE" > "/var/log/$APP-$TAG/$FILE"; echo "secret-$TAG" > "/var/log/$APP-$TAG-private.log"
  k create ns "$NS"
  local kind=Deployment replicas="  replicas: 1" host="" fwd="" sa=""
  [[ $KIND == daemonset ]] && { kind=DaemonSet; replicas=""; }
  has REQ ns && host=$(_hostlines)
  has REQ priv && fwd=", securityContext: {privileged: true}"
  has REQ sa && sa="      automountServiceAccountToken: true"
  {
    cat <<EOF
apiVersion: apps/v1
kind: $kind
metadata: {name: $DEP, namespace: $NS}
spec:
EOF
    [[ -n $replicas ]] && echo "$replicas"
    cat <<EOF
  selector: {matchLabels: {app: $DEP}}
  template:
    metadata: {labels: {app: $DEP}}
    spec:
      nodeName: $(NODE_NAME)
EOF
    [[ -n $host ]] && echo "$host"
    [[ -n $sa ]] && echo "$sa"
    cat <<EOF
      volumes: [{name: logs, hostPath: {path: /var/log}}]
      containers:
      - {name: reader, image: "busybox:1.36", command: ["sleep","1d"], volumeMounts: [{name: logs, mountPath: /logs}]}
      - {name: forwarder, image: "busybox:1.36", command: ["sleep","1d"], volumeMounts: [{name: logs, mountPath: /out}]$fwd}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: $DEP2, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: $DEP2}}
  template:
    metadata: {labels: {app: $DEP2}}
    spec:
      nodeName: $(NODE_NAME)
      volumes: [{name: all, hostPath: {path: /var/log}}]
      containers: [{name: ship, image: "busybox:1.36", command: ["sleep","1d"], volumeMounts: [{name: all, mountPath: /var/log, readOnly: true}]}]
EOF
  } | k apply -f -
}
q_cleanup() { rm -rf "/var/log/$APP-$TAG" "/var/log/$APP-$TAG-private.log"; default_cleanup; }

_t() { if has REQ "$1"; then printf '%s\n' "$2"; fi; }
q_task() {
  cat <<EOF
Namespace: $NS. The $KIND "$DEP" (containers "reader" and "forwarder") only needs to read the
file $FILE that the application $APP writes into its own directory /var/log/$APP-$TAG on the node.
Today it mounts the whole /var/log of the node.

Reduce what $DEP can reach, without breaking it (use kubectl; the workload keeps running on this node):
  - mount only the directory /var/log/$APP-$TAG (keep the volume name and the mount paths)
EOF
  _t type "  - the volume must FAIL the pod if that directory does not exist (it must never be created
    silently by the kubelet)"
  _t ro "  - the data is read-only for BOTH containers"
  _t ns "  - remove every host namespace setting (it currently shares the node's $(_hns_text))"
  _t priv "  - no container may run privileged"
  _t sa "  - the pod must not get a service account token mounted (it never talks to the API)"
  cat <<EOF
Inside the "reader" container, /logs/$FILE must still show the application's line.
Deployment $DEP2 (a log shipper) is legitimate: do not change it.
EOF
}

_spec() { k -n "$NS" get "$KIND" "$DEP" -o json; }
_vol() { _spec | jq -e --arg p "/var/log/$APP-$TAG" '[.spec.template.spec.volumes[]? | select(.hostPath)] | length == 1 and .[0].hostPath.path == $p'; }
_type() { _spec | jq -e '[.spec.template.spec.volumes[]? | select(.hostPath)] | length == 1 and .[0].hostPath.type == "Directory"'; }
_ro() { _spec | jq -e '.spec.template.spec as $p | ([$p.volumes[]? | select(.hostPath)][0].name) as $v | ([$p.containers[] | select(any(.volumeMounts[]?; .name == $v))] | length) == 2 and all($p.containers[]; all(.volumeMounts[]? | select(.name == $v); .readOnly == true))'; }
_host() { _spec | jq -e '.spec.template.spec | ((.hostPID // false) == false) and ((.hostNetwork // false) == false) and ((.hostIPC // false) == false)'; }
_priv() { _spec | jq -e '.spec.template.spec | (.containers | length) == 2 and all(.containers[]; (.securityContext.privileged // false) == false)'; }
_sa() { _spec | jq -e '.spec.template.spec.automountServiceAccountToken == false'; }
_ready() {
  if [[ $KIND == deployment ]]; then dep_ready "$NS" "$DEP"
  else _spec | jq -e '.status | (.desiredNumberScheduled // 0) >= 1 and (.numberReady // 0) == .desiredNumberScheduled and (.updatedNumberScheduled // 0) == .desiredNumberScheduled'; fi
}
_works() {
  local ro=1; has REQ ro || ro=0
  pod_running "$NS" "$(k -n "$NS" get pods -l "app=$DEP" -o jsonpath='{.items[0].metadata.name}')" || return 1
  k -n "$NS" exec "$KIND/$DEP" -c reader -- sh -c "[ \"\$(cat /logs/$FILE)\" = '$LINE' ]" || return 1
  [[ $ro == 0 ]] && return 0
  ! k -n "$NS" exec "$KIND/$DEP" -c reader -- sh -c "touch /logs/probe-$TAG"
}
_other() { [[ $(k -n "$NS" get deploy "$DEP2" -o jsonpath='{.metadata.generation}') == 1 ]]; }
q_check() {
  chk 2 "the only hostPath volume is /var/log/$APP-$TAG" _vol
  if has REQ type; then chk 1 "hostPath type: Directory" _type; fi
  if has REQ ro; then chk 2 "BOTH containers mount it with readOnly: true" _ro; fi
  if has REQ ns; then chk 1 "hostPID/hostNetwork/hostIPC removed" _host; fi
  if has REQ priv; then chk 1 "no container privileged (both containers still there)" _priv; fi
  if has REQ sa; then chk 1 "automountServiceAccountToken: false" _sa; fi
  chk 2 "reader still reads $FILE ($LINE)$(has REQ ro && echo "; writing is refused")" _works
  chk 1 "$KIND $DEP rolled out" _ready
  chk 1 "$DEP2 untouched" _other
}

q_solution() {
  cat <<EOF
@@ *
kubectl -n $NS edit $KIND $DEP
  spec.template.spec:
@@ _vol _works _ready
    # always: volumes: [{name: logs, hostPath: {path: /var/log/$APP-$TAG, type: Directory}}]
@@ _type
    # type (this run: $(has REQ type && echo yes || echo no)): type Directory instead of the default/DirectoryOrCreate
@@ _ro _works
    # ro   (this run: $(has REQ ro && echo yes || echo no)): volumeMounts readOnly: true on reader (/logs) AND forwarder (/out)
@@ _host
    # ns   (this run: $(has REQ ns && echo "yes - delete $(_hns_text)" || echo no))
@@ _priv
    # priv (this run: $(has REQ priv && echo "yes - delete privileged: true on forwarder" || echo no))
@@ _sa
    # sa   (this run: $(has REQ sa && echo "yes - automountServiceAccountToken: false" || echo no))
@@ _vol _type _ro _other
# traps: hostPath has no readOnly field - it is the volumeMount that makes it read-only (and EVERY container
# mounting it needs it: the forwarder sidecar too); the default hostPath type ("") and DirectoryOrCreate
# hide a wrong path by creating an empty directory; only type Directory fails loudly; host namespaces are
# separate pod-level settings; ${DEP2} shares the same hostPath on purpose and must not be touched.
EOF
}
