# shellcheck shell=bash
TITLE="Shrink a hostPath mount: one directory, Directory type, read-only everywhere, no host namespaces"
DOMAIN=SH
POINTS=10
PARAMS=(TAG NS DEP DEP2 APP FILE LINE)
STUDY=("Volumes: hostPath|https://kubernetes.io/docs/concepts/storage/volumes/#hostpath" "Pod Security Standards (baseline: host namespaces, hostPath)|https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline" "Configure a Security Context|https://kubernetes.io/docs/tasks/configure-pod-container/security-context/" "Pod spec: hostPID / hostNetwork|https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-v1/#hosts-namespaces")

q_params() { hex TAG 4; pick NS logs obs support; NS=$NS-$TAG; pick DEP log-reader audit-viewer tailer; DEP2=$DEP-shipper; pick APP payments mailer checkout; pick FILE app.log service.log events.log; hex LINE 12; LINE=entry-$LINE; }

q_setup() {
  mkdir -p "/var/log/$APP-$TAG"; echo "$LINE" > "/var/log/$APP-$TAG/$FILE"; echo "secret-$TAG" > "/var/log/$APP-$TAG-private.log"
  k create ns "$NS"
  cat <<EOF | k apply -f -
apiVersion: apps/v1
kind: Deployment
metadata: {name: $DEP, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: $DEP}}
  template:
    metadata: {labels: {app: $DEP}}
    spec:
      nodeName: $(NODE_NAME)
      hostPID: true
      volumes: [{name: logs, hostPath: {path: /var/log}}]
      containers:
      - {name: reader, image: "busybox:1.36", command: ["sleep","1d"], volumeMounts: [{name: logs, mountPath: /logs}]}
      - {name: forwarder, image: "busybox:1.36", command: ["sleep","1d"], volumeMounts: [{name: logs, mountPath: /out}]}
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
}
q_cleanup() { rm -rf "/var/log/$APP-$TAG" "/var/log/$APP-$TAG-private.log"; default_cleanup; }

q_task() {
  cat <<EOF
Namespace: $NS. Deployment "$DEP" (containers "reader" and "forwarder") only needs to read the
file $FILE that the application $APP writes into its own directory /var/log/$APP-$TAG on the node.
Today it mounts the whole /var/log of the node and shares the node's process namespace.

Reduce what $DEP can reach, without breaking it:
  - mount only the directory /var/log/$APP-$TAG (keep the volume name and the mount paths)
  - the volume must FAIL the pod if that directory does not exist (it must never be created
    silently by the kubelet)
  - the data is read-only for BOTH containers
  - remove every host namespace setting
  - the pod keeps running on this node
Inside the "reader" container, /logs/$FILE must still show the application's line.
Deployment $DEP2 (a log shipper) is legitimate: do not change it.
EOF
}

_vol() { k -n "$NS" get deploy "$DEP" -o json | jq -e --arg p "/var/log/$APP-$TAG" '(.spec.template.spec.volumes | length) == 1 and .spec.template.spec.volumes[0].hostPath.path == $p'; }
_type() { k -n "$NS" get deploy "$DEP" -o json | jq -e '.spec.template.spec.volumes[0].hostPath.type == "Directory"'; }
_ro() { k -n "$NS" get deploy "$DEP" -o json | jq -e '.spec.template.spec as $p | ($p.volumes[0].name) as $v | ([$p.containers[] | select(any(.volumeMounts[]?; .name == $v))] | length) == 2 and all($p.containers[]; all(.volumeMounts[]? | select(.name == $v); .readOnly == true))'; }
_host() { k -n "$NS" get deploy "$DEP" -o json | jq -e '.spec.template.spec | ((.hostPID // false) == false) and ((.hostNetwork // false) == false) and ((.hostIPC // false) == false)'; }
_works() { pod_running "$NS" "$(k -n "$NS" get pods -l "app=$DEP" -o jsonpath='{.items[0].metadata.name}')" && k -n "$NS" exec "deploy/$DEP" -c reader -- sh -c "[ \"\$(cat /logs/$FILE)\" = '$LINE' ] && ! touch /logs/probe-$TAG"; }
_other() { [[ $(k -n "$NS" get deploy "$DEP2" -o jsonpath='{.metadata.generation}') == 1 ]]; }
q_check() {
  chk 2 "the only volume is the hostPath /var/log/$APP-$TAG" _vol
  chk 1 "hostPath type: Directory" _type
  chk 2 "BOTH containers mount it with readOnly: true" _ro
  chk 1 "hostPID/hostNetwork/hostIPC removed" _host
  chk 2 "reader still reads $FILE ($LINE); writing is refused" _works
  chk 1 "$DEP rolled out" dep_ready "$NS" "$DEP"
  chk 1 "$DEP2 untouched" _other
}

q_solution() {
  cat <<EOF
kubectl -n $NS edit deploy $DEP
  spec.template.spec:
    # delete: hostPID: true
    volumes: [{name: logs, hostPath: {path: /var/log/$APP-$TAG, type: Directory}}]
    containers:
    - name: reader     ... volumeMounts: [{name: logs, mountPath: /logs, readOnly: true}]
    - name: forwarder  ... volumeMounts: [{name: logs, mountPath: /out,  readOnly: true}]
# traps: hostPath has no readOnly field - it is the volumeMount that makes it read-only (and EVERY container
# mounting it needs it: the forwarder sidecar too); the default hostPath type ("") and DirectoryOrCreate
# hide a wrong path by creating an empty directory; only type Directory fails loudly; hostPID is a
# separate pod-level setting.
EOF
}
