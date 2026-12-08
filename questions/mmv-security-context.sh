# shellcheck shell=bash
TITLE="Harden a two-container Deployment without breaking it"
DOMAIN=MMV
POINTS=9
PARAMS=(TAG NS DEP OTHER UID_)
STUDY=("Configure a Security Context|https://kubernetes.io/docs/tasks/configure-pod-container/security-context/" "Linux capabilities|https://kubernetes.io/docs/tasks/configure-pod-container/security-context/#set-capabilities-for-a-container" "emptyDir volumes|https://kubernetes.io/docs/concepts/storage/volumes/#emptydir")

q_params() { hex TAG 4; pick NS billing intake gateway reports; NS=$NS-$TAG; pick DEP worker api-server fetcher; OTHER=$DEP-batch; rint UID_ 10001 19999; }

q_setup() {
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
      containers:
      - name: app
        image: busybox:1.36
        command: ["sh","-c","touch /tmp/ready && sleep 1d"]
        securityContext: {privileged: true, runAsUser: 0}
      - name: web
        image: busybox:1.36
        command: ["httpd","-f","-p","80","-h","/tmp"]
        securityContext: {privileged: true, runAsUser: 0}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: $OTHER, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: $OTHER}}
  template:
    metadata: {labels: {app: $OTHER}}
    spec:
      containers:
      - {name: main, image: "busybox:1.36", command: ["sleep","1d"], securityContext: {privileged: true}}
EOF
}

q_task() {
  cat <<EOF
Namespace: $NS, Deployment "$DEP" with containers "app" (writes /tmp/ready at start, then sleeps)
and "web" (serves HTTP on port 80). Both run privileged as root. Harden it:

  Both containers: run as user $UID_, runAsNonRoot, no privilege escalation, not privileged,
  read-only root filesystem.
  "app": drop ALL capabilities.
  "web": drop ALL capabilities except NET_BIND_SERVICE (it binds to port 80).
  Pod level: seccomp profile RuntimeDefault.
  The Deployment must keep working: "app" must still be able to create /tmp/ready, so
  give it a writable /tmp that does not weaken the read-only root filesystem.
Deployment $OTHER in the same namespace must not be modified. Everything must be Running.
EOF
}

_sx() { k -n "$NS" get deploy "$DEP" -o json | jq -e --argjson uid "$UID_" "$1"; }
_sx_user() { _sx '.spec.template.spec as $p | all($p.containers[]; ((.securityContext.runAsUser // $p.securityContext.runAsUser) == $uid) and ((.securityContext.runAsNonRoot // $p.securityContext.runAsNonRoot) == true))'; }
_sx_flags() { _sx 'all(.spec.template.spec.containers[]; .securityContext.allowPrivilegeEscalation == false and ((.securityContext.privileged // false) == false) and .securityContext.readOnlyRootFilesystem == true)'; }
_sx_capapp() { _sx '.spec.template.spec.containers[] | select(.name == "app") | (.securityContext.capabilities.drop // []) as $d | ($d | index("ALL")) and ((.securityContext.capabilities.add // []) | length == 0)'; }
_sx_capweb() { _sx '.spec.template.spec.containers[] | select(.name == "web") | ((.securityContext.capabilities.drop // []) | index("ALL")) and ((.securityContext.capabilities.add // []) == ["NET_BIND_SERVICE"])'; }
_sx_tmp() { _sx '.spec.template.spec as $p | (.spec.template.spec.containers[] | select(.name == "app")) as $c
  | any($c.volumeMounts[]?; .mountPath == "/tmp" and (.name as $n | any($p.volumes[]?; .name == $n and .emptyDir != null)))'; }
_sx_sec() { _sx '.spec.template.spec as $p | all($p.containers[]; ((.securityContext.seccompProfile.type // $p.securityContext.seccompProfile.type) == "RuntimeDefault"))'; }
_sx_other() { [[ $(k -n "$NS" get deploy "$OTHER" -o jsonpath='{.metadata.generation}') == 1 ]]; }
q_check() {
  chk 1 "both containers run as $UID_, runAsNonRoot" _sx_user
  chk 2 "no privilege escalation, not privileged, read-only rootfs (both)" _sx_flags
  chk 1 "app: drop ALL, no added capabilities" _sx_capapp
  chk 1 "web: drop ALL, add only NET_BIND_SERVICE" _sx_capweb
  chk 1 "app has an emptyDir mounted at /tmp" _sx_tmp
  chk 1 "seccomp RuntimeDefault" _sx_sec
  chk 1 "$DEP rolled out and Running (no CrashLoop)" dep_ready "$NS" "$DEP"
  chk 1 "$OTHER not modified" _sx_other
}

q_solution() {
  cat <<EOF
kubectl -n $NS edit deploy $DEP
  spec.template.spec:
    securityContext: {seccompProfile: {type: RuntimeDefault}}
    volumes: [{name: tmp, emptyDir: {}}]
    containers:
    - name: app
      volumeMounts: [{name: tmp, mountPath: /tmp}]
      securityContext: {runAsUser: $UID_, runAsNonRoot: true, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}
    - name: web
      securityContext: {runAsUser: $UID_, runAsNonRoot: true, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"], add: ["NET_BIND_SERVICE"]}}
# remove privileged: true from both. "web" serves /tmp read-only, that is fine.
kubectl -n $NS rollout status deploy/$DEP
EOF
}
