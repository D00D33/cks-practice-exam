# shellcheck shell=bash
TITLE="Harden a two-container Deployment without breaking it"
DOMAIN=MMV
TOOLS=(kubectl)
TOPICS=(securitycontext)
POINTS=9
PARAMS=(TAG NS DEP OTHER UID_ WEBPORT REQ)
STUDY=("Configure a Security Context|https://kubernetes.io/docs/tasks/configure-pod-container/security-context/" "Linux capabilities|https://kubernetes.io/docs/tasks/configure-pod-container/security-context/#set-capabilities-for-a-container" "emptyDir volumes|https://kubernetes.io/docs/concepts/storage/volumes/#emptydir" "Seccomp for Pods and containers|https://kubernetes.io/docs/tutorials/security/seccomp/" "ServiceAccount token automount|https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/")

q_params() {
  hex TAG 4; pick NS billing intake gateway reports; NS=$NS-$TAG; pick DEP worker api-server fetcher; OTHER=$DEP-batch; rint UID_ 10001 19999
  pick WEBPORT 80 8080
  # user = non-root uid, priv = not privileged + no privilege escalation, ro = read-only rootfs (+ writable /tmp for app),
  # caps = drop ALL (web: keep NET_BIND_SERVICE only if it binds port 80), sec = seccomp RuntimeDefault, nosa = no SA token
  pickset REQ 4 user priv ro caps sec nosa
}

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
        command: ["httpd","-f","-p","$WEBPORT","-h","/tmp"]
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
and "web" (serves HTTP on port $WEBPORT). Both run privileged as root. Harden it (kubectl edit / patch):

EOF
  has REQ user && echo "  Both containers: run as user $UID_ with runAsNonRoot."
  has REQ priv && echo "  Both containers: not privileged, no privilege escalation."
  has REQ ro && echo "  Both containers: read-only root filesystem. \"app\" must still be able to create /tmp/ready, so
  give it a writable /tmp that does not weaken the read-only root filesystem."
  if has REQ caps; then
    echo "  \"app\": drop ALL capabilities."
    if [[ $WEBPORT == 80 ]]; then
      echo "  \"web\": drop ALL capabilities except NET_BIND_SERVICE (it binds to port 80)."
    else
      echo "  \"web\": drop ALL capabilities (it binds to the unprivileged port $WEBPORT, add nothing)."
    fi
  fi
  has REQ sec && echo "  Pod level: seccomp profile RuntimeDefault."
  has REQ nosa && echo "  The pods must not get a ServiceAccount token mounted."
  cat <<EOF
The Deployment must keep working (both containers Running, no CrashLoop).
Deployment $OTHER in the same namespace must not be modified.
EOF
}

_sx() { k -n "$NS" get deploy "$DEP" -o json | jq -e --argjson uid "$UID_" --argjson wp "$WEBPORT" "$1"; }
_sx_user() { _sx '.spec.template.spec as $p | all($p.containers[]; ((.securityContext.runAsUser // $p.securityContext.runAsUser) == $uid) and ((.securityContext.runAsNonRoot // $p.securityContext.runAsNonRoot) == true))'; }
_sx_priv() { _sx 'all(.spec.template.spec.containers[]; .securityContext.allowPrivilegeEscalation == false and ((.securityContext.privileged // false) == false))'; }
_sx_ro() { _sx 'all(.spec.template.spec.containers[]; .securityContext.readOnlyRootFilesystem == true)'; }
_sx_capapp() { _sx '.spec.template.spec.containers[] | select(.name == "app") | (.securityContext.capabilities.drop // []) as $d | ($d | index("ALL")) and ((.securityContext.capabilities.add // []) | length == 0)'; }
_sx_capweb() { _sx '.spec.template.spec.containers[] | select(.name == "web") | ((.securityContext.capabilities.drop // []) | index("ALL")) and (if $wp == 80 then ((.securityContext.capabilities.add // []) == ["NET_BIND_SERVICE"]) else ((.securityContext.capabilities.add // []) | length == 0) end)'; }
_sx_tmp() { _sx '.spec.template.spec as $p | (.spec.template.spec.containers[] | select(.name == "app")) as $c
  | any($c.volumeMounts[]?; .mountPath == "/tmp" and (.name as $n | any($p.volumes[]?; .name == $n and .emptyDir != null)))'; }
_sx_sec() { _sx '.spec.template.spec as $p | all($p.containers[]; ((.securityContext.seccompProfile.type // $p.securityContext.seccompProfile.type) == "RuntimeDefault"))'; }
_sx_nosa() { _sx '.spec.template.spec.automountServiceAccountToken == false'; }
_sx_ready() { dep_ready "$NS" "$DEP" && [[ $(k -n "$NS" get deploy "$DEP" -o jsonpath='{.spec.template.spec.containers[*].name}' | wc -w) == 2 ]]; }
_sx_other() { [[ $(k -n "$NS" get deploy "$OTHER" -o jsonpath='{.metadata.generation}') == 1 ]]; }
q_check() {
  has REQ user && chk 1 "both containers run as $UID_, runAsNonRoot" _sx_user
  has REQ priv && chk 2 "not privileged and no privilege escalation (both)" _sx_priv
  has REQ ro && chk 1 "read-only root filesystem (both)" _sx_ro
  if has REQ caps; then
    chk 1 "app: drop ALL, no added capabilities" _sx_capapp
    if [[ $WEBPORT == 80 ]]; then chk 1 "web: drop ALL, add only NET_BIND_SERVICE" _sx_capweb
    else chk 1 "web: drop ALL, nothing added" _sx_capweb; fi
  fi
  has REQ ro && chk 1 "app has an emptyDir mounted at /tmp" _sx_tmp
  has REQ sec && chk 1 "seccomp RuntimeDefault" _sx_sec
  has REQ nosa && chk 1 "automountServiceAccountToken: false in the pod template" _sx_nosa
  chk 1 "$DEP rolled out and Running (no CrashLoop), both containers still there" _sx_ready
  chk 1 "$OTHER not modified" _sx_other
  return 0
}

q_solution() {
  cat <<EOF
@@ *
# Requirements this run: $REQ   (web port $WEBPORT)
kubectl -n $NS edit deploy $DEP
# only apply the lines for the requirements listed above. Remove privileged: true from both when 'priv' is asked.
@@ _sx_sec
  spec.template.spec:
    securityContext: {seccompProfile: {type: RuntimeDefault}}      # sec
@@ _sx_nosa
  spec.template.spec:
    automountServiceAccountToken: false                             # nosa
@@ _sx_user
  spec.template.spec:
    containers:
    - name: app
      securityContext: {runAsUser: $UID_, runAsNonRoot: true}
    - name: web
      securityContext: {runAsUser: $UID_, runAsNonRoot: true}
@@ _sx_priv
  spec.template.spec:
    containers:
    - name: app
      securityContext: {allowPrivilegeEscalation: false}
    - name: web
      securityContext: {allowPrivilegeEscalation: false}
@@ _sx_ro
  spec.template.spec:
    containers:
    - name: app
      securityContext: {readOnlyRootFilesystem: true}   # needs the tmp emptyDir (see _sx_tmp)
    - name: web
      securityContext: {readOnlyRootFilesystem: true}
# "web" serves /tmp read-only, that is fine.
@@ _sx_tmp
  spec.template.spec:
    volumes: [{name: tmp, emptyDir: {}}]                            # ro: app needs a writable /tmp
    containers:
    - name: app
      volumeMounts: [{name: tmp, mountPath: /tmp}]
@@ _sx_capapp
  spec.template.spec:
    containers:
    - name: app
      securityContext: {capabilities: {drop: ["ALL"]}}
@@ _sx_capweb
  spec.template.spec:
    containers:
    - name: web
      securityContext: {capabilities: {drop: ["ALL"], add: ["NET_BIND_SERVICE"]}}   # add only for port 80
@@ _sx_ready
kubectl -n $NS rollout status deploy/$DEP
@@ _sx_other
# do not touch $OTHER
EOF
}
