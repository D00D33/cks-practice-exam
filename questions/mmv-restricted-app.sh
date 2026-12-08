# shellcheck shell=bash
TITLE="A Deployment that never gets a pod: restricted namespace, quota and a read-only root filesystem"
DOMAIN=MMV
TOOLS=(kubectl)
TOPICS=(pod-security securitycontext)
POINTS=12
PARAMS=(TAG NS DEP DEP2 TOKEN HP PRIV REQ)
STUDY=("Pod Security Admission|https://kubernetes.io/docs/concepts/security/pod-security-admission/" "Pod Security Standards (restricted profile)|https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted" "Configure a Security Context|https://kubernetes.io/docs/tasks/configure-pod-container/security-context/" "Resource Quotas|https://kubernetes.io/docs/concepts/policy/resource-quotas/" "Init Containers|https://kubernetes.io/docs/concepts/workloads/pods/init-containers/" "emptyDir volumes|https://kubernetes.io/docs/concepts/storage/volumes/#emptydir")

q_params() { hex TAG 4; pick NS portal docs site; NS=$NS-$TAG; pick DEP web-front landing public-site; DEP2=$DEP-legacy; hex TOKEN 8; TOKEN=ok-$TOKEN; pick HP yes no; pick PRIV yes no; pickset REQ 3 ns ro other probe noauto; }

q_setup() {
  k create ns "$NS"
  k label ns "$NS" pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/enforce-version=latest --overwrite
  cat <<EOF | k apply -f -
apiVersion: v1
kind: ResourceQuota
metadata: {name: team-quota, namespace: $NS}
spec:
  hard: {requests.cpu: "2", requests.memory: 2Gi, limits.cpu: "4", limits.memory: 4Gi}
EOF
  local vol='{name: html, emptyDir: {}}' priv=''
  [[ $HP == yes ]] && vol="{name: html, hostPath: {path: /tmp/html-$TAG, type: DirectoryOrCreate}}"
  [[ $PRIV == yes ]] && priv='securityContext: {privileged: true}'
  cat <<EOF | k apply -f - 2>&1
apiVersion: apps/v1
kind: Deployment
metadata: {name: $DEP, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: $DEP}}
  template:
    metadata: {labels: {app: $DEP}}
    spec:
      volumes:
      - $vol
      initContainers:
      - name: init-content
        image: busybox:1.36
        command: ["sh","-c","echo $TOKEN > /html/index.html"]
        $priv
        volumeMounts: [{name: html, mountPath: /html}]
      containers:
      - name: web
        image: nginxinc/nginx-unprivileged:1.25-alpine
        ports: [{containerPort: 8080}]
        volumeMounts: [{name: html, mountPath: /usr/share/nginx/html}]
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
      securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
      containers:
      - name: main
        image: busybox:1.36
        command: ["sleep","1d"]
        resources: {requests: {cpu: 10m, memory: 16Mi}, limits: {cpu: 50m, memory: 32Mi}}
        securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: ["ALL"]}}
EOF
}

q_task() {
  local n=0
  cat <<EOF
Namespace: $NS. Deployment "$DEP" should serve a page on port 8080: an init container writes
"$TOKEN" into index.html, the "web" container (nginx, image nginxinc/nginx-unprivileged) serves
it. The Deployment never gets a Running pod. Make it work (use kubectl describe / get events to
find out why), keeping the image, the init container's job and the port. Constraints:

EOF
  has REQ ns && echo "  - the namespace's security controls (its Pod Security labels and the ResourceQuota) must stay
    exactly as they are - fix the Deployment, not the namespace"
  has REQ ro && echo "  - the \"web\" container must use a read-only root filesystem and keep working"
  has REQ probe && echo "  - the \"web\" container needs a readinessProbe on port 8080 (httpGet or tcpSocket)"
  has REQ noauto && echo "  - the pods must not mount a ServiceAccount token (they never talk to the API)"
  has REQ other && echo "  - do not touch Deployment $DEP2"
  cat <<EOF
When done, "wget -qO- http://127.0.0.1:8080" inside the web container (kubectl exec) must print $TOKEN.
EOF
}

_ns_ok() { k get ns "$NS" -o json | jq -e '.metadata.labels["pod-security.kubernetes.io/enforce"] == "restricted"' && k -n "$NS" get resourcequota team-quota -o json | jq -e '.spec.hard["limits.cpu"] == "4" and .spec.hard["requests.memory"] == "2Gi"'; }
_d() { k -n "$NS" get deploy "$DEP" -o json | jq -e "$1"; }
_restricted() { _d '.spec.template.spec as $p | all(($p.containers + ($p.initContainers // []))[];
   (.securityContext.allowPrivilegeEscalation == false) and ((.securityContext.privileged // false) == false)
   and ((.securityContext.capabilities.drop // []) | index("ALL") != null)
   and ((.securityContext.runAsNonRoot // $p.securityContext.runAsNonRoot) == true)
   and (((.securityContext.runAsUser // $p.securityContext.runAsUser // 1) | tonumber) != 0)
   and (((.securityContext.seccompProfile.type // $p.securityContext.seccompProfile.type)) == "RuntimeDefault"))'; }
_ro() { _d '.spec.template.spec as $p | ($p.containers[] | select(.name == "web")) as $c | ($c.securityContext.readOnlyRootFilesystem == true) and any($c.volumeMounts[]?; .mountPath == "/tmp" and (.name as $n | any($p.volumes[]?; .name == $n and .emptyDir != null)))'; }
_nohp() { _d '[.spec.template.spec.volumes[]? | select(.hostPath != null)] | length == 0'; }
_res() { _d '.spec.template.spec as $p | all(($p.containers + ($p.initContainers // []))[]; (.resources.requests.cpu != null) and (.resources.requests.memory != null) and (.resources.limits.cpu != null) and (.resources.limits.memory != null))'; }
_serves() { pod_running "$NS" "$(k -n "$NS" get pods -l "app=$DEP" -o jsonpath='{.items[0].metadata.name}')" && [[ $(k -n "$NS" exec "deploy/$DEP" -c web -- wget -qO- http://127.0.0.1:8080 2>/dev/null | tr -d '[:space:]') == "$TOKEN" ]]; }
_probe() { _d '.spec.template.spec.containers[] | select(.name == "web") | (.readinessProbe.httpGet.port == 8080 or .readinessProbe.tcpSocket.port == 8080)'; }
_noauto() { _d '.spec.template.spec.automountServiceAccountToken == false'; }
_other() { [[ $(k -n "$NS" get deploy "$DEP2" -o jsonpath='{.metadata.generation}') == 1 ]]; }
q_check() {
  has REQ ns && chk 2 "namespace labels and ResourceQuota unchanged (not weakened)" _ns_ok
  chk 1 "$DEP rolled out, every replica available" dep_ready "$NS" "$DEP"
  chk 3 "ALL containers incl. the init container satisfy 'restricted' (no privilege escalation, drop ALL, non-root user, RuntimeDefault)" _restricted
  has REQ ro && chk 2 "web: readOnlyRootFilesystem and an emptyDir on /tmp" _ro
  chk 1 "no hostPath volume" _nohp
  chk 1 "requests and limits (cpu+memory) on every container incl. init" _res
  has REQ probe && chk 1 "web: readinessProbe on port 8080" _probe
  has REQ noauto && chk 1 "automountServiceAccountToken: false in the pod template" _noauto
  chk 2 "the web container answers with $TOKEN" _serves
  has REQ other && chk 1 "$DEP2 untouched" _other
  return 0
}

q_solution() {
  cat <<EOF
@@ *
kubectl -n $NS describe rs -l app=$DEP     # FailedCreate: violates PodSecurity "restricted" ... / must specify limits
# Requirements this run: $REQ  (ns = namespace unchanged, ro = read-only rootfs + /tmp, probe = readinessProbe 8080,
#   noauto = automountServiceAccountToken: false in the pod template (spec.template.spec), other = leave $DEP2 alone)
# traps: the quota forces requests+limits on every container (init too); restricted covers initContainers;
# nginx needs a writable /tmp once the root filesystem is read-only; do NOT relabel the namespace.
kubectl -n $NS edit deploy $DEP            # pod template:
@@ _restricted
  spec:
    securityContext: {runAsNonRoot: true, runAsUser: 101, seccompProfile: {type: RuntimeDefault}}
    initContainers:
    - name: init-content            # the INIT container is checked too: no privileged, drop ALL, ...
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: ["ALL"]}}
    containers:
    - name: web
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}
@@ _ro
  spec:
    volumes: [{name: html, emptyDir: {}}, {name: tmp, emptyDir: {}}]     # no hostPath
    containers:
    - name: web
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}
      volumeMounts: [{name: html, mountPath: /usr/share/nginx/html}, {name: tmp, mountPath: /tmp}]
@@ _nohp
  spec:
    volumes: [{name: html, emptyDir: {}}, {name: tmp, emptyDir: {}}]     # no hostPath
    containers:
    - name: web
      volumeMounts: [{name: html, mountPath: /usr/share/nginx/html}, {name: tmp, mountPath: /tmp}]
@@ _res
  spec:
    initContainers:
    - name: init-content            # the INIT container is checked too: no privileged, drop ALL, ...
      resources: {requests: {cpu: 10m, memory: 16Mi}, limits: {cpu: 50m, memory: 32Mi}}
    containers:
    - name: web
      resources: {requests: {cpu: 50m, memory: 64Mi}, limits: {cpu: 200m, memory: 128Mi}}
@@ _probe
  spec:
    containers:
    - name: web
      readinessProbe: {httpGet: {path: /, port: 8080}}
@@ _noauto
  spec:
    automountServiceAccountToken: false
@@ _ns_ok
# do NOT relabel or weaken the namespace $NS (pod-security enforce label and ResourceQuota stay as they are)
@@ _other
# leave $DEP2 alone
@@ dep_ready _serves
kubectl -n $NS rollout status deploy/$DEP
kubectl -n $NS exec deploy/$DEP -c web -- wget -qO- http://127.0.0.1:8080
EOF
}
