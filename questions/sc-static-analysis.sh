# shellcheck shell=bash
TITLE="Static analysis: scan and fix a Dockerfile, .dockerignore and Deployment manifest"
DOMAIN=SC
TOOLS=(trivy)
TOPICS=(static-analysis dockerfile)
POINTS=9
PARAMS=(TAG BASE VAR VER DIS REQ)
STUDY=("Dockerfile best practices|https://docs.docker.com/develop/develop-images/instructions/" "Pod Security Standards|https://kubernetes.io/docs/concepts/security/pod-security-standards/" "Resource limits|https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/" "Trivy: misconfiguration scanning (trivy config)|https://trivy.dev/latest/docs/scanner/misconfiguration/" "Configure a Security Context|https://kubernetes.io/docs/tasks/configure-pod-container/security-context/")

# REQ = the 8 (of 13) defects that are present this run:
#  Dockerfile: dfF latest base  dfE credential in ENV  dfA ADD of a URL  dfU USER root  dfC chmod 777  dfX EXPOSE 22
#  .dockerignore: di (two entries missing)    Deployment: tag latest  priv privileged  ro writable rootfs/root user  lim no limits  host host namespaces+docker.sock  caps SYS_ADMIN
q_params() {
  hex TAG 4; pick BASE ubuntu debian; pick VAR DB_PASSWORD API_SECRET_KEY ADMIN_TOKEN; pick VER 1.4.2 2.1.0 0.9.7
  pickset DIS 2 .env '*.pem' id_rsa .aws '*.key'
  pickset REQ 8 dfF dfE dfA dfU dfC dfX di tag priv ro lim host caps
}
_pin() { [[ $BASE == ubuntu ]] && echo 22.04 || echo 12-slim; }

q_setup() {
  mkdir -p "$W"; local d1 d2; read -r d1 d2 <<< "$DIS"
  {
    if has REQ dfF; then echo "FROM $BASE:latest"; else echo "FROM $BASE:$(_pin)"; fi
    echo "RUN apt-get update && apt-get install -y curl"
    has REQ dfE && echo "ENV $VAR=hunter2-$TAG"
    if has REQ dfA; then echo "ADD https://example.com/app-$TAG.tar.gz /app/"; else echo "COPY app-$TAG.tar.gz /app/"; fi
    echo "COPY . /app"
    has REQ dfC && echo "RUN chmod -R 777 /app"
    has REQ dfX && echo "EXPOSE 22"
    echo "EXPOSE 8080"
    if has REQ dfU; then echo "USER root"; else echo "RUN useradd -u 10001 app"; echo "USER 10001"; fi
    echo 'CMD ["/app/run.sh"]'
  } > "$W/Dockerfile"
  { echo ".git"; has REQ di || { echo "$d1"; echo "$d2"; }; } > "$W/.dockerignore"
  local tag=$VER sc=() hostlines="" vols="" mounts="" res='        resources: {limits: {cpu: 500m, memory: 256Mi}}'
  has REQ tag && tag=latest
  if has REQ priv; then sc+=("privileged: true"); else sc+=("allowPrivilegeEscalation: false"); fi
  if has REQ ro; then sc+=("readOnlyRootFilesystem: false"); else sc+=("runAsNonRoot: true" "readOnlyRootFilesystem: true"); fi
  if has REQ caps; then sc+=('capabilities: {add: ["SYS_ADMIN"]}'); else sc+=('capabilities: {drop: ["ALL"]}'); fi
  has REQ lim && res=""
  if has REQ host; then hostlines="      hostPID: true"; mounts="        volumeMounts:
        - {name: sock, mountPath: /var/run/docker.sock}"; vols="      volumes:
      - name: sock
        hostPath: {path: /var/run/docker.sock}"; fi
  local scj; scj=$(IFS=,; echo "${sc[*]}" | sed 's/,/, /g')
  {
    cat <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: app-$TAG}
spec:
  replicas: 1
  selector: {matchLabels: {app: app-$TAG}}
  template:
    metadata: {labels: {app: app-$TAG}}
    spec:
EOF
    [[ -n $hostlines ]] && echo "$hostlines"
    echo "      containers:"; echo "      - name: app"; echo "        image: registry.example.com/app:$tag"
    echo "        securityContext: {$scj}"
    [[ -n $res ]] && echo "$res"
    [[ -n $mounts ]] && echo "$mounts"
    [[ -n $vols ]] && echo "$vols"
  } > "$W/deployment.yaml"
}

q_task() {
  local df="" di="" dp="" d1 d2; read -r d1 d2 <<< "$DIS"
  has REQ dfF && df+="  - the base image is pinned to a specific version tag (not :latest)"$'\n'
  has REQ dfE && df+="  - no credential is baked into the image (ENV/ARG)"$'\n'
  has REQ dfA && df+="  - nothing is downloaded with ADD from a URL (use COPY of a local file)"$'\n'
  has REQ dfU && df+="  - the final USER is not root"$'\n'
  has REQ dfC && df+="  - nothing is made world-writable"$'\n'
  has REQ dfX && df+="  - no ssh port is exposed"$'\n'
  has REQ di && di="  - keep the existing entry and additionally exclude the files \"$d1\" and \"$d2\""$'\n'
  has REQ tag && dp+="  - the image tag is not :latest (pin it, e.g. $VER)"$'\n'
  has REQ priv && dp+="  - the container is not privileged and allowPrivilegeEscalation is false"$'\n'
  has REQ ro && dp+="  - runAsNonRoot is true and the root filesystem is read-only"$'\n'
  has REQ lim && dp+="  - cpu and memory limits are set on the container"$'\n'
  has REQ host && dp+="  - no host namespaces or host paths (remove them and anything that uses them)"$'\n'
  has REQ caps && dp+="  - no added capabilities: drop ALL"$'\n'
  cat <<EOF
Three files in $W were handed in for review: Dockerfile, .dockerignore and deployment.yaml.
Scan them with trivy config (do NOT deploy anything) to see what is wrong, then fix the files in
place. Exactly these things must be right afterwards - mind that a scanner reports more than is asked
here and that fixing one line must not break another:

Dockerfile
${df:-  (nothing to change: it must stay as it is)
}
.dockerignore
${di:-  (nothing to change)
}
deployment.yaml
${dp:-  (nothing to change)
}
EOF
}

_df_from() { local f; f=$(grep -iE '^FROM ' "$W/Dockerfile" | head -1 | awk '{print $2}'); [[ ($f == *:* && $f != *:latest) || $f == *@sha256:* ]]; }
_df_env() { ! grep -iE '^(ENV|ARG) .*(PASS|SECRET|TOKEN|KEY)' "$W/Dockerfile"; }
_df_add() { ! grep -iE '^ADD +https?://' "$W/Dockerfile"; }
_df_user() { local u; u=$(grep -E '^USER ' "$W/Dockerfile" | tail -1 | awk '{print $2}'); [[ -n $u && $u != root && ${u%%:*} != 0 ]]; }
_df_chmod() { ! grep -Eq 'chmod.*(777|a\+w|o\+w)' "$W/Dockerfile"; }
_df_exp() { ! grep -Eq '^EXPOSE +.*\b22\b' "$W/Dockerfile"; }
_df_keep() { grep -q '^COPY \. /app' "$W/Dockerfile" && grep -q '^CMD ' "$W/Dockerfile" && grep -q '^FROM ' "$W/Dockerfile"; }
_di() { local d1 d2; read -r d1 d2 <<< "$DIS"; grep -qxF '.git' "$W/.dockerignore" && grep -qxF "$d1" "$W/.dockerignore" && grep -qxF "$d2" "$W/.dockerignore"; }
_y_tag() { local i; i=$(grep -E '^ *image:' "$W/deployment.yaml" | head -1 | awk '{print $2}'); [[ $i == *:* && $i != *:latest ]]; }
_y_priv() { ! grep -Eq 'privileged: *true' "$W/deployment.yaml" && grep -Eq 'allowPrivilegeEscalation: *false' "$W/deployment.yaml"; }
_y_ro() { grep -Eq 'runAsNonRoot: *true' "$W/deployment.yaml" && grep -Eq 'readOnlyRootFilesystem: *true' "$W/deployment.yaml"; }
_y_lim() { grep -Eq 'limits:' "$W/deployment.yaml" && awk '/limits:/{f=1} f&&/cpu:/{c=1} f&&/memory:/{m=1} END{exit !(c&&m)}' "$W/deployment.yaml"; }
_y_host() { ! grep -Eq 'hostPID: *true|hostNetwork: *true|hostPath|docker\.sock' "$W/deployment.yaml"; }
_y_caps() { ! grep -q 'SYS_ADMIN' "$W/deployment.yaml" && grep -Eq 'drop:' "$W/deployment.yaml" && grep -Eq '\bALL\b' "$W/deployment.yaml"; }
_y_keep() { grep -q 'registry.example.com/app' "$W/deployment.yaml" && grep -q '^kind: Deployment' "$W/deployment.yaml"; }
_keep() { _df_keep && _y_keep; }
q_check() {
  local d1 d2; read -r d1 d2 <<< "$DIS"
  has REQ dfF && chk 1 "Dockerfile FROM pinned to a tag other than latest" _df_from
  has REQ dfE && chk 1 "no credential in ENV/ARG" _df_env
  has REQ dfA && chk 1 "no ADD of a remote URL" _df_add
  has REQ dfU && chk 1 "final USER is non-root" _df_user
  has REQ dfC && chk 1 "no world-writable chmod in the Dockerfile" _df_chmod
  has REQ dfX && chk 1 "no EXPOSE 22" _df_exp
  has REQ di && chk 1 ".dockerignore has .git, $d1 and $d2" _di
  has REQ tag && chk 1 "deployment image not :latest" _y_tag
  has REQ priv && chk 1 "not privileged + allowPrivilegeEscalation: false" _y_priv
  has REQ ro && chk 1 "runAsNonRoot: true + readOnlyRootFilesystem: true" _y_ro
  has REQ lim && chk 1 "cpu and memory limits set" _y_lim
  has REQ host && chk 1 "hostPID, hostPath volume and mount removed" _y_host
  has REQ caps && chk 1 "SYS_ADMIN removed, capabilities dropped (ALL)" _y_caps
  chk 1 "the files are still complete (COPY/CMD/FROM kept, Deployment kept)" _keep
}

q_solution() {
  cat <<EOF
@@ *
trivy config $W                 # lists DS/KSV findings; this exam asks only for the defects below
Defects present in this run: $REQ
@@ _df_from
Dockerfile:
  FROM $BASE:$(_pin)                            # no :latest
@@ _df_env
Dockerfile:
  # no ENV $VAR - inject credentials at runtime with a Secret
@@ _df_add _df_keep _keep
Dockerfile:
  COPY app-$TAG.tar.gz /app/                   # not ADD <url>
@@ _df_chmod _df_exp
Dockerfile:
  # no chmod 777, no EXPOSE 22
@@ _df_user
Dockerfile:
  RUN useradd -u 10001 app
  USER 10001
@@ _di
.dockerignore:   .git  $DIS   (one per line)
@@ _y_tag _y_keep
deployment.yaml: image: registry.example.com/app:$VER
@@ _y_host
deployment.yaml: remove hostPID, volumes and volumeMounts
@@ _y_priv _y_ro _y_caps
deployment.yaml:
  securityContext: {allowPrivilegeEscalation: false, runAsNonRoot: true, readOnlyRootFilesystem: true, capabilities: {drop: ["ALL"]}}
@@ _y_lim
deployment.yaml:
  resources: {limits: {cpu: 500m, memory: 256Mi}}
EOF
}
