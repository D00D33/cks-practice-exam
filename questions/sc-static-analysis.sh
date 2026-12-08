# shellcheck shell=bash
TITLE="Static analysis: fix a Dockerfile, .dockerignore and Deployment manifest"
DOMAIN=SC
POINTS=9
PARAMS=(TAG BASE VAR)
STUDY=("Dockerfile best practices|https://docs.docker.com/develop/develop-images/instructions/" "Pod Security Standards|https://kubernetes.io/docs/concepts/security/pod-security-standards/" "Resource limits|https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/")

q_params() { hex TAG 4; pick BASE ubuntu debian; pick VAR DB_PASSWORD API_SECRET_KEY ADMIN_TOKEN; }

q_setup() {
  mkdir -p "$W"
  cat > "$W/Dockerfile" <<EOF
FROM $BASE:latest
RUN apt-get update && apt-get install -y curl
ENV $VAR=hunter2-$TAG
ADD https://example.com/app-$TAG.tar.gz /app/
COPY . /app
USER root
CMD ["/app/run.sh"]
EOF
  printf '.git\n' > "$W/.dockerignore"
  cat > "$W/deployment.yaml" <<EOF
apiVersion: apps/v1
kind: Deployment
metadata: {name: app-$TAG}
spec:
  replicas: 1
  selector: {matchLabels: {app: app-$TAG}}
  template:
    metadata: {labels: {app: app-$TAG}}
    spec:
      hostPID: true
      containers:
      - name: app
        image: registry.example.com/app:latest
        securityContext:
          privileged: true
        volumeMounts:
        - {name: sock, mountPath: /var/run/docker.sock}
      volumes:
      - name: sock
        hostPath: {path: /var/run/docker.sock}
EOF
}

q_task() {
  cat <<EOF
Review the files in $W (do NOT deploy anything). Fix them so that:

Dockerfile
  - the base image is pinned to a specific version tag (not :latest)
  - no credential is baked into the image (ENV/ARG)
  - nothing is downloaded with ADD from a URL (use COPY of a local file)
  - the final USER is not root

.dockerignore
  - keep the existing entry and additionally exclude the files ".env" and "*.pem"

deployment.yaml
  - the image tag is not :latest (pin e.g. 1.4.2)
  - the container is not privileged, allowPrivilegeEscalation is false,
    runAsNonRoot is true and the root filesystem is read-only
  - cpu and memory limits are set on the container
  - no host namespaces or host paths: remove hostPID and the hostPath volume (and its mount)
EOF
}

_df_from() { local f; f=$(grep -iE '^FROM ' "$W/Dockerfile" | head -1 | awk '{print $2}'); [[ ($f == *:* && $f != *:latest) || $f == *@sha256:* ]]; }
_df_env() { ! grep -iE '^(ENV|ARG) .*(PASS|SECRET|TOKEN|KEY)' "$W/Dockerfile"; }
_df_add() { ! grep -iE '^ADD +https?://' "$W/Dockerfile"; }
_df_user() { local u; u=$(grep -E '^USER ' "$W/Dockerfile" | tail -1 | awk '{print $2}'); [[ -n $u && $u != root && ${u%%:*} != 0 ]]; }
_di() { grep -qx '\.git' "$W/.dockerignore" && grep -qx '\.env' "$W/.dockerignore" && grep -qx '\*\.pem' "$W/.dockerignore"; }
_y_tag() { local i; i=$(grep -E '^ *image:' "$W/deployment.yaml" | head -1 | awk '{print $2}'); [[ $i == *:* && $i != *:latest ]]; }
_y_priv() { ! grep -Eq 'privileged: *true' "$W/deployment.yaml" && grep -Eq 'allowPrivilegeEscalation: *false' "$W/deployment.yaml"; }
_y_ro() { grep -Eq 'runAsNonRoot: *true' "$W/deployment.yaml" && grep -Eq 'readOnlyRootFilesystem: *true' "$W/deployment.yaml"; }
_y_lim() { grep -Eq 'limits:' "$W/deployment.yaml" && awk '/limits:/{f=1} f&&/cpu:/{c=1} f&&/memory:/{m=1} END{exit !(c&&m)}' "$W/deployment.yaml"; }
_y_host() { ! grep -Eq 'hostPID: *true|hostNetwork: *true|hostPath|docker\.sock' "$W/deployment.yaml"; }
q_check() {
  chk 1 "Dockerfile FROM pinned to a tag other than latest" _df_from
  chk 1 "no credential in ENV/ARG" _df_env
  chk 1 "no ADD of a remote URL" _df_add
  chk 1 "final USER is non-root" _df_user
  chk 1 ".dockerignore has .git, .env and *.pem" _di
  chk 1 "deployment image not :latest" _y_tag
  chk 1 "not privileged + allowPrivilegeEscalation: false" _y_priv
  chk 1 "runAsNonRoot: true + readOnlyRootFilesystem: true" _y_ro
  chk 1 "cpu and memory limits set" _y_lim
  chk 1 "hostPID, hostPath volume and mount removed" _y_host
}

q_solution() {
  cat <<EOF
Dockerfile:
  FROM $BASE:$( [[ $BASE == ubuntu ]] && echo 22.04 || echo 12-slim )
  RUN apt-get update && apt-get install -y curl
  # ENV $VAR removed - inject at runtime with a Secret
  COPY app-$TAG.tar.gz /app/          # fetched and checksum-verified in CI, not at build time
  COPY . /app
  RUN useradd -u 10001 app
  USER 10001
  CMD ["/app/run.sh"]
.dockerignore:   .git  .env  *.pem   (one per line)
deployment.yaml: image: registry.example.com/app:1.4.2 ; remove hostPID, volumes and volumeMounts ;
  securityContext: {privileged: false, allowPrivilegeEscalation: false, runAsNonRoot: true, readOnlyRootFilesystem: true}
  resources: {limits: {cpu: 500m, memory: 256Mi}}
EOF
}
