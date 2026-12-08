# shellcheck shell=bash
TITLE="Mount a Secret as a locked-down file instead of an env var"
DOMAIN=MMV
POINTS=8
PARAMS=(TAG NS DEP DEP2 SECRET KEY FILE MOUNT)
STUDY=("Distribute credentials securely using Secrets|https://kubernetes.io/docs/tasks/inject-data-application/distribute-credentials-secure/" "Secrets: projection and file modes|https://kubernetes.io/docs/concepts/configuration/secret/" "Immutable Secrets|https://kubernetes.io/docs/concepts/configuration/secret/#secret-immutable")

q_params() {
  hex TAG 4; pick NS crm mail checkout auth; NS=$NS-$TAG; pick DEP web-app service mailer; DEP2=$DEP-jobs
  pick SECRET app-secret smtp-creds db-pass; pick KEY password token apikey; pick FILE cred.txt secret.key login.conf
  pick MOUNT /etc/creds /var/run/app-secret /opt/secrets
}

q_setup() {
  k create ns "$NS"
  k -n "$NS" create secret generic "$SECRET" --from-literal="$KEY=s3cr3t-$TAG" --from-literal=unused=do-not-mount
  local d
  for d in "$DEP" "$DEP2"; do cat <<EOF | k apply -f -
apiVersion: apps/v1
kind: Deployment
metadata: {name: $d, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: $d}}
  template:
    metadata: {labels: {app: $d}}
    spec:
      containers:
      - name: main
        image: busybox:1.36
        command: ["sleep","1d"]
        env:
        - name: SECRET_VALUE
          valueFrom: {secretKeyRef: {name: $SECRET, key: $KEY}}
EOF
  done
}

q_task() {
  cat <<EOF
Namespace: $NS. Deployments "$DEP" and "$DEP2" both receive key "$KEY" of Secret "$SECRET"
through an environment variable. Only $DEP is to be fixed ($DEP2 must stay as it is).

For Deployment $DEP:
  1. Remove the environment variable and mount the Secret as a volume at $MOUNT, READ-ONLY.
  2. Project ONLY the key "$KEY" of the Secret, as the file name "$FILE"
     (so the container sees $MOUNT/$FILE and nothing else from the Secret).
  3. The file must have mode 0400.
  4. The Deployment must roll out successfully.
Finally make Secret $SECRET immutable.
EOF
}

_sv() { k -n "$NS" get deploy "$DEP" -o json | jq -e --arg s "$SECRET" --arg k "$KEY" --arg f "$FILE" --arg m "$MOUNT" "$1"; }
_sv_items() { _sv 'any(.spec.template.spec.volumes[]?; .secret.secretName == $s and ((.secret.items // []) | length) == 1 and .secret.items[0].key == $k and .secret.items[0].path == $f)'; }
_sv_mode() { _sv 'any(.spec.template.spec.volumes[]?; .secret.secretName == $s and ((.secret.defaultMode == 256) or (.secret.items[0].mode == 256)))'; }
_sv_mount() { _sv '[.spec.template.spec.volumes[]? | select(.secret.secretName == $s) | .name] as $vn | any(.spec.template.spec.containers[]?.volumeMounts[]?; .mountPath == $m and .readOnly == true and (.name as $n | $vn | index($n)))'; }
_sv_noenv() { _sv 'all(.spec.template.spec.containers[]; ([.env[]? | select(.valueFrom.secretKeyRef != null)] | length == 0) and ((.envFrom // []) | map(select(.secretRef != null)) | length == 0))'; }
_sv_file() { wait_for 45 bash -c "kubectl --request-timeout=10s -n '$NS' exec deploy/$DEP -- sh -c \"[ \\\$(stat -c %a '$MOUNT/$FILE') = 400 ] && [ \\\$(ls '$MOUNT' | wc -l) = 1 ]\""; }
_sv_imm() { [[ $(k -n "$NS" get secret "$SECRET" -o jsonpath='{.immutable}') == true ]]; }
_sv_other() { [[ $(k -n "$NS" get deploy "$DEP2" -o jsonpath='{.metadata.generation}') == 1 ]]; }
q_check() {
  chk 1 "volume projects only key $KEY as $FILE" _sv_items
  chk 1 "file mode 0400 (defaultMode/mode 256)" _sv_mode
  chk 1 "mounted at $MOUNT with readOnly: true" _sv_mount
  chk 1 "no secretKeyRef / secretRef env left in $DEP" _sv_noenv
  chk 1 "$DEP rolled out" dep_ready "$NS" "$DEP"
  chk 1 "in the container: $MOUNT/$FILE is mode 400 and the only file" _sv_file
  chk 1 "Secret $SECRET immutable" _sv_imm
  chk 1 "$DEP2 untouched" _sv_other
}

q_solution() {
  cat <<EOF
kubectl -n $NS edit deploy $DEP
  spec.template.spec:
    volumes:
    - name: creds
      secret:
        secretName: $SECRET
        defaultMode: 0400
        items: [{key: $KEY, path: $FILE}]
    containers[0].volumeMounts: [{name: creds, mountPath: $MOUNT, readOnly: true}]
    # delete the env: SECRET_VALUE entry
kubectl -n $NS patch secret $SECRET -p '{"immutable": true}'
kubectl -n $NS exec deploy/$DEP -- ls -l $MOUNT
EOF
}
