# shellcheck shell=bash
TITLE="Mount a Secret as a locked-down file instead of an env var"
DOMAIN=MMV
TOOLS=(kubectl)
TOPICS=(secrets)
POINTS=8
PARAMS=(TAG NS DEP DEP2 SECRET KEY FILE MOUNT ENVSTYLE REQ)
STUDY=("Distribute credentials securely using Secrets|https://kubernetes.io/docs/tasks/inject-data-application/distribute-credentials-secure/" "Secrets: projection and file modes|https://kubernetes.io/docs/concepts/configuration/secret/" "Immutable Secrets|https://kubernetes.io/docs/concepts/configuration/secret/#secret-immutable" "Configure ServiceAccounts (automountServiceAccountToken)|https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/")

q_params() {
  hex TAG 4; pick NS crm mail checkout auth; NS=$NS-$TAG; pick DEP web-app service mailer; DEP2=$DEP-jobs
  pick SECRET app-secret smtp-creds db-pass; pick KEY password token apikey; pick FILE cred.txt secret.key login.conf
  pick MOUNT /etc/creds /var/run/app-secret /opt/secrets
  pick ENVSTYLE ref from        # ref = one secretKeyRef env var, from = envFrom secretRef (exposes ALL keys)
  pickset REQ 3 items mode ro imm nosa
}

q_setup() {
  k create ns "$NS"
  k -n "$NS" create secret generic "$SECRET" --from-literal="$KEY=s3cr3t-$TAG" --from-literal=unused=do-not-mount
  local d envblk
  if [[ $ENVSTYLE == from ]]; then envblk="        envFrom:
        - secretRef: {name: $SECRET}"
  else envblk="        env:
        - name: SECRET_VALUE
          valueFrom: {secretKeyRef: {name: $SECRET, key: $KEY}}"; fi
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
$envblk
EOF
  done
}

q_task() {
  local n=1
  if [[ $ENVSTYLE == from ]]; then
    echo "Namespace: $NS. Deployments \"$DEP\" and \"$DEP2\" both receive ALL keys of Secret \"$SECRET\"
as environment variables (envFrom). Only $DEP is to be fixed ($DEP2 must stay as it is)."
  else
    echo "Namespace: $NS. Deployments \"$DEP\" and \"$DEP2\" both receive key \"$KEY\" of Secret \"$SECRET\"
through an environment variable. Only $DEP is to be fixed ($DEP2 must stay as it is)."
  fi
  echo
  echo "For Deployment $DEP:"
  echo "  $n. Remove the secret-based environment variable(s) and mount the Secret as a volume at $MOUNT."
  has REQ ro && echo "     The mount must be READ-ONLY."
  if has REQ items; then
    n=$((n+1)); echo "  $n. Project ONLY the key \"$KEY\" of the Secret, as the file name \"$FILE\"
     (so the container sees $MOUNT/$FILE and nothing else from the Secret)."
  else
    echo "     The container must be able to read the value of \"$KEY\" at $MOUNT/$KEY."
  fi
  if has REQ mode; then
    n=$((n+1)); echo "  $n. The secret file must have mode 0400."
  fi
  if has REQ nosa; then
    n=$((n+1)); echo "  $n. The pods must not get a ServiceAccount token mounted."
  fi
  n=$((n+1)); echo "  $n. The Deployment must roll out successfully (check with kubectl exec)."
  has REQ imm && echo "Finally make Secret $SECRET immutable."
  return 0
}

_fn() { if has REQ items; then echo "$FILE"; else echo "$KEY"; fi; }
_sv() { k -n "$NS" get deploy "$DEP" -o json | jq -e --arg s "$SECRET" --arg k "$KEY" --arg f "$FILE" --arg m "$MOUNT" "$1"; }
_sv_items() { _sv 'any(.spec.template.spec.volumes[]?; .secret.secretName == $s and ((.secret.items // []) | length) == 1 and .secret.items[0].key == $k and .secret.items[0].path == $f)'; }
_sv_mode() { _sv 'any(.spec.template.spec.volumes[]?; .secret.secretName == $s and ((.secret.defaultMode == 256) or (.secret.items[0].mode == 256)))'; }
_sv_mount() { _sv '[.spec.template.spec.volumes[]? | select(.secret.secretName == $s) | .name] as $vn | any(.spec.template.spec.containers[]?.volumeMounts[]?; .mountPath == $m and (.name as $n | $vn | index($n)))'; }
_sv_ro() { _sv '[.spec.template.spec.volumes[]? | select(.secret.secretName == $s) | .name] as $vn | any(.spec.template.spec.containers[]?.volumeMounts[]?; .mountPath == $m and .readOnly == true and (.name as $n | $vn | index($n)))'; }
_sv_noenv() { _sv 'all(.spec.template.spec.containers[]; ([.env[]? | select(.valueFrom.secretKeyRef != null)] | length == 0) and ((.envFrom // []) | map(select(.secretRef != null)) | length == 0))'; }
_sv_nosa() { _sv '.spec.template.spec.automountServiceAccountToken == false'; }
# the value is readable from the file (positive control for everything below)
_sv_read() { wait_for 45 bash -c "[[ \$(kubectl --request-timeout=10s -n '$NS' exec deploy/$DEP -- cat '$MOUNT/$(_fn)' 2>/dev/null | tr -d '[:space:]') == 's3cr3t-$TAG' ]]"; }
_sv_file() { wait_for 45 bash -c "kubectl --request-timeout=10s -n '$NS' exec deploy/$DEP -- sh -c \"[ \\\$(stat -c %a '$MOUNT/$(_fn)') = 400 ]\""; }
_sv_only() { wait_for 45 bash -c "kubectl --request-timeout=10s -n '$NS' exec deploy/$DEP -- sh -c \"[ \\\$(ls '$MOUNT' | wc -l) = 1 ]\""; }
_sv_imm() { [[ $(k -n "$NS" get secret "$SECRET" -o jsonpath='{.immutable}') == true ]]; }
_sv_other() { [[ $(k -n "$NS" get deploy "$DEP2" -o jsonpath='{.metadata.generation}') == 1 ]]; }
q_check() {
  has REQ items && chk 1 "volume projects only key $KEY as $FILE" _sv_items
  has REQ mode && chk 1 "file mode 0400 (defaultMode/mode 256)" _sv_mode
  chk 1 "Secret $SECRET mounted at $MOUNT" _sv_mount
  has REQ ro && chk 1 "mount at $MOUNT has readOnly: true" _sv_ro
  chk 1 "no secretKeyRef / secretRef env left in $DEP" _sv_noenv
  has REQ nosa && chk 1 "automountServiceAccountToken: false in the pod template" _sv_nosa
  chk 1 "$DEP rolled out" dep_ready "$NS" "$DEP"
  chk 1 "in the container: $MOUNT/$(_fn) holds the secret value" _sv_read
  has REQ mode && chk 1 "in the container: $MOUNT/$(_fn) is mode 400" _sv_file
  has REQ items && chk 1 "in the container: $MOUNT contains only that one file" _sv_only
  has REQ imm && chk 1 "Secret $SECRET immutable" _sv_imm
  chk 1 "$DEP2 untouched" _sv_other
  return 0
}

q_solution() {
  cat <<EOF
@@ *
# Requirements this run: $REQ   (env style: $ENVSTYLE - with envFrom remove the whole envFrom block)
kubectl -n $NS edit deploy $DEP
@@ _sv_nosa
  spec.template.spec:
    automountServiceAccountToken: false            # only if asked
@@ _sv_mount _sv_ro _sv_items _sv_mode _sv_read _sv_file _sv_only
  spec.template.spec:
    volumes:
    - name: creds
      secret:
        secretName: $SECRET
        defaultMode: 0400                          # only if asked
        items: [{key: $KEY, path: $FILE}]          # only if asked: ONE key, renamed
    containers[0].volumeMounts: [{name: creds, mountPath: $MOUNT, readOnly: true}]   # readOnly only if asked
@@ _sv_noenv
  spec.template.spec:
    # delete the env / envFrom entry that references the Secret
@@ _sv_imm
kubectl -n $NS patch secret $SECRET -p '{"immutable": true}'      # only if asked
@@ dep_ready _sv_read _sv_file _sv_only
kubectl -n $NS rollout status deploy/$DEP
kubectl -n $NS exec deploy/$DEP -- ls -l $MOUNT
@@ _sv_other
# leave $DEP2 alone
EOF
}
