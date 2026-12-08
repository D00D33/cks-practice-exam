# shellcheck shell=bash
TITLE="AppArmor: a workload that never gets its profile - read the node's profile list and fix the manifest"
DOMAIN=SH
TOOLS=(kubectl)
TOPICS=(apparmor)
POINTS=7
PARAMS=(TAG NS NAME KIND PROF CPLX DB LVL FAULTS NASK ASK)
STUDY=("AppArmor in Kubernetes|https://kubernetes.io/docs/tutorials/security/apparmor/" "Pod securityContext appArmorProfile|https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-v1/#security-context" "aa-status|https://manpages.ubuntu.com/manpages/jammy/man8/aa-status.8.html" "Deployments|https://kubernetes.io/docs/concepts/workloads/controllers/deployment/")

# Static: works on nodes without AppArmor in the kernel (the node's profile list is a saved aa-status output).
q_available() { true; }

# KIND   = Deployment | DaemonSet (the Pod template lives at .spec.template.spec for both)
# LVL    = pod : container web AND initContainer setup run under the profile, set once on the template's pod spec
#          ctr : only container web is confined; the initContainer setup must stay unconfined
# ASK    = 0-2 extra answers to read out of aa-status.txt: count (number of enforce-mode profiles) others (the other cks-* profiles, sorted)
# FAULTS = 3 of 6 mistakes planted in workload.yaml:
#   name   = refers to a profile that is not the enforce-mode one (a complain-mode or not-loaded name)
#   prefix = localhostProfile written as "localhost/NAME" (that prefix only exists in the old annotation)
#   case   = type: localhost (lower case)         key = the field is spelt localHostProfile
#   level  = the securityContext sits next to template.spec instead of inside it
#   scope  = pod mode: initContainer overrides with Unconfined;  ctr mode: the profile is set for the whole pod instead of only web
q_params() {
  hex TAG 4; pick NS vault sandbox locked; NS=$NS-$TAG; pick NAME gateway portal edge; pick KIND Deployment DaemonSet
  PROF=cks-web-$TAG; hex CPLX 4; CPLX=cks-web-$CPLX; hex DB 4; DB=cks-db-$DB
  pick LVL pod ctr
  pickset FAULTS 3 name prefix case key level scope
  rint NASK 0 2; if ((NASK)); then pickset ASK "$NASK" count others; else ASK=none; fi
}

_wl_yaml() {   # $1 = faults to plant (empty = the correct manifest)
  local f=" $1 " nm=$PROF ty=Localhost key=localhostProfile val prof podsec="" ctrsec="" initsec="" tmplsec=""
  [[ $f == *" name "* ]] && nm=$CPLX
  [[ $f == *" case "* ]] && ty=localhost
  [[ $f == *" key "* ]] && key=localHostProfile
  val=$nm; [[ $f == *" prefix "* ]] && val="localhost/$nm"
  prof="{type: $ty, $key: $val}"
  if [[ $f == *" level "* ]]; then tmplsec="      securityContext: {appArmorProfile: $prof}"$'\n'
  elif [[ $LVL == pod ]]; then podsec="      securityContext: {appArmorProfile: $prof}"$'\n'
  else ctrsec="        securityContext: {appArmorProfile: $prof}"$'\n'; fi
  if [[ $f == *" scope "* ]]; then
    if [[ $LVL == pod ]]; then initsec="        securityContext: {appArmorProfile: {type: Unconfined}}"$'\n'
    elif [[ $f != *" level "* ]]; then podsec="      securityContext: {appArmorProfile: $prof}"$'\n'; ctrsec=""; fi
  fi
  printf 'apiVersion: apps/v1\nkind: %s\nmetadata:\n  name: %s\n  namespace: %s\nspec:\n  selector:\n    matchLabels: {app: %s}\n  template:\n    metadata:\n      labels: {app: %s}\n' "$KIND" "$NAME" "$NS" "$NAME" "$NAME"
  printf '%s    spec:\n%s      initContainers:\n      - name: setup\n        image: busybox:1.36\n        command: ["sh", "-c", "true"]\n%s' "$tmplsec" "$podsec" "$initsec"
  printf '      containers:\n      - name: web\n        image: nginx:1.27\n%s' "$ctrsec"
}

_aa_status() {
  cat <<EOF
apparmor module is loaded.
5 profiles are loaded.
3 profiles are in enforce mode.
   $PROF
   $DB
   docker-default
1 profiles are in complain mode.
   $CPLX
0 profiles are in kill mode.
0 profiles are in unconfined mode.
EOF
}
_events() {   # kubelet / API messages that match the planted mistakes
  local f=" $FAULTS "
  [[ $f == *" name "* ]]   && echo "Warning  Failed  kubelet  Error: failed to create containerd task: cannot enforce AppArmor: profile \"$CPLX\" is loaded in complain mode, not enforce mode (see aa-status.txt)"
  [[ $f == *" prefix "* ]] && echo "Warning  Failed  kubelet  Cannot enforce AppArmor: profile \"localhost/...\" is not loaded"
  [[ $f == *" case "* ]]   && echo "Warning  FailedCreate  $KIND  Invalid value: \"localhost\": supported values: \"Localhost\", \"RuntimeDefault\", \"Unconfined\""
  [[ $f == *" key "* ]]    && echo "Warning  FailedCreate  $KIND  unknown field \"spec.template.spec.securityContext.appArmorProfile.localHostProfile\""
  [[ $f == *" level "* ]]  && echo "Warning  FailedCreate  $KIND  unknown field \"spec.template.securityContext\" (the Pod securityContext belongs INSIDE the template's spec)"
  [[ $f == *" scope "* ]]  && echo "Warning  Unhealthy  kubelet  initContainer setup: operation not permitted (confinement does not match the intent)"
  return 0
}

q_setup() { mkdir -p "$W"; _wl_yaml "$FAULTS" > "$W/workload.yaml"; _aa_status > "$W/aa-status.txt"; _events > "$W/events.txt"; }

q_task() {
  cat <<EOF
The $KIND $NAME in namespace $NS never runs under its AppArmor profile. Nothing can be applied on this node
(it has no AppArmor in the kernel), so you work on the files in $W:

  workload.yaml    the manifest of $KIND $NAME (it has the container web and an initContainer setup)
  aa-status.txt    the saved output of aa-status from the node that is supposed to run it
  events.txt       the messages the cluster printed

  1. Find out which profile container web must use: the one loaded in ENFORCE mode whose name starts with
     cks-web-   (read aa-status.txt carefully: there are other, similar names). Write that profile
     name, and nothing else, to $W/profile-name.txt
EOF
  has ASK count && echo "     Also write how many profiles aa-status.txt reports in ENFORCE mode (just the number) to $W/enforce-count.txt"
  has ASK others && echo "     Also write the names of ALL OTHER profiles whose name starts with cks- (every mode), one per line, sorted, to $W/others.txt"
  cat <<EOF
  2. Fix workload.yaml in place so that
EOF
  if [[ $LVL == pod ]]; then
    echo "       - BOTH web and the initContainer setup run under that profile (Localhost), set once for the whole Pod template"
    echo "       - no container may override it"
  else
    echo "       - ONLY container web is confined by that profile (Localhost)"
    echo "       - the initContainer setup is NOT confined by it (it needs unrestricted access during start-up)"
  fi
  cat <<EOF
       - the manifest is valid for the API (field names, value spelling, location)
     Do not change the name, namespace, container names or images, and do not use the deprecated annotation.
EOF
}

_wj() { jq -c . < "$W/workload.yaml" 2>/dev/null || k create --dry-run=client --validate=false -o json -f "$W/workload.yaml" 2>/dev/null; }
_wq() { _wj | jq -e "$@"; }
_EFF='def eff($c): ($c.securityContext.appArmorProfile // .spec.template.spec.securityContext.appArmorProfile);'
_name_ok() {
  [[ $(tr -d '[:space:]' < "$W/profile-name.txt" 2>/dev/null) == "$PROF" ]] || return 1
  if has ASK count; then [[ $(tr -d '[:space:]' < "$W/enforce-count.txt" 2>/dev/null) == 3 ]] || return 1; fi
  if has ASK others; then [[ $(grep -v '^[[:space:]]*$' "$W/others.txt" 2>/dev/null | tr -d ' \r' | tr '\n' ' ') == "$(printf '%s\n%s\n' "$CPLX" "$DB" | sort | tr '\n' ' ')" ]] || return 1; fi
}
_web_ok() { _wq --arg p "$PROF" "$_EFF"' (.spec.template.spec.containers[]? | select(.name == "web")) as $c | eff($c) | .type == "Localhost" and .localhostProfile == $p'; }
_init_ok() {
  if [[ $LVL == pod ]]; then
    _wq --arg p "$PROF" "$_EFF"' (.spec.template.spec.initContainers[]? | select(.name == "setup")) as $c | eff($c) | .type == "Localhost" and .localhostProfile == $p'
  else
    _wq "$_EFF"' (.spec.template.spec.initContainers[]? | select(.name == "setup")) as $c | eff($c) == null'
  fi
}
_valid_api() {
  _wq '[.spec.template.spec.securityContext.appArmorProfile?, (.spec.template.spec.containers[]?.securityContext.appArmorProfile?), (.spec.template.spec.initContainers[]?.securityContext.appArmorProfile?)] | map(select(. != null))
    | length > 0 and all(.[]; (keys - ["type", "localhostProfile"] | length == 0) and
        ((.type == "Localhost" and ((.localhostProfile // "") | test("^[^/]+$"))) or ((.type == "RuntimeDefault" or .type == "Unconfined") and (has("localhostProfile") | not))))'
}
_placed() { _wq '(.spec.template | has("securityContext") | not) and ((.spec.template.metadata.annotations // {}) | keys | map(select(startswith("container.apparmor"))) | length == 0)'; }
_intact() {
  _wq --arg n "$NAME" --arg ns "$NS" --arg k "$KIND" '.kind == $k and .metadata.name == $n and .metadata.namespace == $ns
    and ([.spec.template.spec.containers[] | [.name, .image]] == [["web","nginx:1.27"]])
    and ([.spec.template.spec.initContainers[] | [.name, .image]] == [["setup","busybox:1.36"]])'
}

q_check() {
  chk 1 "the answer files are right (profile-name.txt = the enforce-mode cks-web profile $PROF$(has ASK count && echo ", enforce-count.txt")$(has ASK others && echo ", others.txt"))" _name_ok
  chk 2 "container web uses Localhost profile $PROF" _web_ok
  if [[ $LVL == pod ]]; then chk 1 "initContainer setup runs under $PROF too (no override)" _init_ok
  else chk 1 "initContainer setup is not confined by the profile" _init_ok; fi
  chk 1 "every appArmorProfile is valid (type spelling, localhostProfile = bare name, no unknown fields)" _valid_api
  chk 1 "the profile is set inside the Pod template's spec (not next to it), no annotation" _placed
  chk 1 "name, namespace, kind, container names and images unchanged" _intact
}

q_solution() {
  cat <<EOF
@@ _name_ok
cat $W/aa-status.txt        # enforce: $PROF, $DB, docker-default - complain: $CPLX
echo $PROF > $W/profile-name.txt        # (enforce-count.txt: the number under "profiles are in enforce mode"; others.txt: the other cks-* names, sorted)
@@ _web_ok _init_ok _valid_api _placed _intact
# faults planted here: $FAULTS
#   name = refers to the complain-mode profile $CPLX      prefix = "localhost/NAME" is annotation syntax, the field takes the bare name
#   case = Localhost is case-sensitive   key = localhostProfile   level = securityContext goes INSIDE template.spec
#   scope = a container-level appArmorProfile overrides the pod-level one (initContainer Unconfined); pod-level confines every container
# the corrected workload.yaml:
EOF
  _wl_yaml ""
}
