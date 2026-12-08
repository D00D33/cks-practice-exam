# shellcheck shell=bash
TITLE="Repair, load and enforce an AppArmor profile"
DOMAIN=SH
POINTS=8
PARAMS=(TAG NS POD PROF DIR ERR)
STUDY=("AppArmor in Kubernetes|https://kubernetes.io/docs/tutorials/security/apparmor/" "AppArmor profile language (upstream wiki)|https://gitlab.com/apparmor/apparmor/-/wikis/AppArmor_Core_Policy_Reference" "apparmor_parser / aa-status|https://manpages.ubuntu.com/manpages/jammy/man8/apparmor_parser.8.html")

q_available() { command -v apparmor_parser >/dev/null && command -v aa-status >/dev/null && [[ -d /sys/kernel/security/apparmor ]]; }

q_params() {
  hex TAG 4; pick NS secure sandbox hardened; NS=$NS-$TAG; pick POD guarded locked app-pod
  pick PROF "cks-deny-$TAG" "k8s-$TAG-nowrite"; pick DIR /var/log /home /root; pick ERR comma brace
}

q_setup() {
  mkdir -p "$W"
  {
    echo '#include <tunables/global>'
    echo "profile $PROF flags=(attach_disconnected) {"
    echo '  #include <abstractions/base>'
    echo '  file,'
    echo '  deny /tmp/** w,'
    if [[ $ERR == comma ]]; then echo "  deny $DIR/** w"; else echo "  deny $DIR/** w,"; fi
    [[ $ERR == comma ]] && echo '}'
  } > "$W/$PROF"
  k create ns "$NS"
}
q_cleanup() { apparmor_parser -R "$W/$PROF" 2>/dev/null; default_cleanup; }

q_task() {
  cat <<EOF
Node: $(NODE_NAME) (this node). The AppArmor profile file $W/$PROF is meant to deny all
writes below /tmp and below $DIR, but it was edited by hand and does not load.

  1. Fix the profile file (keep both deny rules) so that it is accepted by apparmor_parser,
     then load it into the kernel.
  2. In namespace $NS create a Pod $POD (image busybox:1.36, command sleep 1d) that runs
     on THIS node and is confined by the profile.
  3. Also create a Pod $POD-free (same image/command) in $NS that is NOT confined by it:
     writing to /tmp must still work there.
EOF
}

_aa_parse() { apparmor_parser -Q "$W/$PROF" && grep -q '/tmp/\*\* w' "$W/$PROF" && grep -q "$DIR/\*\* w" "$W/$PROF"; }
_aa_loaded() { aa-status 2>/dev/null | grep -qw "$PROF"; }
_aa_applied() {
  k -n "$NS" get pod "$POD" -o json | jq -e --arg p "$PROF" '
    (any((.metadata.annotations // {}) | to_entries[]; (.key | startswith("container.apparmor.security.beta.kubernetes.io/")) and .value == "localhost/" + $p))
    or (.spec.securityContext.appArmorProfile.type == "Localhost" and .spec.securityContext.appArmorProfile.localhostProfile == $p)
    or any(.spec.containers[]?; .securityContext.appArmorProfile.type == "Localhost" and .securityContext.appArmorProfile.localhostProfile == $p)'
}
_aa_running() { pod_running "$NS" "$POD" && [[ $(k -n "$NS" get pod "$POD" -o jsonpath='{.spec.nodeName}') == "$(NODE_NAME)" ]]; }
_aa_tmp() { pod_running "$NS" "$POD" && ! k -n "$NS" exec "$POD" -- sh -c 'echo x > /tmp/probe'; }
_aa_dir() { pod_running "$NS" "$POD" && ! k -n "$NS" exec "$POD" -- sh -c "echo x > $DIR/probe"; }
_aa_free() { pod_running "$NS" "$POD-free" && k -n "$NS" exec "$POD-free" -- sh -c 'echo x > /tmp/probe' &&
  ! k -n "$NS" get pod "$POD-free" -o json | grep -qi apparmor; }
q_check() {
  chk 1 "profile file parses and still denies /tmp and $DIR" _aa_parse
  chk 1 "profile $PROF is loaded in the kernel" _aa_loaded
  chk 2 "pod $POD references localhost/$PROF" _aa_applied
  chk 1 "pod $POD Running on $(NODE_NAME)" _aa_running
  chk 1 "write to /tmp inside $POD denied" _aa_tmp
  chk 1 "write to $DIR inside $POD denied" _aa_dir
  chk 1 "$POD-free runs unconfined and can write /tmp" _aa_free
}

q_solution() {
  cat <<EOF
apparmor_parser -Q $W/$PROF        # shows the syntax error ($ERR): rules end with a comma, the profile needs its closing brace
vim $W/$PROF && apparmor_parser -r $W/$PROF && aa-status | grep $PROF
cat <<YAML | kubectl apply -f -
apiVersion: v1
kind: Pod
metadata: {name: $POD, namespace: $NS}
spec:
  nodeName: $(NODE_NAME)
  containers:
  - name: c
    image: busybox:1.36
    command: ["sleep","1d"]
    securityContext:
      appArmorProfile: {type: Localhost, localhostProfile: $PROF}   # k8s >= 1.30
YAML
# older clusters: annotation container.apparmor.security.beta.kubernetes.io/c: localhost/$PROF
kubectl -n $NS run $POD-free --image=busybox:1.36 -- sleep 1d
kubectl -n $NS exec $POD -- touch /tmp/x    # Permission denied
EOF
}
