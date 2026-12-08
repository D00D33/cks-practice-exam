# shellcheck shell=bash
TITLE="Write AppArmor profiles from a specification (enforce and complain)"
DOMAIN=SH
POINTS=10
PARAMS=(TAG NS POD POD2 PROF PROF2 WDIR RFILE)
STUDY=("AppArmor in Kubernetes|https://kubernetes.io/docs/tutorials/security/apparmor/" "Restrict a Container's Access to Resources with AppArmor|https://kubernetes.io/docs/tutorials/security/apparmor/#securing-a-pod" "AppArmor profile language (upstream wiki)|https://gitlab.com/apparmor/apparmor/-/wikis/AppArmor_Core_Policy_Reference" "apparmor_parser|https://manpages.ubuntu.com/manpages/jammy/man8/apparmor_parser.8.html")
PROFS=/sys/kernel/security/apparmor/profiles

q_available() { command -v apparmor_parser >/dev/null && [[ -d /sys/kernel/security/apparmor ]]; }

q_params() {
  hex TAG 4; pick NS vault sandbox locked; NS=$NS-$TAG; pick POD strict worker; POD2=$POD-audit
  pick PROF "cks-strict-$TAG" "k8s-lock-$TAG"; PROF2=$PROF-complain
  pick WDIR /var/tmp /var/log /home /root; pick RFILE /etc/passwd /etc/group /etc/hosts
}

q_setup() { k create ns "$NS"; }
q_cleanup() { local p; for p in "$PROF" "$PROF2"; do echo -n "$p" > /sys/kernel/security/apparmor/.remove 2>/dev/null; done; default_cleanup; }

q_task() {
  cat <<EOF
Node: $(NODE_NAME) (this node). Write two AppArmor profiles from this specification, load them
into the kernel, and use them. Where you keep the files is up to you; the profile NAME inside
the file must be exactly the name below.

  Profile $PROF  (ENFORCE mode)
     - no writing anywhere below $WDIR
     - no reading of the file $RFILE
     - the Linux capability chown is denied
     - EVERYTHING else must keep working (e.g. writing to /tmp, reading /etc/hostname)

  Profile $PROF2  (COMPLAIN mode)
     - the same three restrictions, but loaded in complain mode so that violations are
       only logged, not blocked

In namespace $NS create two pods (image busybox:1.36, command sleep 1d), both on THIS node:
  - $POD   confined by $PROF
  - $POD2  confined by $PROF2
EOF
}

_mode() { grep -qE "^$1 \\($2\\)\$" "$PROFS"; }
_applied() { k -n "$NS" get pod "$1" -o json | jq -e --arg p "$2" '
    (any((.metadata.annotations // {}) | to_entries[]; (.key | startswith("container.apparmor.security.beta.kubernetes.io/")) and .value == "localhost/" + $p))
    or (.spec.securityContext.appArmorProfile.type == "Localhost" and .spec.securityContext.appArmorProfile.localhostProfile == $p)
    or any(.spec.containers[]?; .securityContext.appArmorProfile.type == "Localhost" and .securityContext.appArmorProfile.localhostProfile == $p)'; }
_node() { [[ $(k -n "$NS" get pod "$1" -o jsonpath='{.spec.nodeName}') == "$(NODE_NAME)" ]]; }
_run() { pod_running "$NS" "$1" && _node "$1"; }
_x() { k -n "$NS" exec "$1" -- sh -c "$2"; }
_w() { pod_running "$NS" "$POD" && _x "$POD" "touch /tmp/ok-$TAG && ! (echo x > $WDIR/probe-$TAG)"; }
_r() { pod_running "$NS" "$POD" && _x "$POD" "cat /etc/hostname >/dev/null && ! cat $RFILE >/dev/null"; }
_c() { pod_running "$NS" "$POD" && _x "$POD" "touch /tmp/c-$TAG && ! chown 1234 /tmp/c-$TAG"; }
_still() { pod_running "$NS" "$POD" && _x "$POD" "echo x > /tmp/w-$TAG && cat /tmp/w-$TAG >/dev/null && ls / >/dev/null"; }
_cx() { pod_running "$NS" "$POD2" && _x "$POD2" "echo x > $WDIR/probe-$TAG && cat $RFILE >/dev/null && touch /tmp/c2-$TAG && chown 1234 /tmp/c2-$TAG"; }
_p1() { _applied "$POD" "$PROF" && _run "$POD"; }
_p2() { _applied "$POD2" "$PROF2" && _run "$POD2"; }
q_check() {
  chk 1 "profile $PROF is loaded in ENFORCE mode" _mode "$PROF" enforce
  chk 1 "profile $PROF2 is loaded in COMPLAIN mode" _mode "$PROF2" complain
  chk 1 "pod $POD uses localhost/$PROF, Running on this node" _p1
  chk 1 "pod $POD2 uses localhost/$PROF2, Running on this node" _p2
  chk 2 "$POD: writing below $WDIR is blocked (while /tmp works)" _w
  chk 1 "$POD: reading $RFILE is blocked (while /etc/hostname works)" _r
  chk 1 "$POD: chown is blocked by the capability rule" _c
  chk 1 "$POD: normal work still possible (not over-restricted)" _still
  chk 1 "$POD2 (complain): nothing is blocked" _cx
}

q_solution() {
  cat <<EOF
cat > /etc/apparmor.d/$PROF <<'PROFILE'
#include <tunables/global>
profile $PROF flags=(attach_disconnected) {
  #include <abstractions/base>
  file,
  network,
  capability,
  deny $WDIR/** w,
  deny $RFILE r,
  deny capability chown,
}
PROFILE
sed 's/flags=(attach_disconnected)/flags=(attach_disconnected,complain)/; s/profile $PROF /profile $PROF2 /' /etc/apparmor.d/$PROF > /etc/apparmor.d/$PROF2
apparmor_parser -r /etc/apparmor.d/$PROF /etc/apparmor.d/$PROF2
grep -E '$PROF' /sys/kernel/security/apparmor/profiles      # (enforce) / (complain)
kubectl -n $NS apply -f - <<YAML
apiVersion: v1
kind: Pod
metadata: {name: $POD}
spec:
  nodeName: $(NODE_NAME)
  securityContext: {appArmorProfile: {type: Localhost, localhostProfile: $PROF}}
  containers: [{name: c, image: "busybox:1.36", command: ["sleep","1d"]}]
---
apiVersion: v1
kind: Pod
metadata: {name: $POD2}
spec:
  nodeName: $(NODE_NAME)
  securityContext: {appArmorProfile: {type: Localhost, localhostProfile: $PROF2}}
  containers: [{name: c, image: "busybox:1.36", command: ["sleep","1d"]}]
YAML
# clusters older than v1.30: use the annotation container.apparmor.security.beta.kubernetes.io/c: localhost/<profile>
EOF
}
