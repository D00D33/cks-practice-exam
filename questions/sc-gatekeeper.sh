# shellcheck shell=bash
TITLE="OPA Gatekeeper: write, fix and read constraints (ConstraintTemplate, Constraint, audit)"
DOMAIN=SC
TOOLS=(kubectl)
TOPICS=(admission gatekeeper opa)
POINTS=10
PARAMS=(TAG MODE POLICY NS NS2 NS3 KIND TPL CON CON2 DECK DECT DECC LBL LBL2 SUBJ SEL ZK ZV REG ACT FAULT REQ PODS VIOL STRAY)
HILITE=(enforcementAction namespaceSelector excludedNamespaces deny dryrun warn status.violations)
STUDY=("Gatekeeper: how to use constraints and templates|https://open-policy-agent.github.io/gatekeeper/website/docs/howto/" "Gatekeeper: ConstraintTemplates (target, crd, rego, parameters schema)|https://open-policy-agent.github.io/gatekeeper/website/docs/constrainttemplates/" "Gatekeeper: Constraints (match, enforcementAction)|https://open-policy-agent.github.io/gatekeeper/website/docs/howto/#constraints" "Gatekeeper: audit and violations|https://open-policy-agent.github.io/gatekeeper/website/docs/violations/" "Kubernetes: dynamic admission control|https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/")

# Offered only where Gatekeeper is installed (install.sh --with-gatekeeper, or your own install): the CRD and a ready controller-manager.
q_available() { k get crd constrainttemplates.templates.gatekeeper.sh >/dev/null 2>&1 && k -n gatekeeper-system get deploy gatekeeper-controller-manager -o json 2>/dev/null | jq -e '(.status.availableReplicas // 0) >= 1' >/dev/null 2>&1; }

# MODE   labels   = write a Constraint for an installed template        fix = a policy that does not work (broken manifest files, or a wrong template/constraint)
#        rego     = complete the Rego of a template file, apply it, then write the Constraint
#        dryrun   = a constraint that only audits and matches too much: deny + narrow to env=...     evidence = read the audit violations
# POLICY labels (required labels) | registry (allowed image prefix) | priv (no privileged) | limits (cpu+memory limits)
# KIND/TPL: Constraint kind = fixed prefix + TAG in capitals (kind names are PascalCase, the template name is its lowercase), so runs never clash.
# SUBJ ns|pod|deploy (only MODE labels uses ns/deploy)   SEL name|label (how the scope is selected)   FAULT (MODE fix):
#   target kindname syntax = the template file does not apply/compile (a webhook refuses it)   noparams logic = template in the cluster is wrong   cmatch = the Constraint's match is wrong
# REQ    labels: two|msg   fix/rego/dryrun: msg|none   evidence: count|deny      PODS/VIOL/STRAY: planted pods, the violating ones, a violating pod outside the scope
q_params() {
  hex TAG 4; MODE=''; pick MODE labels fix rego dryrun evidence
  if [[ $MODE == labels ]]; then POLICY=labels; else pick POLICY labels registry priv limits; fi
  case $POLICY in labels) KIND=K8sRequiredLabels ;; registry) KIND=K8sAllowedRepos ;; priv) KIND=K8sNoPrivileged ;; *) KIND=K8sRequiredLimits ;; esac
  KIND=$KIND${TAG^^}; TPL=${KIND,,}; DECK=K8sAuditOwner${TAG^^}; DECT=${DECK,,}; DECC=owner-audit-$TAG
  case $POLICY in
    labels) pick CON require-labels must-have-owner label-policy ;; registry) pick CON allowed-repos trusted-registry only-corp-images ;;
    priv) pick CON no-privileged deny-privileged ;; *) pick CON require-limits resource-limits ;;
  esac
  CON=$CON-$TAG; CON2=$CON-staging
  pick NSB payments shop orders billing; NS=$NSB-$TAG; NS2=sandbox-$TAG; NS3=$NSB-api-$TAG
  pick LBL owner team cost-center; pick LBL2 data-class env-type app-tier
  pick REG registry.corp.local registry.internal:5000 images.company.io
  SUBJ=pod; SEL=name; pick ZK zone project stage; pick ZV atlas orion helios; ZV=$ZV-$TAG
  ACT=deny; FAULT=-; REQ=-; PODS=-; VIOL=-; STRAY=-
  case $MODE in
    labels) pick SUBJ ns pod deploy; pick SEL name label; [[ $SUBJ == ns ]] && SEL=label; pickset REQ 1 two msg ;;
    fix) pick REQ msg none
      case $POLICY in labels | registry) pick FAULT target syntax kindname noparams logic cmatch ;; *) pick FAULT target syntax kindname logic cmatch ;; esac ;;
    rego) pick REQ msg none ;;
    dryrun) pick REQ msg none; pick ACT dryrun warn; ZK=env; pick ZV prod production; SEL=label ;;
    evidence)
      pick REQ count deny; if [[ $REQ == deny ]]; then pick ACT dryrun warn; else pick ACT deny warn dryrun; fi
      [[ $POLICY == registry ]] && REG=registry.k8s.io
      local pool=(web api worker cache db queue batch cron proxy mailer) n; shuffle pool; PODS="${pool[*]:0:5}"
      rint n 2 3; pickset VIOL "$n" $PODS; STRAY=stray-$TAG ;;
  esac
}

# ---------------------------------------------------------------- manifests
_gk_sk() { case $SUBJ in ns) echo Namespace ;; deploy) echo Deployment ;; *) echo Pod ;; esac; }
_gk_sg() { if [[ $SUBJ == deploy ]]; then echo apps; else echo ""; fi; }

# _gk_rego POLICY FAULT   (FAULT: none | todo = unfinished rule | logic = planted bug | syntax = missing closing brace)
_gk_rego() {
  local p=$1 f=${2:-none} i
  case $p in
    labels)
      echo 'violation[{"msg": msg, "details": {"missing_labels": missing}}] {'
      echo '  provided := {l | input.review.object.metadata.labels[l]}'
      echo '  required := {l | l := input.parameters.labels[_]}'
      case $f in
        todo) echo '  # TODO: missing = the required labels that are not provided; violate only when at least one is missing'; echo '  missing := set()' ;;
        logic) echo '  missing := provided - required'; echo '  count(missing) > 0' ;;
        *) echo '  missing := required - provided'; echo '  count(missing) > 0' ;;
      esac
      echo '  msg := sprintf("you must provide labels: %v", [missing])' ;;
    registry)
      echo 'violation[{"msg": msg}] {'
      echo '  container := input.review.object.spec.containers[_]'
      case $f in
        todo) echo '  # TODO: violate only when the image is not allowed (helper below: image_allowed)' ;;
        logic) echo '  not startswith(container.image, "quay.io/")' ;;
        *) echo '  not image_allowed(container.image)' ;;
      esac
      echo '  msg := sprintf("container <%v> uses image <%v>, allowed prefixes: %v", [container.name, container.image, input.parameters.repos])' ;;
    priv)
      echo 'violation[{"msg": msg}] {'
      echo '  container := input.review.object.spec.containers[_]'
      case $f in
        todo) echo '  # TODO: violate only when this container runs privileged' ;;
        logic) echo '  container.securityContext.privileged == "true"' ;;
        *) echo '  container.securityContext.privileged == true' ;;
      esac
      echo '  msg := sprintf("privileged container <%v> is not allowed", [container.name])' ;;
    limits)
      for i in memory cpu; do
        echo 'violation[{"msg": msg}] {'
        echo '  container := input.review.object.spec.containers[_]'
        case $f in
          todo) echo "  # TODO: violate only when this container has no $i limit" ;;
          logic) echo "  not container.resources.limit.$i" ;;
          *) echo "  not container.resources.limits.$i" ;;
        esac
        echo "  msg := sprintf(\"container <%v> has no $i limit\", [container.name])"
        [[ $i == memory ]] && echo '}'
      done ;;
  esac
  if [[ $f == syntax ]]; then echo ''; else echo '}'; fi
  if [[ $p == registry ]]; then echo 'image_allowed(image) {'; echo '  startswith(image, input.parameters.repos[_])'; echo '}'; fi
}

# _gk_tpl_yaml NAME KIND POLICY FAULT  (FAULT: none todo logic syntax | target = wrong target | kindname = kind != name | noparams = no parameters schema)
_gk_tpl_yaml() {
  local name=$1 kind=$2 p=$3 f=$4 target=admission.k8s.gatekeeper.sh rf=$4
  case $f in target | kindname | noparams) rf=none ;; esac
  [[ $f == target ]] && target=admission.k8s.gatekeeper.io
  [[ $f == kindname ]] && kind=${kind%"${TAG^^}"}
  printf 'apiVersion: templates.gatekeeper.sh/v1\nkind: ConstraintTemplate\nmetadata:\n  name: %s\nspec:\n  crd:\n    spec:\n      names:\n        kind: %s\n' "$name" "$kind"
  if [[ $f != noparams ]]; then
    case $p in
      labels) printf '      validation:\n        openAPIV3Schema:\n          type: object\n          properties:\n            labels:\n              type: array\n              items:\n                type: string\n' ;;
      registry) printf '      validation:\n        openAPIV3Schema:\n          type: object\n          properties:\n            repos:\n              type: array\n              items:\n                type: string\n' ;;
    esac
  fi
  printf '  targets:\n    - target: %s\n      rego: |\n' "$target"
  _gk_rego "$p" "$rf" | sed 's/^/        /'
}

# _gk_con_yaml NAME KIND ACTION SCOPE [APIGROUP]    SCOPE: name = namespaces [NS] | sel = namespaceSelector ZK=ZV | all | ns2 = namespaces [NS2]
_gk_con_yaml() {
  local name=$1 kind=$2 act=$3 scope=$4 grp k; grp=${5-$(_gk_sg)}; k=$(_gk_sk)
  printf 'apiVersion: constraints.gatekeeper.sh/v1beta1\nkind: %s\nmetadata:\n  name: %s\nspec:\n  enforcementAction: %s\n  match:\n    kinds:\n    - apiGroups: ["%s"]\n      kinds: ["%s"]\n' "$kind" "$name" "$act" "$grp" "$k"
  case $scope in
    name) printf '    namespaces: ["%s"]\n' "$NS" ;;
    ns2) printf '    namespaces: ["%s"]\n' "$NS2" ;;
    sel) printf '    namespaceSelector:\n      matchLabels: {%s: %s}\n' "$ZK" "$ZV" ;;
  esac
  case $POLICY in
    labels) printf '  parameters:\n    labels: ["%s"%s]\n' "$LBL" "$(has REQ two && printf ', "%s"' "$LBL2")" ;;
    registry) printf '  parameters:\n    repos: ["%s/"]\n' "$REG" ;;
  esac
}
_gk_decoy_con() { printf 'apiVersion: constraints.gatekeeper.sh/v1beta1\nkind: %s\nmetadata:\n  name: %s\nspec:\n  enforcementAction: dryrun\n  match:\n    kinds:\n    - apiGroups: [""]\n      kinds: ["Namespace"]\n    namespaces: ["%s"]\n  parameters:\n    labels: ["audit-note"]\n' "$DECK" "$DECC" "$NS2"; }

# probes: _gk_obj WHICH NAMESPACE ZONE   WHICH = good | bad | half(the first of two labels, or cpu limit missing)
_gk_obj() {
  local w=$1 ns=$2 zone=${3:-} lab="app: probe" img="registry.k8s.io/pause:3.9" sec="" res="" name="gkp-$RANDOM-$TAG"
  case $POLICY in
    labels) [[ $w == bad ]] || lab+=", \"$LBL\": x"; if [[ $w == good ]] && has REQ two; then lab+=", \"$LBL2\": y"; fi ;;
    registry) if [[ $w == bad ]]; then img=docker.io/library/nginx:1.25; else img=$REG/app:1.0; fi ;;
    priv) [[ $w == bad ]] && sec=', securityContext: {privileged: true}' ;;
    limits) case $w in good) res=', resources: {limits: {cpu: 100m, memory: 64Mi}}' ;; half) res=', resources: {limits: {memory: 64Mi}}' ;; esac ;;
  esac
  case $SUBJ in
    pod) printf 'apiVersion: v1\nkind: Pod\nmetadata: {name: %s, namespace: %s, labels: {%s}}\nspec:\n  containers:\n  - {name: c, image: "%s"%s%s}\n' "$name" "$ns" "$lab" "$img" "$sec" "$res" ;;
    deploy) printf 'apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: %s, namespace: %s, labels: {%s}}\nspec:\n  replicas: 1\n  selector: {matchLabels: {app: probe}}\n  template:\n    metadata: {labels: {app: probe}}\n    spec:\n      containers:\n      - {name: c, image: "%s"}\n' "$name" "$ns" "$lab" "$img" ;;
    ns) [[ -n $zone ]] && lab+=", \"$ZK\": \"$ZV\""; printf 'apiVersion: v1\nkind: Namespace\nmetadata: {name: %s, labels: {%s}}\n' "$name" "$lab" ;;
  esac
}
# _gk_probe WHICH WHERE   WHERE = in (the scoped namespace / a Namespace carrying ZK=ZV) | in3 | out (NS2 / a Namespace without the label) | sys (kube-system)
_gk_probe() {
  local ns zone=""
  case $2 in in) ns=$NS; zone=1 ;; in3) ns=$NS3; zone=1 ;; out) ns=$NS2 ;; sys) ns=kube-system ;; esac
  _gk_obj "$1" "$ns" "$zone"
}
_gk_acc() { _gk_probe "$1" "$2" | k create --dry-run=server -f - >/dev/null 2>&1; }                   # admitted
_gk_ref() { local out; out=$(_gk_probe "$1" "$2" | k create --dry-run=server -f - 2>&1) && return 1; [[ $out == *"[$CON]"* ]]; }   # refused by THIS constraint

# ---------------------------------------------------------------- setup
_gk_crd_wait() { local i; for ((i = 0; i < 45; i++)); do k get crd "${1,,}.constraints.gatekeeper.sh" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }
_gk_apply() { local i; for ((i = 0; i < 30; i++)); do k apply --validate=false -f "$1" && return 0; sleep 2; done; return 1; }   # Gatekeeper is eventually consistent: retry (no validation: the planted noparams template has no schema, so parameters would be refused as unknown fields instead of pruned)
_gk_rec() { echo "$1 $2 $(k get "$1" "$2" -o json | jq -r '.metadata.generation')" >> "$W/.gens"; }
_gk_install() { _gk_tpl_yaml "$TPL" "$KIND" "$POLICY" "$1" > "$W/.t.yaml" && _gk_apply "$W/.t.yaml" && _gk_crd_wait "$KIND"; }
_gk_pod() {   # _gk_pod NAME NAMESPACE BAD(0|1)   a planted pod for the evidence mode
  local lab="app: $1" img="busybox:1.36" cmd=', command: ["sleep", "1d"]' sec="" res=""
  case $POLICY in
    labels) [[ $3 == 1 ]] || lab+=", \"$LBL\": x" ;;
    registry) if [[ $3 == 1 ]]; then img=docker.io/library/busybox:1.36; else img=registry.k8s.io/pause:3.9; cmd=""; fi ;;
    priv) [[ $3 == 1 ]] && sec=', securityContext: {privileged: true}' ;;
    limits) if [[ $3 == 0 ]]; then res=', resources: {limits: {cpu: 50m, memory: 32Mi}}'; elif ((${#1} % 2)); then res=', resources: {limits: {memory: 32Mi}}'; fi ;; esac
  printf 'apiVersion: v1\nkind: Pod\nmetadata: {name: %s, namespace: %s, labels: {%s}}\nspec:\n  containers:\n  - {name: c, image: "%s"%s%s%s}\n---\n' "$1" "$2" "$lab" "$img" "$cmd" "$sec" "$res"
}

q_setup() {
  mkdir -p "$W"; : > "$W/.gens"
  k create ns "$NS"; k create ns "$NS2"
  [[ $SEL == label && $SUBJ != ns ]] && { k label ns "$NS" "$ZK=$ZV" --overwrite; k label ns "$NS2" "$ZK=other" --overwrite; }
  # a template + constraint of somebody else: must stay untouched
  _gk_tpl_yaml "$DECT" "$DECK" labels none > "$W/.d.yaml" && _gk_apply "$W/.d.yaml" && _gk_crd_wait "$DECK" || return 1
  _gk_decoy_con > "$W/.dc.yaml"; _gk_apply "$W/.dc.yaml"
  _gk_rec constrainttemplate "$DECT"; _gk_rec "$DECK" "$DECC"
  case $MODE in
    labels) _gk_install none || return 1; _gk_rec constrainttemplate "$TPL" ;;
    fix)
      _gk_con_yaml "$CON" "$KIND" deny name > "$W/constraint.yaml"
      case $FAULT in
        target | syntax | kindname) _gk_tpl_yaml "$TPL" "$KIND" "$POLICY" "$FAULT" > "$W/template.yaml" ;;
        noparams | logic) _gk_install "$FAULT" || return 1; _gk_apply "$W/constraint.yaml" ;;
        cmatch) _gk_install none || return 1; _gk_con_yaml "$CON" "$KIND" deny name apps > "$W/.c.yaml"; _gk_apply "$W/.c.yaml" ;;
      esac
      [[ -s $W/template.yaml ]] || rm -f "$W/constraint.yaml" ;;
    rego) _gk_tpl_yaml "$TPL" "$KIND" "$POLICY" todo > "$W/template.yaml" ;;
    dryrun)
      k label ns "$NS" "$ZK=$ZV" --overwrite; k label ns "$NS2" "$ZK=dev" --overwrite
      k create ns "$NS3"; k label ns "$NS3" "$ZK=$ZV" --overwrite
      _gk_install none || return 1; _gk_rec constrainttemplate "$TPL"
      _gk_con_yaml "$CON" "$KIND" "$ACT" all > "$W/.c.yaml"; _gk_apply "$W/.c.yaml"
      _gk_con_yaml "$CON2" "$KIND" dryrun ns2 > "$W/.c2.yaml"; _gk_apply "$W/.c2.yaml"; _gk_rec "$KIND" "$CON2" ;;
    evidence)
      _gk_install none || return 1; _gk_rec constrainttemplate "$TPL"
      local p i=0 bad
      { for p in $PODS; do bad=0; has VIOL "$p" && bad=1; _gk_pod "$p" "$NS" "$bad"; done; _gk_pod "$STRAY" "$NS2" 1; } > "$W/.pods.yaml"
      k apply -f "$W/.pods.yaml"
      _gk_con_yaml "$CON" "$KIND" "$ACT" name > "$W/.c.yaml"; _gk_apply "$W/.c.yaml"
      [[ $REQ == count ]] && _gk_rec "$KIND" "$CON" ;;
  esac
  return 0
}
q_cleanup() {
  local o
  for o in $(k get constraints -o name 2>/dev/null | grep -- "-$TAG\$"); do k delete "$o" --ignore-not-found --wait=false; done
  for o in $(k get constrainttemplate -o name 2>/dev/null | grep -i -- "$TAG"); do k delete "$o" --ignore-not-found --wait=false; done
  k delete ns "$NS2" "$NS3" --ignore-not-found --wait=false
  default_cleanup
}

# ---------------------------------------------------------------- task
_gk_rule() {
  case $POLICY in
    labels) echo "every $(_gk_sk) must carry the label $LBL$(has REQ two && echo " and the label $LBL2") (any value)" ;;
    registry) echo "every container image must start with $REG/" ;;
    priv) echo "no container may run privileged (securityContext.privileged: true)" ;;
    limits) echo "every container must set both a cpu limit and a memory limit" ;;
  esac
}
_gk_pars() {
  case $POLICY in
    labels) echo "parameters.labels: [$LBL$(has REQ two && echo ", $LBL2")]" ;;
    registry) echo "parameters.repos: [\"$REG/\"]" ;;
    *) echo "no parameters" ;;
  esac
}
_gk_extra() {
  has REQ msg && echo "  - Run a dry-run create (kubectl create --dry-run=server -f ...) of an object that $CON refuses and save the API server's error message to
    $W/denial.txt."
  return 0
}
q_task() {
  cat <<EOF
OPA Gatekeeper is installed in this cluster (namespace gatekeeper-system). Use kubectl; check your work with
dry-run creates (--dry-run=server): the webhook answers them like real requests. Everything is cluster-wide state,
so only touch what the task names. Gatekeeper reconciles asynchronously: a new template or constraint can need a
few seconds (and a retry) before it exists or is enforced.

EOF
  case $MODE in
    labels)
      local scope kd
      case $SEL$SUBJ in
        labelns) scope="only Namespaces that carry the label $ZK=$ZV (every other Namespace must stay unaffected)" ;;
        name*) scope="only in namespace $NS (the namespaces $NS2 and kube-system must stay unaffected)" ;;
        *) scope="only in namespaces that carry the label $ZK=$ZV ($NS has it, $NS2 does not; kube-system must stay unaffected)" ;;
      esac
      kd=$(_gk_sk); [[ $SUBJ == deploy ]] && kd="Deployment (apiGroup apps)"
      cat <<EOF
The ConstraintTemplate $TPL (Constraint kind $KIND) is already installed: it reports every object that lacks one
of the labels listed in parameters.labels.

  1. Create a Constraint of kind $KIND named $CON that matches $kd objects: $scope.
     It must require the label $LBL$(has REQ two && echo " AND the label $LBL2") (parameters.labels) and DENY (enforcementAction deny) objects without
     $(has REQ two && echo "them" || echo "it").
$(_gk_extra)
Leave the template and all other templates/constraints in the cluster as they are.
EOF
      ;;
    fix)
      case $FAULT in
        target | syntax | kindname)
          cat <<EOF
A colleague prepared a Gatekeeper policy for namespace $NS: "$(_gk_rule)" (for Pods). Two manifests:
  - $W/template.yaml    ConstraintTemplate $TPL (Constraint kind $KIND)
  - $W/constraint.yaml  Constraint $CON of kind $KIND (deny, namespace $NS only)
Applying them does not produce a working policy. Find out why and get it working: afterwards $TPL must be created
(kubectl get constrainttemplate $TPL), $CON must exist with the manifest's intent (kind $KIND, deny, namespace $NS only)
and the policy must really hold in $NS. Do not turn it into a different policy.
$(_gk_extra)
Leave all other templates/constraints in the cluster as they are.
EOF
          ;;
        *)
          cat <<EOF
Namespace $NS is protected by a Gatekeeper policy: "$(_gk_rule)" (for Pods). ConstraintTemplate $TPL and Constraint $CON
(kind $KIND, deny, namespace $NS only) are installed, but the policy does not behave as specified. Find the defect (in the
template or in the constraint) and fix it, keeping the intent: $CON stays a deny constraint of kind $KIND for namespace $NS
only (Pods in $NS2 and kube-system are not affected). Check with dry-run creates of compliant and non-compliant Pods.
$(_gk_extra)
Leave all other templates/constraints in the cluster as they are.
EOF
          ;;
      esac
      ;;
    rego)
      cat <<EOF
Policy for namespace $NS: "$(_gk_rule)" (for Pods).
$W/template.yaml holds the ConstraintTemplate $TPL (Constraint kind $KIND), but the Rego violation rule is not finished
(see the TODO).$([[ $POLICY == labels || $POLICY == registry ]] && echo " The template already declares its parameters ($(_gk_pars)).")

  1. Finish the Rego so the rule fires exactly for Pods that break the policy, and apply the template.
  2. Create a Constraint of kind $KIND named $CON that matches Pods in namespace $NS only (kube-system and every other
     namespace stay unaffected)$([[ $POLICY == labels || $POLICY == registry ]] && echo ", with $(_gk_pars),") and DENY violations (enforcementAction deny).
$(_gk_extra)
Leave all other templates/constraints in the cluster as they are.
EOF
      ;;
    dryrun)
      cat <<EOF
Constraint $CON (kind $KIND, template $TPL) is meant to enforce "$(_gk_rule)" on Pods, but at the moment it only
audits ($ACT) and it matches Pods in EVERY namespace.

  1. Change $CON so that violating Pods are DENIED (enforcementAction deny).
  2. Restrict it to Pods in namespaces that carry the label $ZK=$ZV (the namespaces $NS and $NS3 have it, $NS2 has $ZK=dev;
     kube-system must not be affected).
Constraint $CON2 (same kind) belongs to another team: leave it exactly as it is, and do not touch the template.
$(_gk_extra)
EOF
      ;;
    evidence)
      cat <<EOF
The Constraint $CON (kind $KIND) audits "$(_gk_rule)" for Pods in namespace $NS. Pods already run there, some of them
violate it ($([[ $REQ == deny ]] && echo "the constraint only audits ($ACT)" || echo "enforcementAction is $ACT - do not change it")). Gatekeeper's audit controller records what it finds in the constraint's
status (status.violations); the first audit after the constraint was created can take 1-2 minutes.

  1. Write the names of ALL Pods in $NS that violate the constraint to $W/violations.txt, one name per line, nothing else.
     (Pods outside the constraint's scope are not violations of this constraint.)
EOF
      has REQ count && echo "  2. Write how many Pods that is to $W/count.txt. Do not modify $CON."
      has REQ deny && echo "  2. Change $CON to DENY new violating Pods (enforcementAction deny); it must stay limited to namespace $NS."
      ;;
  esac
}

# ---------------------------------------------------------------- checks
_gk_con() { k get "$KIND" "$CON" -o json; }
_gk_tpl_ok() { k get constrainttemplate "$TPL" -o json | jq -e --arg k "$KIND" '.status.created == true and .spec.crd.spec.names.kind == $k and any(.spec.targets[]; .target == "admission.k8s.gatekeeper.sh")' && k get crd "${KIND,,}.constraints.gatekeeper.sh"; }
_gk_con_kind() {
  _gk_con | jq -e --arg g "$(_gk_sg)" --arg k "$(_gk_sk)" '.spec.match.kinds | any(.[]; ((.kinds // []) | any(. == $k or . == "*")) and ((.apiGroups // ["*"]) | any(. == $g or . == "*")))'
}
_gk_con_params() {
  case $POLICY in
    labels) _gk_con | jq -e --arg a "$LBL" --arg b "$(has REQ two && echo "$LBL2" || echo "$LBL")" '(.spec.parameters.labels // []) | (index($a) != null) and (index($b) != null)' ;;
    registry) _gk_con | jq -e --arg r "$REG" '(.spec.parameters.repos // []) | any(.[]; startswith($r))' ;;
  esac
}
_gk_con_act() { _gk_con | jq -e '(.spec.enforcementAction // "deny") == "deny"'; }
_gk_denied() { wait_for 60 _gk_ref bad in && _gk_acc good in; }
_gk_allowed() { _gk_con >/dev/null && _gk_acc good in; }
_gk_half() { wait_for 30 _gk_ref half in && _gk_acc good in; }
_gk_scope() {
  wait_for 20 _gk_ref bad in || return 1
  _gk_acc bad out || return 1
  [[ $SUBJ == ns ]] || _gk_acc bad sys || return 1
  [[ $MODE != dryrun ]] || _gk_ref bad in3
}
_gk_keep() {
  [[ -s $W/.gens ]] || return 1
  local kind name gen
  while read -r kind name gen; do [[ $(k get "$kind" "$name" -o json | jq -r '.metadata.generation') == "$gen" ]] || return 1; done < "$W/.gens"
}
_gk_msg() { [[ -s $W/denial.txt ]] && grep -q "\[$CON\]" "$W/denial.txt" && grep -q 'denied the request' "$W/denial.txt"; }
_gk_ev_lines() { tr -d '\r' < "$W/violations.txt" | sed 's#^pod/##; s/^ *//; s/ *$//; /^$/d' | sort -u; }
_gk_ev_all() { local v got; [[ -s $W/violations.txt ]] || return 1; got=$(_gk_ev_lines); for v in $VIOL; do grep -qx -- "$v" <<< "$got" || return 1; done; }
_gk_ev_exact() { [[ -s $W/violations.txt ]] && [[ $(_gk_ev_lines) == "$(printf '%s\n' $VIOL | sort -u)" ]]; }
_gk_ev_count() { [[ $(tr -d '[:space:]' < "$W/count.txt") == "$(set -- $VIOL; echo $#)" ]]; }

q_check() {
  case $MODE in
    evidence)
      chk 3 "violations.txt lists every violating Pod of $NS" _gk_ev_all
      chk 3 "violations.txt lists exactly the violating Pods (no compliant Pod, nothing from $NS2)" _gk_ev_exact
      has REQ count && chk 1 "count.txt holds the number of violating Pods" _gk_ev_count
      if has REQ deny; then
        chk 1 "$CON has enforcementAction deny" _gk_con_act
        chk 2 "a violating Pod in $NS is now refused by $CON (a compliant one is admitted)" _gk_denied
        chk 1 "$CON still only applies to $NS (not $NS2 or kube-system)" _gk_scope
      fi
      chk 1 "decoy template/constraint$(has REQ count && echo " and $CON") not modified" _gk_keep
      ;;
    *)
      [[ $MODE == fix || $MODE == rego ]] && chk 2 "ConstraintTemplate $TPL is created (status.created, kind $KIND, target admission.k8s.gatekeeper.sh)" _gk_tpl_ok
      chk 1 "Constraint $CON of kind $KIND exists and matches $(_gk_sk) objects" _gk_con_kind
      [[ $POLICY == labels || $POLICY == registry ]] && chk 1 "$CON passes the required $( [[ $POLICY == labels ]] && echo labels || echo "registry prefix" ) as parameters" _gk_con_params
      chk 1 "$CON has enforcementAction deny" _gk_con_act
      chk 2 "a non-compliant object in scope is refused with [$CON] (a compliant one is admitted)" _gk_denied
      chk 1 "a compliant object in scope is admitted" _gk_allowed
      if [[ $MODE == dryrun ]]; then chk 2 "denied only in namespaces labelled $ZK=$ZV ($NS and $NS3), admitted in $NS2 and kube-system" _gk_scope
      elif [[ $SUBJ == ns ]]; then chk 2 "denied only for Namespaces labelled $ZK=$ZV, admitted for others" _gk_scope
      else chk 2 "denied in the scope only, admitted in $NS2 and kube-system" _gk_scope; fi
      { has REQ two || [[ $POLICY == limits ]]; } && chk 1 "an object that satisfies only part of the rule is refused too" _gk_half
      has REQ msg && chk 1 "denial.txt contains the Gatekeeper denial message for [$CON]" _gk_msg
      chk 1 "other templates/constraints ($DECK$([[ $MODE == dryrun ]] && echo ", $CON2")) not modified" _gk_keep
      ;;
  esac
  return 0
}

# ---------------------------------------------------------------- solution
_gk_fixtxt() {
  case $FAULT in
    target) echo "# spec.targets[0].target says admission.k8s.gatekeeper.io (typo): the target must be admission.k8s.gatekeeper.sh" ;;
    syntax) echo "# the Rego has a syntax error: the closing } of the last violation rule is missing" ;;
    kindname) echo "# spec.crd.spec.names.kind must be $KIND: the template name must be the lowercase of the kind" ;;
  esac
}
q_solution() {
  local note=""
  case $POLICY in
    labels) note="provided := set of labels, required := parameters.labels, missing := required - provided, violate when count(missing) > 0" ;;
    registry) note="violate when not startswith(container.image, one of input.parameters.repos)" ;;
    priv) note="violate when container.securityContext.privileged == true" ;;
    limits) note="two rules: not container.resources.limits.memory, and not container.resources.limits.cpu" ;;
  esac
  cat <<EOF
@@ *
# This run: mode=$MODE policy=$POLICY kind=$KIND (template name = lowercase kind) extras=$REQ fault=$FAULT
# Gatekeeper is eventually consistent: after a template is applied the Constraint CRD appears after a few seconds
# ('no matches for kind $KIND' = wait, retry). The constraint is enforced once status.byPod[].enforced is true.
# Probe with: kubectl create --dry-run=server -f probe.yaml   (a refusal reads: admission webhook "validation.gatekeeper.sh" denied the request: [$CON] ...)
EOF
  case $MODE in
    labels)
      cat <<EOF
@@ _gk_con_kind _gk_con_params _gk_con_act _gk_denied _gk_allowed _gk_scope _gk_half
kubectl get constrainttemplate $TPL -o yaml     # which parameters does the template read?
kubectl apply -f - <<YAML
$(_gk_con_yaml "$CON" "$KIND" deny "$([[ $SEL == name ]] && echo name || echo sel)")
YAML
# scope: $([[ $SUBJ == ns ]] && echo "namespaceSelector matches the labels of the Namespace object itself" || echo "namespaces: [...] or a namespaceSelector; both keep $NS2 and kube-system out")
EOF
      ;;
    fix)
      case $FAULT in
        target | syntax | kindname)
          cat <<EOF
@@ _gk_tpl_ok
kubectl apply -f $W/template.yaml        # error from the validating webhook: it names the problem
vi $W/template.yaml
$(_gk_fixtxt)
kubectl apply -f $W/template.yaml
kubectl get constrainttemplate $TPL -o yaml | grep -A3 'created\|errors'      # status.created: true
@@ _gk_con_kind _gk_con_params _gk_con_act _gk_denied _gk_allowed _gk_scope _gk_half
kubectl apply -f $W/constraint.yaml      # 'no matches for kind' right after the template: wait a few seconds and retry
EOF
          ;;
        noparams)
          cat <<EOF
@@ _gk_con_params _gk_denied _gk_allowed
kubectl get $KIND $CON -o yaml           # spec.parameters is missing: the template has no schema for them, so they were pruned
kubectl edit constrainttemplate $TPL     # add spec.crd.spec.validation.openAPIV3Schema: type object, properties $([[ $POLICY == labels ]] && echo labels || echo repos): array of strings
kubectl edit $KIND $CON                  # the stored constraint lost its parameters when it was written: add them again ($(_gk_pars))
@@ _gk_tpl_ok _gk_con_kind _gk_con_act _gk_scope _gk_half
# the template's schema and the constraint's kind/scope/enforcement must all be right at the end
EOF
          ;;
        logic)
          cat <<EOF
@@ _gk_tpl_ok _gk_con_kind _gk_con_params _gk_con_act _gk_denied _gk_allowed _gk_scope _gk_half
kubectl edit constrainttemplate $TPL     # the Rego rule is wrong: $note
EOF
          ;;
        cmatch)
          cat <<EOF
@@ _gk_con_kind _gk_denied _gk_allowed _gk_scope _gk_half
kubectl edit $KIND $CON                  # spec.match.kinds[0].apiGroups is ["apps"]: Pods are in the core group, apiGroups: [""]
@@ _gk_tpl_ok _gk_con_params _gk_con_act
# the template itself is fine here
EOF
          ;;
      esac
      ;;
    rego)
      cat <<EOF
@@ _gk_tpl_ok
vi $W/template.yaml        # Rego: $note
kubectl apply -f $W/template.yaml
@@ _gk_con_kind _gk_con_params _gk_con_act _gk_denied _gk_allowed _gk_scope _gk_half
kubectl apply -f - <<YAML      # retry for a few seconds if the CRD is not there yet
$(_gk_con_yaml "$CON" "$KIND" deny name)
YAML
EOF
      ;;
    dryrun)
      cat <<EOF
@@ _gk_con_act _gk_denied _gk_scope _gk_con_kind _gk_con_params _gk_allowed _gk_half
kubectl edit $KIND $CON      # spec.enforcementAction: deny ; spec.match.namespaceSelector.matchLabels: {$ZK: $ZV}
# (a list of namespaces would miss $NS3: select by label)  $CON2 stays dryrun on $NS2
@@ _gk_keep
# do not touch $CON2, the template or the decoy $DECK/$DECC
EOF
      ;;
    evidence)
      cat <<EOF
@@ _gk_ev_all _gk_ev_exact
kubectl get $KIND $CON -o yaml            # status.auditTimestamp, status.totalViolations, status.violations[]: kind, name, namespace, message
kubectl get $KIND $CON -o json | jq -r '.status.violations[].name' | sort > $W/violations.txt
# $STRAY (namespace $NS2) violates the rule too but is outside the constraint's scope. Not there yet? Wait for the next audit (about 60 s).
EOF
      has REQ count && cat <<EOF
@@ _gk_ev_count
wc -l < $W/violations.txt > $W/count.txt
EOF
      has REQ deny && cat <<EOF
@@ _gk_con_act _gk_denied _gk_scope
kubectl edit $KIND $CON      # spec.enforcementAction: deny (keep match.namespaces)
EOF
      echo '@@ _gk_keep'
      echo "# the decoy $DECK/$DECC$(has REQ count && echo " and $CON") are unchanged"
      ;;
  esac
  case $MODE in dryrun | evidence) ;; *) echo '@@ _gk_keep'; echo "# do not touch the decoy $DECK/$DECC (or any other template/constraint)" ;; esac
  has REQ msg && cat <<EOF
@@ _gk_msg
kubectl create --dry-run=server -f probe.yaml 2> $W/denial.txt     # any object $CON refuses; the file must contain [$CON]
EOF
  has REQ two && echo "# two labels: parameters.labels lists $LBL and $LBL2 (an object with only one of them is refused)"
  return 0
}
