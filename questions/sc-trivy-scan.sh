# shellcheck shell=bash
TITLE="Scan four images with trivy, clean up, label and report"
DOMAIN=SC
TOOLS=(trivy)
TOPICS=(trivy)
POINTS=8
PARAMS=(TAG NS I1 I2 I3 I4 CNT)
STUDY=("Trivy|https://trivy.dev/latest/docs/" "Supply chain security|https://kubernetes.io/docs/concepts/security/supply-chain-security/")

q_available() { command -v trivy >/dev/null; }

q_params() {
  local old=(nginx:1.14.2 alpine:3.9 redis:5.0.0 httpd:2.4.29 node:10-alpine mysql:5.6)
  local new=(nginx:1.27-alpine alpine:3.20 busybox:1.36 redis:7.2-alpine memcached:1.6-alpine caddy:2-alpine)
  hex TAG 4; pick NS registry fleet apps platform; NS=$NS-$TAG
  shuffle old; shuffle new
  local imgs=("${old[0]}" "${old[1]}" "${new[0]}" "${new[1]}"); shuffle imgs
  I1=${imgs[0]}; I2=${imgs[1]}; I3=${imgs[2]}; I4=${imgs[3]}; pick CNT 1 2 3 4
}

q_setup() {
  mkdir -p "$W"; k create ns "$NS"
  local i img; : > "$W/deployments.txt"
  for i in 1 2 3 4; do
    img=I$i
    k -n "$NS" create deploy "app-$i" --image="${!img}" -- sleep 1d
    echo "app-$i ${!img}" >> "$W/deployments.txt"
  done
}

q_task() {
  cat <<EOF
Namespace: $NS runs four Deployments, app-1 .. app-4, each with a different image.
(trivy is installed; the vulnerability DB is downloaded on first use.)

  1. DELETE every Deployment whose image has at least one CRITICAL vulnerability.
  2. Give each Deployment that is KEPT the label scanned=true (on the Deployment object).
  3. Write the names of the deleted Deployments, sorted, one per line, to $W/deleted.txt
  4. For Deployment app-$CNT (kept or deleted) write the number of CRITICAL vulnerabilities
     in its image to $W/count.txt (a single number; entries as listed by trivy).
EOF
}

_crit() { # number of CRITICAL entries for image $1 (cached so the grader scans once)
  local f=$W/crit-$(echo "$1" | tr '/:' '__')
  [[ -f $f ]] || trivy image -q --severity CRITICAL --format json "$1" 2>/dev/null | jq '[.Results[]?.Vulnerabilities[]?] | length' > "$f"
  cat "$f"
}
_crit_uniq() { trivy image -q --severity CRITICAL --format json "$1" 2>/dev/null | jq '[.Results[]?.Vulnerabilities[]?.VulnerabilityID] | unique | length'; }
_dep_state() { # name image: deleted <=> has CRITICAL
  local exists=0; k -n "$NS" get deploy "$1" >/dev/null 2>&1 && exists=1
  if (( $(_crit "$2") > 0 )); then ((!exists)); else ((exists)); fi
}
_labels() { local n i ok=1; while read -r n i; do (( $(_crit "$i") > 0 )) && continue
  [[ $(k -n "$NS" get deploy "$n" -o jsonpath='{.metadata.labels.scanned}') == true ]] || ok=0; done < "$W/deployments.txt"; ((ok)); }
_deleted_txt() { local want n i; want=$(while read -r n i; do (( $(_crit "$i") > 0 )) && echo "$n"; done < "$W/deployments.txt" | sort)
  [[ $(tr -d '\r' < "$W/deleted.txt" | sed '/^$/d' | sort) == "$want" ]]; }
_count_txt() { local i; i=$(grep "^app-$CNT " "$W/deployments.txt" | cut -d' ' -f2); local v; v=$(tr -d '[:space:]' < "$W/count.txt")
  [[ $v == "$(_crit "$i")" || $v == "$(_crit_uniq "$i")" ]]; }
q_check() {
  local name img
  while read -r name img; do
    if (( $(_crit "$img") > 0 )); then chk 1 "$name ($img) has CRITICAL CVEs -> deleted" _dep_state "$name" "$img"
    else chk 1 "$name ($img) has no CRITICAL CVEs -> kept" _dep_state "$name" "$img"; fi
  done < "$W/deployments.txt"
  chk 1 "kept Deployments labelled scanned=true" _labels
  chk 1 "deleted.txt lists exactly the deleted Deployments" _deleted_txt
  chk 2 "count.txt = CRITICAL count of app-$CNT's image" _count_txt
}

q_solution() {
  cat <<EOF
@@ *
for i in 1 2 3 4; do
  img=\$(kubectl -n $NS get deploy app-\$i -o jsonpath='{.spec.template.spec.containers[0].image}')
  echo "app-\$i \$img \$(trivy image -q --severity CRITICAL --format json \$img | jq '[.Results[]?.Vulnerabilities[]?] | length')"
done
@@ _dep_state
kubectl -n $NS delete deploy <those with a count > 0>
@@ _labels
kubectl -n $NS label deploy <the others> scanned=true
@@ _deleted_txt
printf '%s\n' <deleted names> | sort > $W/deleted.txt
@@ _count_txt
echo <count of app-$CNT> > $W/count.txt
@@ *
# This exam's images: app-1=$I1 app-2=$I2 app-3=$I3 app-4=$I4  (CVE data changes daily; the grader rescans at submit time)
EOF
}
