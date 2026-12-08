# shellcheck shell=bash
TITLE="Scan every image of four Deployments (init containers too) and ignore unfixable findings"
DOMAIN=SC
TOOLS=(trivy)
TOPICS=(trivy)
POINTS=10
PARAMS=(TAG NS M1 M2 M3 M4 N1 N2 N3 N4 CNT)
STUDY=("Trivy: vulnerability scanning|https://trivy.dev/latest/docs/scanner/vulnerability/" "Trivy: filtering (severity, ignore-unfixed)|https://trivy.dev/latest/docs/configuration/filtering/" "Trivy: image scanning|https://trivy.dev/latest/docs/target/container_image/" "Init containers|https://kubernetes.io/docs/concepts/workloads/pods/init-containers/")

q_available() { command -v trivy >/dev/null; }

q_params() {
  local old=(nginx:1.14.2 alpine:3.9 redis:5.0.0 httpd:2.4.29 node:10-alpine mysql:5.6) new=(nginx:1.27-alpine alpine:3.20 redis:7.2-alpine memcached:1.6-alpine caddy:2-alpine) iold=(busybox:1.28 alpine:3.9 alpine:3.11) inew=(busybox:1.36 alpine:3.20 busybox:1.37)
  hex TAG 4; pick NS registry fleet apps platform; NS=$NS-$TAG
  shuffle old; shuffle new; shuffle iold; shuffle inew
  local m=("${old[0]}" "${new[0]}" "${old[1]}" "${new[1]}") n=("${iold[0]}" "${inew[0]}" "${inew[1]}" "${iold[1]}"); shuffle m; shuffle n
  M1=${m[0]}; M2=${m[1]}; M3=${m[2]}; M4=${m[3]}; N1=${n[0]}; N2=${n[1]}; N3=${n[2]}; N4=${n[3]}; pick CNT 1 2 3 4
}

q_setup() {
  mkdir -p "$W"; k create ns "$NS"
  local i m n; : > "$W/deployments.txt"
  for i in 1 2 3 4; do
    m=M$i; n=N$i
    cat <<EOF | k apply -f -
apiVersion: apps/v1
kind: Deployment
metadata: {name: app-$i, namespace: $NS}
spec:
  replicas: 1
  selector: {matchLabels: {app: app-$i}}
  template:
    metadata: {labels: {app: app-$i}}
    spec:
      initContainers: [{name: prep, image: "${!n}", command: ["true"]}]
      containers: [{name: main, image: "${!m}", command: ["sleep","1d"]}]
EOF
    echo "app-$i ${!m} ${!n}" >> "$W/deployments.txt"
  done
}

q_task() {
  cat <<EOF
Namespace: $NS runs four Deployments, app-1 .. app-4. Each pod has a main container AND an init
container, with different images. (trivy is installed; its database downloads on first use.)

A Deployment FAILS the review if ANY of its images - init containers included - has at least one
CRITICAL vulnerability for which a fixed version exists (findings without a fix are to be ignored).

  1. DELETE every Deployment that fails the review.
  2. Label every Deployment that is KEPT with scan-passed=true.
  3. Write the names of the deleted Deployments, sorted, one per line, to $W/deleted.txt
  4. For app-$CNT (kept or deleted) write the TOTAL number of such findings (CRITICAL, fix available)
     over its two images to $W/count.txt - one number, entries as trivy lists them per image.
EOF
}

_n() { # CRITICAL findings with a fix for image $1 (cached)
  local f=$W/fix-$(echo "$1" | tr '/:' '__')
  [[ -f $f ]] || trivy image -q --severity CRITICAL --ignore-unfixed --format json "$1" 2>/dev/null | jq '[.Results[]?.Vulnerabilities[]?] | length' > "$f"
  cat "$f"
}
_fail() { (( $(_n "$1") + $(_n "$2") > 0 )); }
_state() { local ex=0; k -n "$NS" get deploy "$1" >/dev/null 2>&1 && ex=1; if _fail "$2" "$3"; then ((!ex)); else ((ex)); fi; }
_labels() { local n m i ok=1; while read -r n m i; do _fail "$m" "$i" && continue; [[ $(k -n "$NS" get deploy "$n" -o jsonpath='{.metadata.labels.scan-passed}') == true ]] || ok=0; done < "$W/deployments.txt"; ((ok)); }
_deleted() { local want n m i; want=$(while read -r n m i; do _fail "$m" "$i" && echo "$n"; done < "$W/deployments.txt" | sort); [[ $(tr -d '\r' < "$W/deleted.txt" | sed '/^$/d' | sort) == "$want" ]]; }
_count() { local m i; read -r _ m i < <(grep "^app-$CNT " "$W/deployments.txt"); [[ $(tr -d '[:space:]' < "$W/count.txt") == "$(( $(_n "$m") + $(_n "$i") ))" ]]; }
q_check() {
  local name m i
  while read -r name m i; do
    if _fail "$m" "$i"; then chk 1 "$name ($m + init $i): fixable CRITICAL found -> deleted" _state "$name" "$m" "$i"
    else chk 1 "$name ($m + init $i): clean -> kept" _state "$name" "$m" "$i"; fi
  done < "$W/deployments.txt"
  chk 1 "kept Deployments labelled scan-passed=true" _labels
  chk 2 "deleted.txt lists exactly the deleted Deployments" _deleted
  chk 3 "count.txt = fixable CRITICAL findings of app-$CNT's two images" _count
}

q_solution() {
  cat <<EOF
@@ *
for i in 1 2 3 4; do
  for img in \$(kubectl -n $NS get deploy app-\$i -o jsonpath='{.spec.template.spec.initContainers[*].image} {.spec.template.spec.containers[*].image}'); do
    echo "app-\$i \$img \$(trivy image -q --severity CRITICAL --ignore-unfixed --format json \$img | jq '[.Results[]?.Vulnerabilities[]?] | length')"
  done
done
# TRAPS: the init container image counts; --ignore-unfixed drops findings without a fix (the plain CRITICAL count is different);
# a Deployment fails if EITHER image has fixable CRITICALs. CVE data changes daily - the grader re-scans at submit time.
@@ _state
kubectl -n $NS delete deploy <failing ones>
@@ _labels
kubectl -n $NS label deploy <kept ones> scan-passed=true
@@ _deleted
printf '%s\n' <deleted names> | sort > $W/deleted.txt
@@ _count
echo <sum for app-$CNT> > $W/count.txt
@@ *
# this exam's images: $(cat "$W/deployments.txt" 2>/dev/null | tr '\n' ';')
EOF
}
