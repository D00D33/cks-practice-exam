# shellcheck shell=bash
TITLE="Scan an image with trivy and extract specific findings into files"
DOMAIN=SC
TOOLS=(trivy jq)
TOPICS=(trivy)
POINTS=9
PARAMS=(TAG IMG QS)
STUDY=("Trivy: container image scanning|https://trivy.dev/latest/docs/target/container_image/" "Trivy: reporting formats (JSON)|https://trivy.dev/latest/docs/configuration/reporting/" "Trivy: filtering|https://trivy.dev/latest/docs/configuration/filtering/" "jq manual|https://jqlang.github.io/jq/manual/")

q_available() { command -v trivy >/dev/null; }

# QS = the four questions asked this run (from a pool of seven), answered in this order
#   crit toppkg fixcve high unfixed toppkgh highfix
q_params() {
  local imgs=(nginx:1.14.2 alpine:3.9 redis:5.0.0 httpd:2.4.29 node:10-alpine mysql:5.6 python:3.6-slim)
  hex TAG 4; pick IMG "${imgs[@]}"
  pickset QS 4 crit toppkg fixcve high unfixed toppkgh highfix
}

# truth for ALL seven questions is computed once, at start, from the same trivy database the student will use
q_setup() {
  mkdir -p "$W"
  trivy image -q --format json --severity CRITICAL,HIGH "$IMG" > "$W/.scan.json" 2>/dev/null
  jq -r '
    def ids: map(.VulnerabilityID) | unique;
    def top: if length == 0 then "none" else (group_by(.PkgName) | map({p: .[0].PkgName, n: (ids | length)}) | sort_by([-.n, .p]) | .[0].p) end;
    def fixed: select((.FixedVersion // "") != "");
    [.Results[]?.Vulnerabilities[]?] as $all
    | ($all | map(select(.Severity == "CRITICAL"))) as $c
    | ($all | map(select(.Severity == "HIGH"))) as $h
    | { crit: ($c | ids | length | tostring),
        toppkg: ($c | top),
        fixcve: (($c | map(fixed) | sort_by(.VulnerabilityID) | .[0]) as $f | if $f == null then "none" else "\($f.VulnerabilityID) \($f.PkgName) \($f.FixedVersion)" end),
        high: ($h | ids | length | tostring),
        unfixed: ($c | map(select((.FixedVersion // "") == "") | [.VulnerabilityID, .PkgName]) | unique | length | tostring),
        toppkgh: ($h | top),
        highfix: ($h | map(fixed) | ids | length | tostring) }' "$W/.scan.json" > "$W/.truth.json"
}
_t() { jq -r ".$1" "$W/.truth.json" 2>/dev/null; }

_ask() {
  case $1 in
    crit)    echo "the number of DISTINCT CRITICAL vulnerability IDs (a CVE reported for several packages counts once)";;
    toppkg)  echo "the name of the package that is affected by the most distinct CRITICAL CVEs (if two packages tie, the alphabetically first; write none if there are no CRITICAL findings)";;
    fixcve)  echo "among the CRITICAL vulnerabilities that have a fixed version, the one with the alphabetically smallest CVE ID: write  <CVE-ID> <package> <fixed version>  (single spaces; if trivy lists several fixed versions copy the field as shown; write none if no CRITICAL finding has a fix)";;
    high)    echo "the number of DISTINCT HIGH vulnerability IDs";;
    unfixed) echo "the number of distinct (CVE ID, package) pairs among the CRITICAL findings that have NO fixed version";;
    toppkgh) echo "the name of the package that is affected by the most distinct HIGH CVEs (tie: the alphabetically first; none if there are no HIGH findings)";;
    highfix) echo "the number of DISTINCT HIGH vulnerability IDs for which a fixed version exists";;
  esac
}
q_task() {
  local q n=0
  cat <<EOF
Scan the image $IMG with trivy (the vulnerability database is downloaded on first use) and use
jq to pick the answers out of a JSON report (only CRITICAL and HIGH findings are relevant).
Write the following to $W/findings.txt, one answer per line, in this order:

EOF
  for q in $QS; do n=$((n + 1)); printf '  line %d: %s\n' "$n" "$(_ask "$q")"; done
}

_l() { sed -n "${1}p" "$W/findings.txt" | sed 's/[[:space:]]\+/ /g; s/^ //; s/ $//'; }
_ans() { [[ $(_l "$1") == "$(_t "$2")" ]]; }
_desc() {
  case $1 in
    crit) echo "distinct CRITICAL CVE IDs";; toppkg) echo "package with the most CRITICAL CVEs";;
    fixcve) echo "smallest fixable CRITICAL CVE, package and fixed version";; high) echo "distinct HIGH CVE IDs";;
    unfixed) echo "CRITICAL (CVE, package) pairs without a fix";; toppkgh) echo "package with the most HIGH CVEs";;
    highfix) echo "distinct HIGH CVE IDs with a fix";;
  esac
}
q_check() {
  local q n=0 w
  [[ -s $W/.truth.json ]] || { printf '1|F|(no reference data: trivy could not scan at start)\n' >> "$RESULT_FILE"; return; }
  for q in $QS; do
    n=$((n + 1)); w=2; [[ $q == fixcve ]] && w=3
    chk "$w" "line $n: $(_desc "$q")" _ans "$n" "$q"
  done
}

q_solution() {
  local q n=0
  cat <<'EOF'
@@ *
trivy image -q --format json --severity CRITICAL,HIGH IMAGE > scan.json
@@ _ans
# crit    distinct CRITICAL IDs
jq '[.Results[].Vulnerabilities[]? | select(.Severity=="CRITICAL") | .VulnerabilityID] | unique | length' scan.json
# toppkg  (use "HIGH" for toppkgh)
jq -r '[.Results[].Vulnerabilities[]? | select(.Severity=="CRITICAL")] | group_by(.PkgName) | map({p: .[0].PkgName, n: (map(.VulnerabilityID)|unique|length)}) | sort_by([-.n,.p]) | .[0].p' scan.json
# fixcve
jq -r '[.Results[].Vulnerabilities[]? | select(.Severity=="CRITICAL" and (.FixedVersion // "") != "")] | sort_by(.VulnerabilityID) | .[0] | "\(.VulnerabilityID) \(.PkgName) \(.FixedVersion)"' scan.json
# high    distinct HIGH IDs
jq '[.Results[].Vulnerabilities[]? | select(.Severity=="HIGH") | .VulnerabilityID] | unique | length' scan.json
# unfixed CRITICAL (CVE,package) pairs without fix
jq '[.Results[].Vulnerabilities[]? | select(.Severity=="CRITICAL" and (.FixedVersion // "") == "") | [.VulnerabilityID,.PkgName]] | unique | length' scan.json
# highfix HIGH IDs that have a fix
jq '[.Results[].Vulnerabilities[]? | select(.Severity=="HIGH" and (.FixedVersion // "") != "") | .VulnerabilityID] | unique | length' scan.json
EOF
  echo '@@ *'
  echo "# image $IMG; asked this run, in order:"
  for q in $QS; do n=$((n + 1)); echo "#   line $n ($q): $(_t "$q")"; done
}
