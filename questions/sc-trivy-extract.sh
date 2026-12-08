# shellcheck shell=bash
TITLE="Scan an image with trivy and extract specific findings into files"
DOMAIN=SC
POINTS=9
PARAMS=(TAG IMG)
STUDY=("Trivy: container image scanning|https://trivy.dev/latest/docs/target/container_image/" "Trivy: reporting formats (JSON)|https://trivy.dev/latest/docs/configuration/reporting/" "Trivy: filtering|https://trivy.dev/latest/docs/configuration/filtering/" "jq manual|https://jqlang.github.io/jq/manual/")

q_available() { command -v trivy >/dev/null; }

q_params() { local imgs=(nginx:1.14.2 alpine:3.9 redis:5.0.0 httpd:2.4.29 node:10-alpine mysql:5.6 python:3.6-slim); hex TAG 4; pick IMG "${imgs[@]}"; }

# truth is computed once, at start, from the same trivy database the student will use
q_setup() {
  mkdir -p "$W"
  trivy image -q --format json --severity CRITICAL,HIGH "$IMG" > "$W/.scan.json" 2>/dev/null
  jq -r '[.Results[]?.Vulnerabilities[]? | select(.Severity == "CRITICAL")] as $c
    | { crit: ($c | map(.VulnerabilityID) | unique | length),
        toppkg: ($c | group_by(.PkgName) | map({p: .[0].PkgName, n: (map(.VulnerabilityID) | unique | length)}) | sort_by([-.n, .p]) | .[0].p),
        fixcve: ($c | map(select(.FixedVersion != null and .FixedVersion != "")) | sort_by(.VulnerabilityID) | .[0] | {id: .VulnerabilityID, pkg: .PkgName, fix: .FixedVersion}),
        high: ([.Results[]?.Vulnerabilities[]? | select(.Severity == "HIGH") | .VulnerabilityID] | unique | length) }' "$W/.scan.json" > "$W/.truth.json"
}
_t() { jq -r "$1" "$W/.truth.json" 2>/dev/null; }

q_task() {
  cat <<EOF
Scan the image $IMG with trivy (the vulnerability database is downloaded on first use) and write
the following to $W/findings.txt, one answer per line, in this order:

  line 1: the number of DISTINCT CRITICAL vulnerability IDs (a CVE reported for several
          packages counts once)
  line 2: the name of the package that is affected by the most distinct CRITICAL CVEs
          (if two packages tie, the alphabetically first)
  line 3: among the CRITICAL vulnerabilities that have a fixed version, the one with the
          alphabetically smallest CVE ID: write  <CVE-ID> <package> <fixed version>
          (separated by single spaces; if trivy lists several fixed versions, copy the field as shown)
  line 4: the number of DISTINCT HIGH vulnerability IDs
EOF
}

_l() { sed -n "${1}p" "$W/findings.txt" | sed 's/[[:space:]]\+/ /g; s/^ //; s/ $//'; }
_a1() { [[ $(_l 1) == "$(_t .crit)" ]]; }
_a2() { [[ $(_l 2) == "$(_t .toppkg)" ]]; }
_a3() { [[ $(_l 3) == "$(_t '.fixcve.id + " " + .fixcve.pkg + " " + .fixcve.fix')" ]]; }
_a4() { [[ $(_l 4) == "$(_t .high)" ]]; }
q_check() {
  [[ -s $W/.truth.json ]] || { printf '1|F|(no reference data: trivy could not scan at start)\n' >> "$RESULT_FILE"; return; }
  chk 2 "line 1: distinct CRITICAL CVE IDs" _a1
  chk 2 "line 2: package with the most CRITICAL CVEs" _a2
  chk 3 "line 3: smallest fixable CRITICAL CVE, package and fixed version" _a3
  chk 2 "line 4: distinct HIGH CVE IDs" _a4
}

q_solution() {
  cat <<EOF
trivy image -q --format json --severity CRITICAL,HIGH $IMG > scan.json
jq '[.Results[].Vulnerabilities[]? | select(.Severity=="CRITICAL") | .VulnerabilityID] | unique | length' scan.json
jq -r '[.Results[].Vulnerabilities[]? | select(.Severity=="CRITICAL")] | group_by(.PkgName) | map({p: .[0].PkgName, n: (map(.VulnerabilityID)|unique|length)}) | sort_by([-.n,.p]) | .[0].p' scan.json
jq -r '[.Results[].Vulnerabilities[]? | select(.Severity=="CRITICAL" and (.FixedVersion // "") != "")] | sort_by(.VulnerabilityID) | .[0] | "\\(.VulnerabilityID) \\(.PkgName) \\(.FixedVersion)"' scan.json
jq '[.Results[].Vulnerabilities[]? | select(.Severity=="HIGH") | .VulnerabilityID] | unique | length' scan.json
# expected answers for this exam:
$(_t '"  "+(.crit|tostring)+" / "+.toppkg+" / "+(.fixcve.id // "?")+" "+(.fixcve.pkg // "?")+" "+(.fixcve.fix // "?")+" / "+(.high|tostring)')
EOF
}
