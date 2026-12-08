# shellcheck shell=bash
TITLE="Create an SBOM of an image, read it, and scan the SBOM"
DOMAIN=SC
TOOLS=(bom trivy jq)
TOPICS=(sbom trivy)
POINTS=10
PARAMS=(TAG IMG PKG GEN FMT)
STUDY=("SBOM tool: bom (kubernetes-sigs)|https://github.com/kubernetes-sigs/bom" "Kubernetes SBOM and software supply chain|https://kubernetes.io/docs/concepts/security/supply-chain-security/" "Trivy: SBOM generation|https://trivy.dev/latest/docs/supply-chain/sbom/" "Trivy: scanning an SBOM|https://trivy.dev/latest/docs/target/sbom/" "SPDX specification|https://spdx.github.io/spdx-spec/v2.3/" "CycloneDX specification|https://cyclonedx.org/specification/overview/" "jq manual|https://jqlang.github.io/jq/manual/")

q_available() { command -v bom >/dev/null && command -v trivy >/dev/null; }

# GEN = which tool must create the SBOM; FMT = the format that is required
q_params() {
  hex TAG 4; pick IMG alpine:3.19 alpine:3.18 nginx:1.25-alpine redis:7.2-alpine
  pick PKG musl busybox zlib apk-tools
  pick GEN bom trivy
  if [[ $GEN == bom ]]; then FMT=spdx-json; else pick FMT cyclonedx spdx-json; fi
}

q_setup() { mkdir -p "$W"; }

q_task() {
  local how
  if [[ $GEN == bom ]]; then
    how="Use the tool bom to create a Software Bill of Materials (SPDX, JSON format) of the image $IMG and save it as $W/sbom.json"
  elif [[ $FMT == cyclonedx ]]; then
    how="Use trivy to create a Software Bill of Materials in CycloneDX format of the image $IMG and save it as $W/sbom.json"
  else
    how="Use trivy to create a Software Bill of Materials in SPDX JSON format of the image $IMG and save it as $W/sbom.json"
  fi
  cat <<EOF
  1. $how
  2. Read the SBOM (not the image!) with jq and write to $W/answers.txt, one per line:
       line 1: the version of the package "$PKG" that is recorded in the SBOM
       line 2: the number of packages in the SBOM whose name starts with "lib"
  3. Scan the SBOM file itself with trivy (trivy can scan an SBOM; its database downloads on first
     use) and write on line 3 of answers.txt the number of DISTINCT vulnerability IDs with severity
     HIGH or CRITICAL that it reports.
EOF
}

_fmt() { # prints: spdx | cdx | none
  if jq -e '.spdxVersion != null and (.packages | length) > 0' "$W/sbom.json" >/dev/null 2>&1; then echo spdx
  elif jq -e '.bomFormat == "CycloneDX" and (.components | length) > 0' "$W/sbom.json" >/dev/null 2>&1; then echo cdx
  else echo none; fi
}
_names() { case $(_fmt) in spdx) jq -r '.packages[].name' "$W/sbom.json" ;; cdx) jq -r '.components[].name' "$W/sbom.json" ;; esac; }
_versions() { case $(_fmt) in
  spdx) jq -r --arg p "$PKG" '.packages[] | select(.name == $p) | .versionInfo // empty' "$W/sbom.json" ;;
  cdx) jq -r --arg p "$PKG" '.components[] | select(.name == $p) | .version // empty' "$W/sbom.json" ;; esac; }
_ok_file() { [[ -s $W/sbom.json ]] && [[ $(_fmt) != none ]] && grep -qi "${IMG%%:*}" "$W/sbom.json"; }
_ok_fmt() { _ok_file && { [[ $FMT == cyclonedx ]] && [[ $(_fmt) == cdx ]] || [[ $FMT == spdx-json && $(_fmt) == spdx ]]; }; }
_has_pkg() { _ok_file && _names | grep -qx "$PKG"; }
_l() { sed -n "${1}p" "$W/answers.txt" | tr -d '[:space:]'; }
_a1() { _ok_file && _versions | grep -qxF "$(_l 1)" && [[ -n $(_l 1) ]]; }
_a2() { _ok_file && [[ $(_l 2) == "$(_names | grep -c '^lib')" ]]; }
_a3() { _ok_file && [[ $(_l 3) == "$(trivy sbom -q --format json --severity HIGH,CRITICAL "$W/sbom.json" 2>/dev/null | jq '[.Results[]?.Vulnerabilities[]?.VulnerabilityID] | unique | length')" ]]; }
q_check() {
  chk 1 "sbom.json exists, is a valid SBOM of $IMG" _ok_file
  chk 2 "SBOM format is $FMT (created with $GEN)" _ok_fmt
  chk 1 "the SBOM lists package $PKG" _has_pkg
  chk 2 "line 1: version of $PKG from the SBOM" _a1
  chk 2 "line 2: packages starting with lib" _a2
  chk 2 "line 3: HIGH/CRITICAL IDs reported by trivy sbom" _a3
}

q_solution() {
  cat <<EOF
@@ _ok_file _ok_fmt _has_pkg
$( [[ $GEN == bom ]] && echo "bom generate --image $IMG --format json --output $W/sbom.json" || echo "trivy image --format $FMT --output $W/sbom.json $IMG" )
@@ _a1
jq -r '$( [[ $FMT == cyclonedx ]] && echo ".components[] | select(.name==\"$PKG\") | .version" || echo ".packages[] | select(.name==\"$PKG\") | .versionInfo" )' $W/sbom.json
@@ _a2
jq '[$( [[ $FMT == cyclonedx ]] && echo ".components[].name" || echo ".packages[].name" ) | select(startswith(\"lib\"))] | length' $W/sbom.json
@@ _a3
trivy sbom --severity HIGH,CRITICAL --format json $W/sbom.json | jq '[.Results[]?.Vulnerabilities[]?.VulnerabilityID] | unique | length'
EOF
}
