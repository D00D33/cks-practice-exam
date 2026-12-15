#!/usr/bin/env bash
# Prepare an existing kubeadm cluster (run on the control-plane node, as root) for cks-exam.
#   sudo ./install.sh [--no-falco] [--with-istio] [--with-gatekeeper] [--no-untaint] [--no-tools]
# Installs: jq, openssl, apparmor-utils, etcd-client, trivy, kubesec, kube-bench, falco (--no-falco to skip),
# allows scheduling on the control plane, and links `cks-exam` into /usr/local/bin.
# Optional in-cluster components (opt-in): --with-istio (istiod), --with-gatekeeper (OPA Gatekeeper, see GATEKEEPER_RELEASE below).
set -euo pipefail
HERE=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)

WITH_FALCO=1; WITH_ISTIO=0; WITH_GATEKEEPER=0; UNTAINT=1; TOOLS=1
for a in "$@"; do case $a in
  --with-falco) WITH_FALCO=1 ;;
  --no-falco) WITH_FALCO=0 ;;
  --with-istio) WITH_ISTIO=1 ;;
  --with-gatekeeper) WITH_GATEKEEPER=1 ;;
  --no-untaint) UNTAINT=0 ;;
  --no-tools) TOOLS=0 ;;
  -h|--help) sed -n '2,5p' "${BASH_SOURCE[0]}"; exit 0 ;;
  *) echo "unknown option $a"; exit 1 ;;
esac; done

say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
[[ $EUID -eq 0 ]] || { echo "run as root: sudo ./install.sh"; exit 1; }
command -v kubectl >/dev/null || { echo "kubectl not found - this script modifies an EXISTING kubeadm cluster"; exit 1; }
[[ -f /etc/kubernetes/manifests/kube-apiserver.yaml ]] || echo "WARNING: no kube-apiserver static pod manifest here - run on the control-plane node, otherwise node-level questions will not work."
export KUBECONFIG=${KUBECONFIG:-$([[ -f $HOME/.kube/config ]] && echo "$HOME/.kube/config" || echo /etc/kubernetes/admin.conf)}
kubectl get nodes >/dev/null || { echo "kubectl cannot reach the cluster"; exit 1; }

case $(uname -m) in x86_64) KB_ARCH=amd64 ;; aarch64) KB_ARCH=arm64 ;; *) echo "unsupported arch"; exit 1 ;; esac

say "Cluster"
echo "server: $(kubectl version 2>/dev/null | grep -i server || echo unknown)   (ValidatingAdmissionPolicy / appArmorProfile questions want >= v1.30)"
echo "nodes: $(kubectl get nodes --no-headers | wc -l)  (single control-plane node recommended: pods must land on the node you edit)"

warn() { printf '\033[33mWARNING: %s\033[0m\n' "$*"; }
# Optional tools must never abort the installer: every step is a function that returns non-zero on failure
# (explicit `|| return 1`, because errexit is ignored inside functions called from an `if`).
latest_tag() { curl -fsSIL --connect-timeout 15 -o /dev/null -w '%{url_effective}' "https://github.com/$1/releases/latest" 2>/dev/null | sed 's#.*/tag/##'; }   # no API token / rate limit
fetch() { curl -fsSL --retry 2 --connect-timeout 15 "$1" -o "$2"; }
step() { # step "name" "manual hint" function...
  local name=$1 hint=$2; shift 2; say "$name"
  if "$@"; then :; else warn "$name could not be installed here. Questions that need it are skipped. Manual install: $hint"; fi
}

install_trivy() {
  local tmp; tmp=$(mktemp -d) || return 1
  fetch https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh "$tmp/install.sh" || return 1
  sh "$tmp/install.sh" -b /usr/local/bin || return 1
  rm -rf "$tmp"; command -v trivy >/dev/null
}

install_bom() {
  local name ok=0   # release asset names have changed between versions: try the known patterns, then `go install`
  for name in "bom-$KB_ARCH-linux" "bom-linux-$KB_ARCH" "bom-linux" "bom"; do
    if fetch "https://github.com/kubernetes-sigs/bom/releases/latest/download/$name" /usr/local/bin/bom \
       && chmod +x /usr/local/bin/bom && bom version >/dev/null 2>&1; then ok=1; break; fi    # an HTML error page is not a binary
    rm -f /usr/local/bin/bom
  done
  if ((!ok)) && command -v go >/dev/null; then
    GOBIN=/usr/local/bin go install sigs.k8s.io/bom/cmd/bom@latest && bom version >/dev/null 2>&1 && ok=1
  fi
  ((ok)) || return 1
  bom version 2>&1 | head -3
}

install_kubesec() {
  local tag ver tmp name bin ok=0   # asset names differ between releases: try the known patterns, then `go install`
  tag=$(latest_tag controlplaneio/kubesec); [[ -n $tag ]] || tag=v2.14.2
  ver=${tag#v}; tmp=$(mktemp -d) || return 1
  for name in "kubesec_linux_$KB_ARCH.tar.gz" "kubesec_${ver}_linux_$KB_ARCH.tar.gz" "kubesec_linux_$KB_ARCH"; do
    rm -rf "$tmp/x"; mkdir -p "$tmp/x"
    fetch "https://github.com/controlplaneio/kubesec/releases/download/$tag/$name" "$tmp/x/dl" || continue
    bin=$tmp/x/dl                                                                  # a bare binary ...
    if tar -xzf "$tmp/x/dl" -C "$tmp/x" 2>/dev/null && [[ -f $tmp/x/kubesec ]]; then bin=$tmp/x/kubesec; fi   # ... or a tarball
    if install -m 0755 "$bin" /usr/local/bin/kubesec 2>/dev/null && { kubesec version >/dev/null 2>&1 || kubesec --help >/dev/null 2>&1; }; then ok=1; break; fi
    rm -f /usr/local/bin/kubesec                                                   # an HTML error page is not a binary
  done
  if ((!ok)) && command -v go >/dev/null; then
    GOBIN=/usr/local/bin go install github.com/controlplaneio/kubesec/v2@latest >/dev/null 2>&1 && { kubesec version >/dev/null 2>&1 || kubesec --help >/dev/null 2>&1; } && ok=1
  fi
  rm -rf "$tmp"
  ((ok)) || return 1
  { kubesec version 2>&1 || kubesec --help 2>&1; } | head -3 || true
  return 0
}

install_kube_bench() {
  local tag tmp; tag=$(latest_tag aquasecurity/kube-bench); [[ -n $tag ]] || tag=v0.9.4
  tmp=$(mktemp -d) || return 1
  fetch "https://github.com/aquasecurity/kube-bench/releases/download/$tag/kube-bench_${tag#v}_linux_$KB_ARCH.tar.gz" "$tmp/kb.tgz" || return 1
  tar -xzf "$tmp/kb.tgz" -C "$tmp" || return 1
  install -m 0755 "$tmp/kube-bench" /usr/local/bin/kube-bench || return 1
  mkdir -p /etc/kube-bench && cp -r "$tmp/cfg" /etc/kube-bench/ || return 1
  rm -rf "$tmp"; kube-bench version 2>&1 | head -1
}

# The falco deb's post-install script builds a kernel driver (needs kernel headers) and fails without them, which leaves the
# package half-configured and breaks EVERY later apt-get call. We only need falco to validate rule files, so skip the driver.
# modern_ebpf is built into the falco binary: no kernel module, no kernel headers, nothing to compile
export FALCO_FRONTEND=noninteractive FALCO_DRIVER_CHOOSER=modern_ebpf FALCOCTL_ENABLED=no
repair_falco_dpkg() {
  dpkg -s falco 2>/dev/null | grep -q '^Status: install ok installed' && return 0
  [[ -x /usr/bin/falco ]] || return 1
  echo "falco is half-configured (driver build failed) - skipping its driver post-install"
  if [[ -f /var/lib/dpkg/info/falco.postinst ]]; then printf '#!/bin/sh\nexit 0\n' > /var/lib/dpkg/info/falco.postinst; fi
  dpkg --configure -a || return 1
}

install_istio() {   # minimal profile = istiod only: enough for sidecar injection and PeerAuthentication (the Istio question)
  local tmp d; tmp=$(mktemp -d) || return 1
  ( cd "$tmp" && curl -fsSL --connect-timeout 15 https://istio.io/downloadIstio | sh - >/dev/null ) || return 1
  d=$(ls -d "$tmp"/istio-* 2>/dev/null | head -1); [[ -x $d/bin/istioctl ]] || return 1
  install -m 0755 "$d/bin/istioctl" /usr/local/bin/istioctl || return 1
  rm -rf "$tmp"
  istioctl install --set profile=minimal -y || return 1
  kubectl -n istio-system rollout status deploy/istiod --timeout=180s
}

# OPA Gatekeeper: the official release manifest, pinned in ONE place (override: GATEKEEPER_RELEASE=release-3.xx ./install.sh --with-gatekeeper).
GATEKEEPER_RELEASE=${GATEKEEPER_RELEASE:-release-3.22}
install_gatekeeper() {
  local tmp url ok=0; tmp=$(mktemp -d) || return 1
  url=https://raw.githubusercontent.com/open-policy-agent/gatekeeper/$GATEKEEPER_RELEASE/deploy/gatekeeper.yaml
  kubectl get nodes >/dev/null 2>&1 || { rm -rf "$tmp"; return 1; }                      # only with a reachable cluster
  fetch "$url" "$tmp/gatekeeper.yaml" || { rm -rf "$tmp"; return 1; }
  grep -q 'constrainttemplates.templates.gatekeeper.sh' "$tmp/gatekeeper.yaml" || { rm -rf "$tmp"; return 1; }   # an HTML error page is not a manifest
  # server-side apply: the CRDs are too big for the client-side last-applied annotation
  kubectl apply --server-side --force-conflicts -f "$tmp/gatekeeper.yaml" || { rm -rf "$tmp"; return 1; }
  rm -rf "$tmp"
  kubectl wait --for=condition=Established crd/constrainttemplates.templates.gatekeeper.sh --timeout=90s || return 1
  # lab cluster: 2 webhook replicas instead of 3 (its namespace-ignore webhook has failurePolicy Fail, so not 1)
  kubectl -n gatekeeper-system scale deploy/gatekeeper-controller-manager --replicas=2 || true
  kubectl -n gatekeeper-system rollout status deploy/gatekeeper-controller-manager --timeout=240s && ok=1
  kubectl -n gatekeeper-system rollout status deploy/gatekeeper-audit --timeout=120s || true      # the audit pod is optional for the question's availability
  ((ok))
}

install_falco() {
  # 1) apt package. 2) fallback: static tarball (the built-in modern-eBPF probe needs no kernel module or dkms)
  if fetch https://falco.org/repo/falcosecurity-packages.asc /tmp/falco.asc \
     && gpg --batch --yes --dearmor -o /usr/share/keyrings/falco-archive-keyring.gpg /tmp/falco.asc \
     && echo "deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] https://download.falco.org/packages/deb stable main" > /etc/apt/sources.list.d/falcosecurity.list \
     && apt-get update -y \
     && { DEBIAN_FRONTEND=noninteractive FALCO_FRONTEND=noninteractive FALCO_DRIVER_CHOOSER=modern_ebpf FALCOCTL_ENABLED=no apt-get install -y falco || repair_falco_dpkg; }; then
    :
  else
    echo "falco apt install failed - trying the static tarball"
    rm -f /etc/apt/sources.list.d/falcosecurity.list
    local ver; ver=$(latest_tag falcosecurity/falco); ver=${ver:-0.41.0}
    fetch "https://download.falco.org/packages/bin/$(uname -m)/falco-${ver}-$(uname -m).tar.gz" /tmp/falco.tgz || return 1
    tar -xzf /tmp/falco.tgz --strip-components=1 -C / || return 1
    echo "falco $ver unpacked into /"
  fi
  # the question only validates rule files (falco -V); never leave a half-configured service running
  systemctl disable --now falco falco-modern-bpf falco-bpf falco-kmod 2>/dev/null || true
  command -v falco >/dev/null && falco --version 2>&1 | head -1
}

if ((TOOLS)); then
  say "Packages"
  if command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    repair_falco_dpkg || true      # a falco left half-installed by an earlier run would make every apt-get below fail
    apt-get update -y || warn "apt-get update reported errors (a broken repository?) - continuing with what is installed"
    apt-get install -y jq openssl curl ca-certificates apparmor apparmor-utils etcd-client python3 iproute2 gnupg || warn "some packages could not be installed - see the tool check at the end"
    command -v hexdump >/dev/null || apt-get install -y bsdextrautils || apt-get install -y bsdmainutils || warn "hexdump missing - the etcd hexdump part of the encryption question will be skipped"
    command -v crictl >/dev/null || apt-get install -y cri-tools || warn "crictl missing (kubeadm normally brings cri-tools) - the crictl question will be skipped"
  else
    warn "apt-get not found: install jq openssl curl apparmor-utils etcdctl python3 iproute2 yourself."
  fi

  command -v trivy >/dev/null || step "trivy" "https://trivy.dev/latest/getting-started/installation/" install_trivy
  command -v bom >/dev/null || step "bom (SBOM generator)" "download bom-$KB_ARCH-linux from https://github.com/kubernetes-sigs/bom/releases to /usr/local/bin/bom and chmod +x" install_bom
  command -v kubesec >/dev/null || step "kubesec" "https://github.com/controlplaneio/kubesec/releases (kubesec_linux_$KB_ARCH.tar.gz to /usr/local/bin/kubesec)" install_kubesec
  command -v kube-bench >/dev/null || step "kube-bench" "https://github.com/aquasecurity/kube-bench/releases" install_kube_bench
  if ((WITH_FALCO)) && ! command -v falco >/dev/null; then step "falco" "https://falco.org/docs/setup/" install_falco; fi
  if ((WITH_ISTIO)) && ! kubectl -n istio-system get deploy istiod >/dev/null 2>&1; then step "istio (minimal profile)" "https://istio.io/latest/docs/setup/getting-started/ (istioctl install --set profile=minimal)" install_istio; fi
  if ((WITH_GATEKEEPER)) && ! kubectl -n gatekeeper-system get deploy gatekeeper-controller-manager >/dev/null 2>&1; then step "gatekeeper ($GATEKEEPER_RELEASE)" "kubectl apply --server-side -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper/$GATEKEEPER_RELEASE/deploy/gatekeeper.yaml" install_gatekeeper; fi
fi

if command -v crictl >/dev/null && [[ ! -f /etc/crictl.yaml ]]; then
  for sock in /run/containerd/containerd.sock /var/run/crio/crio.sock /run/cri-dockerd.sock; do
    if [[ -S $sock ]]; then printf 'runtime-endpoint: unix://%s\nimage-endpoint: unix://%s\ntimeout: 10\n' "$sock" "$sock" > /etc/crictl.yaml; echo "crictl configured for $sock"; break; fi
  done
fi

if ((UNTAINT)); then
  say "Allow workloads on the control-plane node"
  kubectl taint nodes --all node-role.kubernetes.io/control-plane- 2>/dev/null || true
fi

say "Linking cks-exam"
chmod +x "$HERE/bin/cks-exam"
ln -sf "$HERE/bin/cks-exam" /usr/local/bin/cks-exam
mkdir -p /opt/cks

# AppArmor needs securityfs; some images leave it unmounted even though the kernel supports AppArmor
if [[ ! -d /sys/kernel/security/apparmor ]] && ! grep -qs ' /sys/kernel/security ' /proc/mounts; then
  mount -t securityfs securityfs /sys/kernel/security 2>/dev/null && echo "mounted securityfs on /sys/kernel/security"
fi

say "Tool check (missing tools just remove the matching questions from the pool)"
for t in kubectl jq openssl trivy bom kubesec kube-bench etcdctl hexdump crictl aa-status apparmor_parser falco curl python3; do
  if command -v "$t" >/dev/null; then printf '  ok       %s\n' "$t"; else printf '  missing  %s\n' "$t"; fi
done
if [[ -d /sys/kernel/security/apparmor ]]; then echo "  ok       AppArmor enabled in the kernel"
else echo "  missing  AppArmor in the kernel (/sys/kernel/security/apparmor): the two AppArmor questions are skipped; check: cat /sys/kernel/security/lsm"; fi
for c in "istio:istio-system:istiod:--with-istio" "gatekeeper:gatekeeper-system:gatekeeper-controller-manager:--with-gatekeeper"; do   # optional in-cluster components: their questions need them
  IFS=: read -r cn cns cdep cflag <<< "$c"
  if kubectl -n "$cns" get deploy "$cdep" >/dev/null 2>&1; then printf '  ok       %s (in the cluster)\n' "$cn"; else printf '  missing  %s (optional, in the cluster; its question is skipped. Install: ./install.sh %s)\n' "$cn" "$cflag"; fi
done
cat <<EOF

Ready. Start an exam:   sudo cks-exam start
Practice mode:          sudo cks-exam start --practice
EOF
