#!/usr/bin/env bash
# Prepare an existing kubeadm cluster (run on the control-plane node, as root) for cks-exam.
#   sudo ./install.sh [--no-falco] [--no-untaint] [--no-tools]
# Installs: jq, openssl, apparmor-utils, etcd-client, trivy, kube-bench, falco (--no-falco to skip),
# allows scheduling on the control plane, and links `cks-exam` into /usr/local/bin.
set -euo pipefail
HERE=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)

WITH_FALCO=1; UNTAINT=1; TOOLS=1
for a in "$@"; do case $a in
  --with-falco) WITH_FALCO=1 ;;
  --no-falco) WITH_FALCO=0 ;;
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

if ((TOOLS)); then
  say "Packages"
  if command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y jq openssl curl ca-certificates apparmor apparmor-utils etcd-client python3 iproute2 gnupg
    command -v hexdump >/dev/null || apt-get install -y bsdextrautils || apt-get install -y bsdmainutils || echo "hexdump missing - the etcd hexdump question will be skipped"
    command -v crictl >/dev/null || apt-get install -y cri-tools || echo "crictl missing (kubeadm normally brings cri-tools) - the crictl question will be skipped"
  else
    echo "apt-get not found: install jq openssl curl apparmor-utils etcdctl python3 iproute2 yourself."
  fi

  if ! command -v trivy >/dev/null; then
    say "trivy"
    curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin
  fi

  if ! command -v bom >/dev/null; then
    say "bom (SBOM generator)"
    url=$(curl -sfL https://api.github.com/repos/kubernetes-sigs/bom/releases/latest | jq -r --arg a "$KB_ARCH" '[.assets[] | select((.name | test("linux")) and (.name | test($a)) and (.name | test("sbom|sha|sig|pem|json") | not))] | .[0].browser_download_url // empty')
    if [[ -n $url ]]; then curl -sfL "$url" -o /usr/local/bin/bom && chmod +x /usr/local/bin/bom && bom version | head -1; else echo "bom download failed - install it from https://github.com/kubernetes-sigs/bom/releases (the SBOM question is skipped without it)"; fi
  fi

  if ! command -v kube-bench >/dev/null; then
    say "kube-bench"
    tag=$(curl -sfL https://api.github.com/repos/aquasecurity/kube-bench/releases/latest | jq -r .tag_name)
    tmp=$(mktemp -d)
    curl -sfL "https://github.com/aquasecurity/kube-bench/releases/download/$tag/kube-bench_${tag#v}_linux_$KB_ARCH.tar.gz" | tar -xz -C "$tmp"
    install -m 0755 "$tmp/kube-bench" /usr/local/bin/kube-bench
    mkdir -p /etc/kube-bench && cp -r "$tmp/cfg" /etc/kube-bench/
    rm -rf "$tmp"
  fi

  if ((WITH_FALCO)) && ! command -v falco >/dev/null; then
    say "falco"
    # 1) apt package. 2) fallback: static tarball (the built-in modern-eBPF probe needs no kernel module or dkms)
    if ! { curl -fsSL https://falco.org/repo/falcosecurity-packages.asc | gpg --batch --yes --dearmor -o /usr/share/keyrings/falco-archive-keyring.gpg \
        && echo "deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] https://download.falco.org/packages/deb stable main" > /etc/apt/sources.list.d/falcosecurity.list \
        && apt-get update -y \
        && DEBIAN_FRONTEND=noninteractive FALCO_FRONTEND=noninteractive FALCO_DRIVER_CHOOSER=none FALCOCTL_ENABLED=no apt-get install -y falco; }; then
      echo "falco apt install failed - trying the static tarball"
      rm -f /etc/apt/sources.list.d/falcosecurity.list
      ver=$(curl -fsSL https://api.github.com/repos/falcosecurity/falco/releases/latest | grep -m1 '"tag_name"' | sed -E 's/.*"([0-9][^"]*)".*/\1/')
      ver=${ver:-0.41.0}
      if curl -fsSL "https://download.falco.org/packages/bin/$(uname -m)/falco-${ver}-$(uname -m).tar.gz" -o /tmp/falco.tgz \
         && tar -xzf /tmp/falco.tgz --strip-components=1 -C /; then
        echo "falco $ver unpacked into /"
      else
        echo "falco install failed (apt and tarball). The falco question is skipped; install it by hand: https://falco.org/docs/setup/"
      fi
    fi
    # the question only validates rule files (falco -V); never leave a half-configured service running
    systemctl disable --now falco falco-modern-bpf falco-bpf falco-kmod 2>/dev/null || true
    command -v falco >/dev/null && falco --version | head -1
  fi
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

say "Tool check (missing tools just remove the matching questions from the pool)"
for t in kubectl jq openssl trivy bom kube-bench etcdctl hexdump crictl aa-status falco curl python3; do
  if command -v "$t" >/dev/null; then printf '  ok       %s\n' "$t"; else printf '  missing  %s\n' "$t"; fi
done
cat <<EOF

Ready. Start an exam:   sudo cks-exam start
Practice mode:          sudo cks-exam start --practice
EOF
