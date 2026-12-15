# cks-practice-exam

A randomized, timed, auto-graded **CKS (Certified Kubernetes Security Specialist)** practice exam that runs on your own kubeadm cluster.

`cks-exam start` sets up 17 scenarios drawn from a pool of 57, you solve them with `kubectl` and a root shell on the node, and `cks-exam submit` grades the cluster state and writes a plain-text report with the checks you missed, how to fix them, and a study plan.

## Quick start

```bash
git clone https://github.com/D00D33/cks-practice-exam && cd cks-practice-exam
sudo ./install.sh          # jq, trivy, bom, kube-bench, apparmor-utils, etcdctl, crictl, Falco (--no-falco to skip)
sudo cks-exam doctor       # which tools and questions are available on this node
sudo cks-exam start        # 17 questions, 120 minutes
```

```
cks-exam list                  overview + time left
cks-exam q 5                   show question 5
cks-exam submit                grade and write the report
cks-exam reset                 undo the exam on the cluster
cks-exam start --practice      unlock `check N` and `solution N` while you work
cks-exam start --seed 4242 --minutes 90     --seed replays an exact exam
```

## Drill one topic

```bash
sudo cks-exam topics                          # topics with question counts
sudo cks-exam drill rbac                      # up to 5 questions on one topic, 8 min each, practice mode
sudo cks-exam drill "Supply Chain Security"   # or a whole exam domain (or its code: cs ch sh mmv sc mlr)
sudo cks-exam drill netpol,ingress --count 3 --seed 7 --strict
```

A drill only uses questions on the topic, so a narrow topic gives fewer than 5 (you are told). `--strict` locks `check`/`solution`.

## How it works

- **Exam draw:** CKS domain weights (2 Cluster Setup, 3 Cluster Hardening, 3 System Hardening, 3 Microservice Vulnerabilities, 3 Supply Chain, 3 Monitoring/Runtime), shuffled.
- **Multi-step scenarios:** 4-8 sub-steps with partial credit per step, in the style of killer.sh. Each domain has trap questions (shared objects, decoys in other namespaces, respawning pods, changes at the wrong layer).
- **Randomized, not just renamed:** every question varies *what is asked or broken* (a random subset of requirements per run), as well as names, ports and paths. The self-test requires at least 3 structurally different task texts per question.
- **State-based grading:** any correct approach passes, and behaviour is tested where possible. Untouched questions score 0. Tools are named in each task and highlighted in the terminal.
- **Report** (`~/.cks-practice/reports/`, 78 columns, no markup; read it with `cat` or `vim`, or `cks-exam report`): score against the 67% pass mark, per-question and per-domain results, a prioritized study list with doc links. Questions with full marks get no solution; for the others, only the solution parts for the checks you missed.

## Requirements

- A kubeadm cluster you can break, ideally a **single control-plane VM** (Ubuntu/Debian, root, internet). Kubernetes 1.30+ recommended.
- **Don't run it on a cluster that matters.** The questions weaken the API server, kubelet and RBAC and ask you to fix them. `cks-exam reset` restores edited node files.
- Missing tools (or no Istio or Gatekeeper, for those questions; a real VM kernel for live Falco) remove the questions that need them from the pool. The two live AppArmor questions need a real VM kernel (not a container); three kernel-free AppArmor questions work anywhere.

## Question bank (57)

| Domain | Topics |
|---|---|
| Cluster Setup | NetworkPolicy lockdown, kube-bench on the kubelet and the control plane (etcd, controller-manager, scheduler, file permissions), Ingress TLS (and a broken one), verifying binaries by checksum, protecting the node-metadata endpoint with egress NetworkPolicies |
| Cluster Hardening | least-privilege and hidden RBAC, ClusterRoleBinding cleanup, broken Role/RoleBinding, ServiceAccount tokens (automount, projected), kube-apiserver flags, a new user through the CSR API |
| System Hardening | AppArmor (live and kernel-free), seccomp, Pod Security Admission, rogue listener, hostPath read-only, host firewall rules with ufw |
| Minimize Microservice Vulnerabilities | securityContext, RuntimeClass, Secret encryption at rest (etcd + hexdump), Secret as a file, Istio sidecar injection + strict mTLS (needs Istio: `install.sh --with-istio`) |
| Supply Chain Security | trivy (scan, extract, multi-image), kubesec scan-and-fix, Dockerfile review (rewrite insecure lines, CMD to exec-form ENTRYPOINT), SBOM with bom/trivy, ValidatingAdmissionPolicy registry allowlist, Dockerfile/manifest review, private registry pull secrets, ImagePolicyWebhook against a fake webhook server, OPA Gatekeeper constraints (needs Gatekeeper: `install.sh --with-gatekeeper`) |
| Monitoring, Logging, Runtime | Falco rules (write, override, repair), Falco and audit-log forensics, Falco as a live service (find the offending pod), audit policy (file and webhook backends), runtime investigation with crictl, immutable containers (read-only root filesystems) |

Add your own: see [docs/WRITING_QUESTIONS.md](docs/WRITING_QUESTIONS.md). A file in `questions/` joins the pool.

## Tests

`bash tests/selftest.sh` runs offline (no cluster): syntax, parameters and rendering over many seeds, selection quotas, grading logic for the local questions, and the full `start -> submit -> reset` flow against a stub `kubectl`. CI runs it on every push. Cluster-side checks need a real cluster; if one misbehaves, open an issue with your Kubernetes version, the seed (`cks-exam list`) and `~/.cks-practice/state/setup.log`.

## Disclaimer

Unofficial. Not affiliated with or endorsed by The Linux Foundation or CNCF. The tasks are original practice scenarios written against the public curriculum.

## License

MIT
