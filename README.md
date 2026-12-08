# cks-practice-exam

A randomized, timed, auto-graded **CKS (Certified Kubernetes Security Specialist)** practice exam that runs on your **own kubeadm cluster**.

`install.sh` prepares the cluster and tools, `cks-exam start` sets up **17 scenarios**, you work through them with `kubectl` and a root shell on the node, and `cks-exam submit` grades everything and writes a report with **solutions and a study plan**.

## Built like killer.sh: long, multi-step, read-carefully tasks

- **Each question is a small scenario with 4-8 sub-steps** and partial credit per step (typical points: 7-12). Examples: build three NetworkPolicies *and* delete the leftover that opens everything; fix an AppArmor profile that doesn't load, load it, apply it, *and* keep a second pod unconfined; scan four images, delete the vulnerable ones, label the rest and report counts to files.
- **Exam traps** (the point of the harder questions, not busywork): a Deployment that never gets a pod because the namespace enforces `restricted` *and* a ResourceQuota demands limits on every container (init container included) *and* nginx needs an `emptyDir` once the root filesystem is read-only - and relabelling the namespace is penalised; a NetworkPolicy where one list item (`namespaceSelector` AND `podSelector`) differs from two (OR), a namespace that needs a label, and an `ipBlock` with `except`; a ServiceAccount shared by two Deployments where disabling automount on the SA breaks the neighbour and the real answer is a pod-level setting plus a projected, audience-bound token that is decoded and checked.
- **Review-and-fix and scan-and-extract questions**: something existing is broken and you find out why (a ServiceAccount that gets Forbidden because of three independent mistakes, an Ingress whose TLS secret has the wrong type, certificate host and secret reference, a Falco rules file that does not load) or you pull specific data out of a tool (trivy findings into a file, a container ID and host PID with crictl, the encryption-at-rest question, where you read the Secret raw from etcd with `etcdctl | hexdump -C` before and after enabling encryption). Which mistakes are present changes every run.
- **Real variants, not just new names.** Every question randomises *what is asked or broken*, not only object names: a random subset of requirements per run (e.g. 3 of 5 RBAC faults, 4 of 6 audit-log questions, 8 of 13 Dockerfile/manifest defects), a random flavour of the scenario (hash algorithm, which release to keep, tool to generate an SBOM, which profile role a pod needs). The self-test fails any question whose task text has fewer than 3 structural variants in 30 seeds.
- **Tools are named and highlighted.** Each task says which tool to use ("scan with trivy", "use bom to create an SBOM", "read it with jq", "verify with sha256sum") and `cks-exam q N` prints a "Tools for this task" line; tool and command names are shown in bold yellow, generated names, namespaces, ports and paths in bold cyan. The self-test enforces that every tool a question needs is named in its text.
- **Trap catalogue** (several kinds per domain): *shared object* (a ServiceAccount, ClusterRoleBinding or ClusterRole that a neighbour depends on - delete it and you lose points); *wrong layer* (`readOnly` belongs on the volumeMount, not the hostPath; automount on the pod, not the SA); *respawn* (delete a pod and its Deployment/CronJob brings it back); *hidden sources* (the same permission granted by a Role, `edit` and a ClusterRole at once); *second container* (init containers and sidecars are checked, scanned and constrained too); *silent failure* (hostPath `DirectoryOrCreate` hides a typo); *weakening the guard* (relabelling the namespace or editing the quota is penalised); *scan flags* (`--ignore-unfixed` changes the answer).
- **More traps that reward careful reading**: decoy objects with the same name in another namespace, a binding whose subject is a *group*, a binding that mixes subjects (edit, don't delete), read-only rootfs that breaks an app unless you add an `emptyDir`, a checksum file for the wrong release, a Secret that must be projected as *one key, one file name, mode 0400*, a Deployment that must be changed while its sibling must not be touched.
- **Evidence steps**: many tasks ask you to write findings to a file (kube-bench output before/after, violating pods, the certificate's expiry date, audit-log answers, resolved executable path). These are checked against ground truth computed at grading time.

## Why you can't just memorise it

- **Question pool of 45, exam of 17.** Each run draws from the pool using the CKS domain weights (2 Cluster Setup, 3 Cluster Hardening, 3 System Hardening, 3 Microservice Vulnerabilities, 3 Supply Chain, 3 Monitoring/Runtime), then shuffles the order.
- **Every task is parameterised.** Namespaces, names, ports, UIDs, registries, key names, file paths, users, tier labels, which settings are broken, which syscall is blocked, and which of two Pod Security levels applies change every run. Several questions randomise *what is wrong* (the kubelet question breaks a random subset of three settings; the API-server question flags three of four; the AppArmor profile has one of two different syntax errors).
- **The grader checks cluster state, not your commands.** Any correct approach passes, and behaviour is tested where possible (writes denied inside a confined pod, a blocked syscall failing, an admission policy rejecting a dry-run pod, audit events appearing in the log).
- **Dynamic grading where static answers would go stale.** The trivy question re-scans at submit time. The audit-policy question creates probe objects and reads your log.
- `--seed N` replays an exact exam, so you can retry the questions you failed.

## Drill one topic

```bash
sudo cks-exam topics                         # what you can drill, with question counts
sudo cks-exam drill rbac                     # 5 questions about RBAC, 40 minutes, practice mode
sudo cks-exam drill falco --count 3          # fewer (or more) questions
sudo cks-exam drill netpol,ingress --seed 7  # several topics at once; --seed replays the same drill
sudo cks-exam drill "Supply Chain Security"  # a whole exam domain by its name (quotes optional) ...
sudo cks-exam drill system hardening         # ... or unquoted, any case
sudo cks-exam drill sh --strict              # ... or by code (cs ch sh mmv sc mlr); --strict locks check/solution
sudo cks-exam drill "Cluster Setup,Cluster Hardening" --count 8
```

General topics are the six exam domains (Cluster Setup, Cluster Hardening, System Hardening, Minimize Microservice Vulnerabilities, Supply Chain Security, Monitoring/Logging/Runtime Security); specific topics are narrower (`rbac`, `falco`, `seccomp`, `trivy`, ...).

A drill draws 5 randomised questions on the topic (8 minutes each by default, `--minutes` to change), keeps `check N` and `solution N` unlocked so you can learn from each question (add `--strict` for exam conditions), and `submit` gives the same report with solutions and study links. If a topic has fewer than 5 questions, the rest come from the same domain and you are told.

## Requirements

- A kubeadm cluster you can break. A **single control-plane node** (VM) is best, as the tasks edit static pod manifests, the kubelet config and systemd units on the node. Kubernetes **1.30+** is recommended (one question uses ValidatingAdmissionPolicy, another the `appArmorProfile` field).
- Ubuntu/Debian node, root access, internet access (images, trivy DB).
- **Do not run this on a cluster that matters.** The questions deliberately weaken, then ask you to fix, the API server, kubelet and RBAC. `cks-exam reset` restores the edited files, but treat the cluster as disposable.

## Quick start

```bash
git clone https://github.com/D00D33/cks-practice-exam && cd cks-practice-exam
sudo ./install.sh                # jq, trivy, kube-bench, apparmor-utils, etcdctl, Falco (skip with --no-falco)
sudo cks-exam start              # 17 questions, 120 minutes
```

```
cks-exam list                 overview of the 17 tasks + time left
cks-exam q 5                  show question 5
cks-exam time                 time left
cks-exam submit               grade and write the report (asks for confirmation)
cks-exam reset                undo the exam on the cluster (namespaces, backed-up node files)
cks-exam start --seed 4242 --minutes 90
cks-exam start --practice     unlocks `check N` and `solution N` while you work
```

Tools missing on the node simply remove the questions that need them from the pool (AppArmor, trivy, falco, etcdctl, ...); the runner tells you which.

## What you get after `submit`

A plain-text report in `~/.cks-practice/reports/` (78 columns, no markup: read it with `cat` or `vim`; `cks-exam report` prints the newest): total score vs the 67% pass mark, a score per question, a per-domain table against the exam weights, a prioritized **"what to study next"** list (weak domains first, with doc links), and for every question the checks you passed or failed plus the **full solution**.

## Question bank

| Domain | Scenarios |
|---|---|
| Cluster Setup | three-tier NetworkPolicy lockdown (deny, DNS, scoped allows, egress) · kube-bench audit + kubelet fix with before/after evidence · two-path Ingress with TLS + cert expiry · checksum-verify two releases and install the genuine binary |
| Cluster Hardening | least-privilege RBAC for three ServiceAccounts (incl. `resourceNames` and a cluster-scoped rule) · ServiceAccount tokens off here, on there · kube-apiserver flags + document its config · audit ClusterRoleBindings (group subject, mixed subjects, decoys) |
| System Hardening | write AppArmor profiles from a spec (enforce + complain, behaviour-tested) · three kernel-free AppArmor questions for containers (write profiles and fix a Pod manifest; repair a broken profile file; fix a Deployment/DaemonSet that never gets its profile using a saved `aa-status` output) - all graded statically with `apparmor_parser -Q` · seccomp: pick the logging/blocking/allow profile files, fix a dangling reference, write your own profile · repair/load/enforce an AppArmor profile · seccomp: block a syscall for one Deployment, RuntimeDefault for another · Pod Security Admission on three namespaces incl. a non-invasive violation report · remove one rogue listener, keep the legitimate one |
| Minimize Microservice Vulnerabilities | two-container securityContext hardening that must still run · RuntimeClasses with overhead · Secret encryption at rest across namespaces, verified in etcd · Secret as a single mode-0400 file, immutable |
| Supply Chain Security | trivy: delete, label, report · ValidatingAdmissionPolicy registry allowlist (Deny in one namespace, Warn in another) · Dockerfile + .dockerignore + manifest review · private registry: pull secrets, digest pinning, leftover credential |
| Monitoring, Logging, Runtime | Falco: customise default rules (override/exception/disable) + file/JSON output · Falco alert-log forensics · second audit-policy variant (non-resource URLs, verb filters, omitManagedFields, rotation; never in the same exam as the first) · rule-ordered API audit policy with behavioural probes · runtime investigation with three different actions · Falco list + macro + two rules · six-answer audit-log analysis |

Add your own: see [docs/WRITING_QUESTIONS.md](docs/WRITING_QUESTIONS.md). Drop a file in `questions/` and it joins the pool.

## Tests

`tests/selftest.sh` runs offline (no cluster): syntax of every script, parameter generation and rendering for each question over many seeds, selection quotas and determinism, grading logic for the questions that are fully local, and the whole `start -> submit -> reset` flow against a stub `kubectl`. CI runs it on every push.

**Not covered by CI:** the cluster-side setup and checks need a real kubeadm cluster, which GitHub Actions can't provide. If a question misbehaves on your cluster version, open an issue with your Kubernetes version, the seed (`cks-exam list` prints it) and `~/.cks-practice/state/setup.log`.

## Disclaimer

Unofficial. Not affiliated with or endorsed by The Linux Foundation or CNCF. The real exam runs in a remote desktop with a different environment; these tasks are original practice scenarios written against the public curriculum.

## License

MIT
