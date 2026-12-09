# Writing a question

Drop `questions/<domain>-<name>.sh` into the repo; it joins the pool automatically. Copy a small one (`cs-verify-binaries.sh`) as a template.

```bash
TITLE="One-line title shown in `cks-exam list`"
DOMAIN=CS                 # CS | CH | SH | MMV | SC | MLR  (decides the quota slot)
POINTS=7                  # weight in the exam; check weights are normalised to this
PARAMS=(TAG NS APP)       # every variable q_params sets - saved so setup/task/check/solution agree
STUDY=("Label|https://link")   # shown in the report when the question isn't fully solved
q_available() { command -v trivy >/dev/null; }    # optional: question is skipped if this fails

q_params()   { hex TAG 4; pick NS shop billing; NS=$NS-$TAG; rint PORT 3000 9000; }  # RANDOMISE HERE
q_setup()    { k create ns "$NS"; ... }           # create the broken/initial state ($W = /opt/cks/$TAG)
q_task()     { cat <<EOF ... EOF; }               # text shown to the student
q_check()    { chk 3 "what is verified" some_function; ... }   # weight, description, command
q_solution() { cat <<EOF ... EOF; }               # shown after submit
q_cleanup()  { ...; default_cleanup; }            # optional extra undo for `cks-exam reset`
```

Rules:

- **Randomise in `q_params` only**, with `pick VAR a b c`, `rint VAR min max`, `hex VAR n` and `shuffle ARRAY`. They use `$RANDOM`, which the runner seeds per question, so a seed reproduces the exam. Save everything you randomise in `PARAMS`. Do not call them in a `$(...)` subshell.
- Include `TAG` (4 hex chars) in namespace and file names so runs never collide. Do not name a parameter `UID`, `USER` or other bash/system variables.
- `chk WEIGHT "description" cmd args...` passes if `cmd` exits 0. Define check helpers as `_name()` functions and use `k` (kubectl with a request timeout) plus `jq -e`.
- Grade **state**, not commands: accept every valid solution (container-level or pod-level securityContext, annotation or field, ...).
- Edit node files only after `backup_file /path`; `cks-exam reset` restores them.
- Tasks must be solvable without internet access to anything but images and docs where possible, and must state exactly which names/values are required.
- Run `tests/selftest.sh`. If the question can be graded without a cluster (files only), add a `solve_<id>` function in the offline section so CI proves the checker both fails and passes.

## Making a question "killer.sh style"

- 4-8 sub-steps, each with its own `chk` (weights 1-3). Partial credit is the point.
- Give the task exact names for anything the grader looks up by name; leave other names to the student and grade behaviour (`kubectl auth can-i`, `exec`, `--dry-run=server`).
- Add at least one trap that careful reading avoids: a decoy with the same name elsewhere, a sibling object that must stay untouched, a negative requirement ("only", "not", "do not modify"), an ordering rule, a value that must be read from the cluster.
- Ask for evidence files where it makes sense and compute the expected answer from the live state or the generated data at check time.
- Keep the exam solvable in about 6-8 minutes per question; long solutions belong in `q_solution`, with the traps called out in comments.
- `q_solution` is split into parts by marker lines at column 0: `@@ check_fn1 check_fn2` starts the part that fixes those checks, `@@ *` is always shown. The report prints only the parts of missed checks; every check function used in a `chk` line must be named in some marker (qcheck enforces it).
- Solutions must be exam-speed: prefer `grep`/`cut`/`sort -u`/`uniq -c`/`wc -l`, `kubectl get -o wide` or `-o custom-columns=...`, and `jq` only for short paths (`.a[0].b`). qcheck rejects an awk/jq/sed/grep -E/-P filter longer than 125 characters.

## Trap questions (not busywork)

Prefer one hidden consequence over more typing: a fix that breaks something else unless a second change is made (read-only rootfs -> writable /tmp; restricted namespace + quota -> limits on init containers too), a shared object where the obvious change hurts a neighbour, an AND-vs-OR structure, a value that must be read from the cluster. The task states the goal and constraints, never the hidden fix; the grader checks the constraint ("namespace labels unchanged") and the behaviour ("the page is served").

## Variants and tools (enforced by tests/selftest.sh)

- Randomise WHAT is asked, not only names: `pickset REQ 3 a b c d e` chooses 3 of 5 requirements (list them in PARAMS), `has REQ b` tests membership. q_setup creates only the matching state, q_task prints only the chosen requirements, q_check checks only those, q_solution explains all and says which apply. Offer 2-3 flavours of a scenario (kind, direction, algorithm, tool). The test masks every PARAM value and needs >= 3 distinct task texts in 30 seeds.
- Declare `TOOLS=(trivy jq ...)` after DOMAIN. Every tool except kubectl must be named in the task text in at least one variant, phrased as an instruction ("scan the image with trivy"). The runner highlights tool names and prints "Tools for this task".
- Quick check while writing: `bash tests/qcheck.sh <question-id>...` (about 10 s).

## Topics (for `cks-exam drill`)

Declare `TOPICS=(rbac serviceaccount ...)` after TOOLS (lower-case tags; the domain code is added automatically). Reuse existing tags (`cks-exam topics`) so drills find the question; a topic needs several questions to fill a 5-question drill without same-domain fillers.
