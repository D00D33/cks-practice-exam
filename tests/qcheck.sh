#!/usr/bin/env bash
# Fast check of single questions: bash tests/qcheck.sh cs-netpol sh-seccomp ...
# (syntax, metadata, params deterministic per seed, task/solution render, structural variation, tool mentions)
cd "$(dirname "$0")/.." || exit 1
export PATH="${TMPDIR:-/tmp}:$PATH"
[[ $# -gt 0 ]] || { echo "usage: tests/qcheck.sh QUESTION-ID..."; exit 2; }
QTEST_IDS="$*" bash tests/selftest.sh 2>&1 | grep -vE '^== |^\(qtest' 
