#!/usr/bin/env bash
set -euo pipefail

test "$(bazel --version)" = "bazel $(cat .bazelversion)"
expected=$(sed -n 's|^leanprover/lean4:v||p' lean-toolchain)
actual=$(lean --version | sed -n 's/^Lean (version \([^,]*\),.*/\1/p')
test -n "$expected" && test "$actual" = "$expected"

ifrl-bazel test --nobuild_tests_only //:all

# The acceptance corpus requires zstd and the differential test uses the
# pinned Z3/Hypothesis environment. Run both against the just-linked CLIs.
unset BUILDBUDDY_API_KEY BUILDBUDDY_AUTH_RC
test -x bazel-bin/ixyk-golden-check
test -x bazel-bin/ixyk-differential-eval
python3 tools/ci_lean.py --executable "$PWD/bazel-bin/ixyk-golden-check"
PYTHONPATH="$PWD" nix shell --impure --file tools/lean_fuzz_env.nix \
  --command python -m tools.lean_differential --executable "$PWD/bazel-bin/ixyk-differential-eval"
