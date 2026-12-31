#!/usr/bin/env bash
set -euo pipefail

# nixpkgs builds this pinned release outside a Git checkout.
bazel_pin="bazel $(cat .bazelversion)"
bazel_actual=$(bazel --version)
case "$bazel_actual" in
  "$bazel_pin"|"$bazel_pin- (@non-git)") ;;
  *) printf 'Expected %s, got %s\n' "$bazel_pin" "$bazel_actual" >&2; exit 1 ;;
esac
expected=$(sed -n 's|^leanprover/lean4:v||p' lean-toolchain)
actual=$(lean --version | sed -n 's/^Lean (version \([^,]*\),.*/\1/p')
if [[ -z "$expected" || "$actual" != "$expected" ]]; then
  printf 'Expected Lean %s, got %s\n' "$expected" "$actual" >&2
  exit 1
fi

ifrl-bazel test --nobuild_tests_only //:all

# The acceptance corpus requires zstd and the differential test uses the
# pinned Z3/Hypothesis environment. Run both against the just-linked CLIs.
unset BUILDBUDDY_API_KEY BUILDBUDDY_AUTH_RC
test -x bazel-bin/ixyk-golden-check
test -x bazel-bin/ixyk-differential-eval
python3 tools/ci_lean.py --executable "$PWD/bazel-bin/ixyk-golden-check"
PYTHONPATH="$PWD" nix shell --impure --file tools/lean_fuzz_env.nix \
  --command python -m tools.lean_differential --executable "$PWD/bazel-bin/ixyk-differential-eval"
