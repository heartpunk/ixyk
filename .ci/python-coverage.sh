#!/usr/bin/env bash
set -euo pipefail
# This coverage runtime needs IXYK's Nix Python, XED and process namespace.
export IFRL_BUILDBUDDY_MODE=local
unset BUILDBUDDY_API_KEY BUILDBUDDY_AUTH_RC
if [[ -z ${IXYK_NIX_PYTHON_ROOT:-} ]]; then
  # Check the shell-provided runtime before re-entering this script.
  # shellcheck disable=SC2016
  exec nix develop --no-write-lock-file --command bash -ec '
    : "${IXYK_NIX_PYTHON_ROOT:?}"
    exec bash .ci/python-coverage.sh
  '
fi
export IFRL_NIX_PYTHON_ROOT="${IXYK_NIX_PYTHON_ROOT:?}"
export IFRL_NIX_PYTHON_RUNTIME="${IXYK_NIX_PYTHON_RUNTIME:?}"
mkdir -p ci-reports/bazel-coverage
mapfile -t targets < .ci/python-targets.txt
excluded_target=//extractor:acquire_cli_test
coverage_targets=()
for target in "${targets[@]}"; do
  [[ "$target" =~ ^//(extractor|antiunification):[a-z0-9_]+_test$ ]]
  if [[ "$target" != "$excluded_target" ]]; then
    coverage_targets+=("$target")
  fi
done
test "${#coverage_targets[@]}" -gt 0
# Run every other ordinary test once and build the native and Python CLIs.
# The catalog and its consumers regenerate the corpus with per-opcode fuzz
# budgets. Their independent replay stays outside this coverage run.
ordinary=(//antiunification:all //extractor:all //tools:all //catalog:generators
  -//tools:update_golden -//tools:check_golden)
for target in "${coverage_targets[@]}"; do
  ordinary+=("-$target")
done
set +e
python3 "${IFRL_CI_ROOT:?}/ci/python.py" coverage
tools_status=$?
# This target passes in normal CI but its 60-second fuzz budget is consumed
# before any fuzz executions when Bazel instruments it for coverage.
ifrl-bazel test --nobuild_tests_only --jobs=2 --local_resources=memory=6000 \
  --spawn_strategy=local --strategy=TestRunner=local \
  --nocache_test_results --test_timeout=0,0,2400,0 \
  -- "${ordinary[@]}" 2>&1 | tee ci-reports/bazel-coverage/uninstrumented-test.log
uninstrumented_status=${PIPESTATUS[0]}
bash "$IFRL_CI_ROOT/ci/bazel-coverage.sh" --jobs=2 --local_resources=memory=6000 \
  --spawn_strategy=local --strategy=TestRunner=local \
  --test_timeout=0,0,2400,0 \
  --instrumentation_filter='^//(antiunification|extractor|tools)' \
  "${coverage_targets[@]}" 2>&1 | tee ci-reports/bazel-coverage/tests.log
bazel_status=${PIPESTATUS[0]}
set -e
printf '{"tools_exit_code":%s,"uninstrumented_exit_code":%s,"bazel_exit_code":%s,"coverage_excluded_targets":["%s"]}\n' \
  "$tools_status" "$uninstrumented_status" "$bazel_status" "$excluded_target" > ci-reports/bazel-coverage/status.json
test "$tools_status" -eq 0 && test "$uninstrumented_status" -eq 0 && test "$bazel_status" -eq 0
