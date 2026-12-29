#!/usr/bin/env bash
#
# mayhem/test.sh — RUNS binrw's own test suite (built by mayhem/build.sh) and reports CTRF.
# The tests assert parsed values, so a program neutered to exit(0) produces no results and fails.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

ARGS_FILE="$SRC/target/.mayhem-test-args"
[ -f "$ARGS_FILE" ] || { echo "ERROR: $ARGS_FILE missing — mayhem/build.sh did not build the tests" >&2; emit_ctrf cargo-test 0 1; exit 1; }
mapfile -t TEST_ARGS < "$ARGS_FILE"

out=""
for cmd in "-p binrw --no-fail-fast ${TEST_ARGS[*]}" "-p binrw --doc" "-p binrw_derive --no-fail-fast"; do
  # shellcheck disable=SC2086
  o="$(env -u RUSTFLAGS cargo test $cmd 2>&1)"
  echo "$o"
  out+="$o"$'\n'
done
passed=0; failed=0; skipped=0
while read -r p f i; do
  passed=$((passed + p)); failed=$((failed + f)); skipped=$((skipped + i))
done < <(sed -n 's/^test result: [a-zA-Z]*\. \([0-9]*\) passed; \([0-9]*\) failed; \([0-9]*\) ignored.*/\1 \2 \3/p' <<<"$out")
# A cargo error (compile failure) prints no "test result" line for that run: count it as a failure.
grep -q '^error' <<<"$out" && failed=$((failed + 1))
# Suite must have run something (an exit(0)-neutered build prints no results).
if [ $((passed + failed)) -eq 0 ]; then failed=1; fi
emit_ctrf cargo-test "$passed" "$failed" "$skipped"
