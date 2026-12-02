#!/usr/bin/env bash
# Mandatory-test gate. Usage: r17/ci_gate.sh MIN_TESTS LOGFILE -- <test command...>
# Fails (non-zero) if: the command fails or crashes (its exit status is preserved, never piped), ANY test is skipped, or fewer than MIN_TESTS ran.
# Output of the command is always printed. Exit codes: the command's own non-zero code, 91 = skipped tests, 92 = too few tests, 93 = no test summary found.
set +e
min="$1"; log="$2"; shift 2
[ "$1" = "--" ] && shift
"$@" > "$log" 2>&1
rc=$?
cat "$log"
if [ "$rc" -ne 0 ]; then echo "::error::mandatory tests failed (exit $rc)"; exit "$rc"; fi
if grep -Eiq "\.\.\. skipped|skipped=" "$log"; then echo "::error::mandatory tests were skipped"; exit 91; fi
n=$(sed -n 's/^Ran \([0-9][0-9]*\) tests\{0,1\} in.*/\1/p' "$log" | tail -1)
if [ -z "$n" ]; then echo "::error::no test summary found"; exit 93; fi
echo "executed=$n"
if [ "$n" -lt "$min" ]; then echo "::error::too few tests executed ($n < $min)"; exit 92; fi
exit 0
