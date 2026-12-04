#!/bin/bash
# report.sh <run dir>: the overview of one test run (make seq-all, enc-all, a row, or make report).
# Lists every cell of build/logs/<run>/ with its outcome, then every test of every cell with its
# outcome, from the "[PASS] / [FAIL]" lines of each tests.log. Writes <run dir>/report.md and prints
# the summary tables. Exit code: 0 if every cell passed.
set -eu
dir="${1:?usage: report.sh <run dir>}"
dir="${dir%/}"
[[ -d "$dir" ]] || { echo "report.sh: no run directory $dir" >&2; exit 1; }
run=$(basename "$(cd "$dir" && pwd -P)")
out="$dir/report.md"

# cells of one suite, in the order they ran
cells() { for c in $(ls -dtr "$dir"/"$1"-*/ 2>/dev/null); do [[ -f "$c/tests.log" ]] && basename "$c"; done; true; }
result() { sed -n "s/^== $1: \([A-Z]*\).*/\1/p" "$dir/$1/tests.log" | tail -1; }
seconds() { sed -n "s/^== $1: [A-Z]* in \([0-9]*\) s.*/\1/p" "$dir/$1/tests.log" | tail -1; }
count() { grep -c "^\[$2\]" "$dir/$1/tests.log" || true; }

summary() { # summary <prefix> <title>: the table of one suite
  local c res pass fail n=0 bad=0 tp=0 tf=0
  [[ -n "$(cells "$1")" ]] || return 0
  printf '\n## %s\n\n| Cell | Result | Passed | Failed | Time |\n| --- | --- | --- | --- | --- |\n' "$2"
  for c in $(cells "$1"); do
    res=$(result "$c") pass=$(count "$c" PASS) fail=$(count "$c" FAIL)
    res=${res:-INCOMPLETE}
    [[ "$res" == PASSED ]] || bad=$((bad + 1))
    [[ "$res" != FAILED || "$fail" -gt 0 ]] || res="FAILED (setup, see tests.log)"
    n=$((n + 1)) tp=$((tp + pass)) tf=$((tf + fail))
    printf '| %s | %s | %s | %s | %s s |\n' "$c" "$res" "$pass" "$fail" "$(seconds "$c")"
  done
  printf '| **%d cell%s** | **%s** | **%d** | **%d** | |\n' "$n" "$( ((n == 1)) || echo s)" "$( ((bad)) && echo "$bad FAILED" || echo PASSED)" "$tp" "$tf"
}

details() { # details <prefix>: every test of every cell, grouped by test script
  local c
  for c in $(cells "$1"); do
    printf '\n### %s: %s\n' "$c" "$(result "$c")"
    sed -nE -e 's/^# (test-[a-z0-9]+\.sh[^,]*).*/\n**\1**\n/p' -e 's/^\[(PASS|FAIL)\] /- \1 /p' "$dir/$c/tests.log"
    [[ "$(result "$c")" == PASSED ]] || printf '\n_Logs: `%s/`_\n' "$dir/$c"
  done
}

{
  printf '# Test report %s\n\ndoronicum %s, %s\n' "$run" "$(git describe --tags --always 2>/dev/null || echo dev)" "$(date '+%Y-%m-%d %H:%M:%S')"
  summary seq "doronicum: own tests"
  summary enc "Encryptors against doronicum"
  printf '\n---\n\n# Every test\n'
  details seq
  details enc
} > "$out"

# the terminal: the summary tables only
sed -n '/^# Every test/q;p' "$out" | sed '/^---$/d'
echo "report: $out"
! grep -qE '^\| [a-z].* \| (FAILED|INCOMPLETE)' "$out"
