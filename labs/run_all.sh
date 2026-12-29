#!/usr/bin/env bash
# Run every offline lab script (vulnerable_* + fixed_*) across all labs.
# Pure Python 3 stdlib — no deps, no network, no external services.
# Reports PASS/FAIL per script; exits non-zero if any script fails.
#
# Notes:
#  - A lab dir with a .skip_run_all marker is skipped (e.g. vuln-api/, which needs Flask + a server).
#  - vuln-api/ is the deliberately-vulnerable LOCAL JSON API target for the tool/recon pages — run it
#    manually (see labs/vuln-api/README.md), never in CI.
set -u

cd "$(dirname "$0")" || exit 2
pass=0; fail=0; skipped=0; ran=0
failed_list=()

for dir in */; do
  dir="${dir%/}"
  [ -d "$dir" ] || continue
  if [ -f "$dir/.skip_run_all" ]; then
    echo "SKIP  $dir/ (.skip_run_all)"; skipped=$((skipped+1)); continue
  fi
  shopt -s nullglob
  scripts=( "$dir"/vulnerable_*.py "$dir"/fixed_*.py )
  shopt -u nullglob
  [ ${#scripts[@]} -eq 0 ] && continue
  for s in "${scripts[@]}"; do
    base="$(basename "$s")"
    if ( cd "$dir" && python3 -I "$base" >/dev/null 2>/tmp/_lab_err ); then
      echo "PASS  $s"; pass=$((pass+1))
    else
      echo "FAIL  $s"; sed 's/^/        /' /tmp/_lab_err; fail=$((fail+1)); failed_list+=("$s")
    fi
    ran=$((ran+1))
  done
done

echo "------------------------------------------------------------"
echo "ran $ran script(s); PASS=$pass FAIL=$fail; skipped dirs=$skipped"
echo "(vuln-api/ is the local Flask JSON API target — run it manually per its README)"
if [ "$fail" -ne 0 ]; then
  printf 'FAILED:\n'; printf '  - %s\n' "${failed_list[@]}"; exit 1
fi
echo "ALL OFFLINE LABS OK"
