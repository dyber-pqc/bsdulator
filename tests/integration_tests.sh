#!/bin/bash
#
# Integration tests: the lochs CLI and FreeBSD's own jail tools run under
# bsdulator, end to end. Every step checks its exit status and its output,
# so any failure fails the run.
#
# Run as root from the repository root after `make` and
# `./scripts/setup_freebsd_root.sh`:
#
#   sudo tests/integration_tests.sh [freebsd-root]
#

set -euo pipefail

ROOT=$(realpath "${1:-./freebsd-root}")
BSDULATOR=${BSDULATOR:-./bsdulator}
LOCHS=${LOCHS:-./lochs}
LD="$ROOT/libexec/ld-elf.so.1"
JAIL=ci_test_$$

pass=0
fail=0
ok() { echo "  ok   $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL $1"; fail=$((fail + 1)); }

# run DESC EXPECTED_STATUS PATTERN CMD...: CMD must exit with
# EXPECTED_STATUS and, unless PATTERN is empty, print a line matching it
run() {
    local desc=$1 want=$2 pattern=$3 out status
    shift 3
    set +e
    out=$("$@" 2>&1)
    status=$?
    set -e
    if [ "$status" -ne "$want" ]; then
        bad "$desc (exit $status, expected $want)"
        printf '%s\n' "$out" | tail -5 | sed 's/^/       /'
    elif [ -n "$pattern" ] && ! printf '%s\n' "$out" | grep -qE "$pattern"; then
        bad "$desc (output lacks /$pattern/)"
        printf '%s\n' "$out" | tail -5 | sed 's/^/       /'
    else
        ok "$desc"
    fi
}

# fbsd PROGRAM ARGS...: run a FreeBSD program from the root through its linker
fbsd() { "$BSDULATOR" "$LD" "$ROOT/$1" "${@:2}"; }

# The name is unique to this run, so a whole-word match anywhere in jls
# output finds it (the IP column may be empty, shifting the fields)
jls_has() { fbsd usr/sbin/jls | grep -qw "$JAIL"; }

[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
for f in "$BSDULATOR" "$LOCHS" "$LD"; do
    [ -x "$f" ] || { echo "missing $f (run make and setup_freebsd_root.sh)"; exit 2; }
done

cleanup() { fbsd usr/sbin/jail -r "$JAIL" >/dev/null 2>&1 || true; }
trap cleanup EXIT

echo "== lochs CLI"
run "lochs --help" 0 "Usage:" "$LOCHS" --help
run "lochs version" 0 "^lochs version [0-9]" "$LOCHS" version
run "lochs images lists the local root" 0 "^freebsd +local" "$LOCHS" images
out=$("$LOCHS" images 2>&1 || true)
if printf '%s\n' "$out" | grep -qi "failed"; then
    bad "lochs images reports no errors"
    printf '%s\n' "$out" | grep -i "failed" | sed 's/^/       /'
else
    ok "lochs images reports no errors"
fi

echo "== FreeBSD programs"
run "echo prints its arguments" 0 "^hello from FreeBSD$" fbsd bin/echo hello from FreeBSD
run "a failing program's exit status comes back" 1 "" fbsd usr/bin/false

echo "== FreeBSD jails"
run "jail -c creates a jail" 0 "" fbsd usr/sbin/jail -c "name=$JAIL" "path=$ROOT" persist
if jls_has; then ok "jls lists the jail"; else bad "jls lists the jail"; fi
run "jexec runs a program in the jail" 0 "^in-jail$" fbsd usr/sbin/jexec "$JAIL" /bin/echo in-jail
run "jail -r removes the jail" 0 "" fbsd usr/sbin/jail -r "$JAIL"
if jls_has; then bad "jls no longer lists the jail"; else ok "jls no longer lists the jail"; fi
run "jail -r of a missing jail fails" 1 "not found" fbsd usr/sbin/jail -r "$JAIL"

echo "== $pass passed, $fail failed"
[ "$fail" -eq 0 ]
