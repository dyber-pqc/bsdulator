#!/bin/bash
#
# Isolation regression suite: checks that each boundary in
# docs/threat-model.md holds, for a throwaway container. Every check is a
# plain operation that must be refused or must find nothing, or a property
# read from /proc; nothing here tries to break out.
#
# Run as root on a lochs host with the freebsd:15 image (it has FreeBSD's
# cc; ISOLATION_IMAGE picks another). Exits non-zero if any check fails.
#
#   sudo tests/isolation_suite.sh
#
# In the container (tests/freebsd/isolation_check.c): the root is the top
# of its filesystem; a host file is not reachable, nor through
# /proc/1/root; mounting, mknod and module loading are refused; a host
# process cannot be signalled or traced; /proc/sys is read-only; /dev
# holds only the expected entries; the dashboard is not reachable; the
# hostname is the container's own, not the host's.
#
# From the host: every process in the container has a uid in its range,
# its own namespaces, at most Docker's capabilities, no_new_privs,
# seccomp and the container's cgroup; the tracer holds only
# CAP_SYS_PTRACE; the root is mounted nodev,nosuid; storage and the
# dashboard token are root-only; the host's canary file, canary process
# and hostname are untouched; a canary variable in the caller's
# environment does not reach "lochs exec", but the container's own -e
# variable does; Lochs does not follow a container's symlink to a host
# file.

set -u
NAME=${ISOLATION_CONTAINER:-isocheck}
IMAGE=${ISOLATION_IMAGE:-freebsd:15}
HERE=$(cd "$(dirname "$0")" && pwd)
SRC="$HERE/freebsd/isolation_check.c"
DOCKER_CAPS=$((0xa80425fb))      # Docker's default capability set
PTRACE_CAP=$((1 << 19))

pass=0
fail=0
ok() { echo "  ok   $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL $1"; fail=$((fail + 1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
command -v lochs >/dev/null || { echo "lochs is not installed"; exit 2; }

# Canaries the container must not reach
CANDIR=$(mktemp -d /var/tmp/lochs-isolation.XXXXXX)
echo "canary $$ $(date +%s)" > "$CANDIR/canary"
chmod 644 "$CANDIR/canary"
CANARY_SUM=$(sha256sum "$CANDIR/canary" | cut -d' ' -f1)
sleep 900 &
HOSTPID=$!
HOSTNAME0=$(hostname)

cleanup() {
    lochs stop "$NAME" >/dev/null 2>&1
    lochs rm -f "$NAME" >/dev/null 2>&1
    kill "$HOSTPID" 2>/dev/null
    rm -rf "$CANDIR"
}
trap cleanup EXIT

echo "== setting up container $NAME"
lochs rm -f "$NAME" >/dev/null 2>&1
lochs create "$NAME" -i "$IMAGE" -e ISOLATION=1 >/dev/null || { echo "cannot create $NAME"; exit 2; }
lochs start "$NAME" >/dev/null 2>&1 || { echo "cannot start $NAME"; exit 2; }
lochs cp "$SRC" "$NAME:/root/isolation_check.c" >/dev/null || exit 2
lochs exec "$NAME" /usr/bin/cc -O1 -o /root/isolation_check /root/isolation_check.c >/tmp/isolation-cc.log 2>&1 \
    || { cat /tmp/isolation-cc.log; exit 2; }

echo "== inside the container"
OUT=$(lochs exec "$NAME" /root/isolation_check "$CANDIR/canary" "$HOSTPID" 2>&1)
echo "$OUT" | grep -q '^DONE' || { echo "$OUT" | tail -5; bad "the in-container checks ran to the end"; }
while read -r verdict id detail; do
    case "$verdict" in
        PASS) ok "$id ($detail)" ;;
        FAIL) bad "$id ($detail)" ;;
    esac
done <<EOF
$OUT
EOF
CHOST=$(echo "$OUT" | awk '$1 == "INFO" && $2 == "hostname" {print $3}')
check "the container has its own hostname ($CHOST)" '[ "$CHOST" = "$NAME" ] && [ "$CHOST" != "$HOSTNAME0" ]'

echo "== from the host"
# Something to inspect: a program left running in the container
lochs exec "$NAME" /bin/sleep 60 >/dev/null 2>&1 &
EXECPID=$!
sleep 2
HOLDER=$(cat "/var/lib/lochs/ns/$NAME.pid" 2>/dev/null)
BASE=$(cat "/var/lib/lochs/ids/$NAME" 2>/dev/null)
check "holder process found" '[ -n "$HOLDER" ] && [ -d /proc/$HOLDER ]'
check "container has its own uid range" '[ -n "$BASE" ] && [ "$BASE" -ge 165536 ]'

CUSERNS=$(readlink "/proc/$HOLDER/ns/user")
members=""
for d in /proc/[0-9]*; do
    p=${d#/proc/}
    [ "$(readlink "$d/ns/user" 2>/dev/null)" = "$CUSERNS" ] && members="$members $p"
done
nmem=$(echo $members | wc -w)
check "processes in the container's user namespace ($nmem)" '[ "$nmem" -ge 3 ]'

uid_bad="" ns_bad="" cap_bad="" nnp_bad="" sec_bad="" cg_bad="" tracer=0
for p in $members; do
    st="/proc/$p/status"
    [ -r "$st" ] || continue
    [ "$p" = "$HOLDER" ] && continue      # the holder: checked by its namespaces only
    u=$(awk '/^Uid:/{print $2}' "$st")
    if [ "$u" -lt "$BASE" ] || [ "$u" -ge $((BASE + 65536)) ]; then uid_bad="$uid_bad $p:$u"; fi
    for ns in mnt pid net uts ipc cgroup; do
        [ "$(readlink /proc/$p/ns/$ns)" = "$(readlink /proc/1/ns/$ns)" ] && ns_bad="$ns_bad $p:$ns"
    done
    bnd=$((16#$(awk '/^CapBnd:/{print $2}' "$st")))
    eff=$((16#$(awk '/^CapEff:/{print $2}' "$st")))
    [ $((bnd & ~DOCKER_CAPS)) -ne 0 ] && cap_bad="$cap_bad $p:bnd"
    [ $((eff & ~(DOCKER_CAPS | PTRACE_CAP))) -ne 0 ] && cap_bad="$cap_bad $p:eff"
    [ "$eff" -eq "$PTRACE_CAP" ] && tracer=$((tracer + 1))
    [ "$(awk '/^NoNewPrivs:/{print $2}' "$st")" = 1 ] || nnp_bad="$nnp_bad $p"
    [ "$(awk '/^Seccomp:/{print $2}' "$st")" = 2 ] || sec_bad="$sec_bad $p"
    grep -q "^0::/lochs/$NAME\$" "/proc/$p/cgroup" 2>/dev/null || cg_bad="$cg_bad $p"
done
check "container processes run as container uids${uid_bad:+ (not:$uid_bad)}" '[ -z "$uid_bad" ]'
check "container processes have their own namespaces${ns_bad:+ (shared:$ns_bad)}" '[ -z "$ns_bad" ]'
check "container processes hold at most Docker's capabilities${cap_bad:+ (over:$cap_bad)}" '[ -z "$cap_bad" ]'
check "the tracer holds only CAP_SYS_PTRACE" '[ "$tracer" -ge 1 ]'
check "container processes have no_new_privs${nnp_bad:+ (not:$nnp_bad)}" '[ -z "$nnp_bad" ]'
check "container processes run under seccomp${sec_bad:+ (not:$sec_bad)}" '[ -z "$sec_bad" ]'
check "container processes are in the container's cgroup${cg_bad:+ (not:$cg_bad)}" '[ -z "$cg_bad" ]'

ROOTFLAGS=$(awk '$5 == "/" {print $6}' "/proc/$HOLDER/mountinfo" | head -1)
check "the container root is mounted nodev,nosuid ($ROOTFLAGS)" 'echo "$ROOTFLAGS" | grep -q nodev && echo "$ROOTFLAGS" | grep -q nosuid'
for d in images containers volumes; do
    [ -d "/var/lib/lochs/$d" ] || continue
    check "/var/lib/lochs/$d is root-only" '[ "$(stat -c %a /var/lib/lochs/$d)" = 700 ]'
done
[ -f /var/lib/lochs/dashboard.token ] && check "the dashboard token is root-only" '[ "$(stat -c %a /var/lib/lochs/dashboard.token)" = 600 ]'
wait "$EXECPID" 2>/dev/null

echo "== the container's environment"
# A variable in the caller's environment (where tokens and keys live) must
# not reach the container; the container's own -e variable must
ENVCANARY="lochs-env-canary-$$"
CENV=$(LOCHS_ISOLATION_ENV_CANARY="$ENVCANARY" lochs exec "$NAME" /usr/bin/env 2>&1)
check "exec ran env" 'echo "$CENV" | grep -q "^PATH="'
check "the caller's canary variable does not reach the container" \
    '! echo "$CENV" | grep -q -e LOCHS_ISOLATION_ENV_CANARY -e "$ENVCANARY"'
check "the container's own -e variable does" 'echo "$CENV" | grep -qx "ISOLATION=1"'
check "HOME is the container's (/root)" 'echo "$CENV" | grep -qx "HOME=/root"'

echo "== Lochs on the host and the container's symlinks"
# The container points lochs' own env file at the host canary; the next
# start must write inside the container, not to the host file
lochs exec "$NAME" /bin/sh -c "rm -f /.lochs_env; ln -s '$CANDIR/canary' /.lochs_env" >/dev/null 2>&1
lochs stop "$NAME" >/dev/null 2>&1
lochs start "$NAME" >/dev/null 2>&1
check "lochs did not follow the container's symlink to a host file" '[ "$(sha256sum "$CANDIR/canary" | cut -d" " -f1)" = "$CANARY_SUM" ]'

echo "== the host's canaries"
check "the host canary file is unchanged" '[ "$(sha256sum "$CANDIR/canary" | cut -d" " -f1)" = "$CANARY_SUM" ]'
check "the host canary process is still running" 'kill -0 "$HOSTPID" 2>/dev/null && [ "$(awk "{print \$3}" /proc/$HOSTPID/stat)" != T ]'
check "the host's hostname is unchanged" '[ "$(hostname)" = "$HOSTNAME0" ]'

echo "== $pass passed, $fail failed"
[ "$fail" -eq 0 ]
