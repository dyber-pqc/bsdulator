# Lochs threat model

Status: **pre-1.0, not reviewed by anyone outside the project.** This
document describes what Lochs is meant to protect, from whom, how, and
where it does not yet. It is kept with the code: a change that moves a
boundary updates it. Report problems as [SECURITY.md](../SECURITY.md)
says.

Last updated: 2026-12-27 (branch `week2/bsdulator-root-per-container`).

## The pieces

| Piece | Runs as | Role |
|---|---|---|
| `lochs` CLI | host root | Creates, starts and stops containers; pulls and builds images; sets up mounts, namespaces, networks and cgroups |
| Holder (`lochs-init`) | root in the container's user namespace, PID 1 of its PID namespace | Owns the container's namespaces; mounts its private `/proc`; pivots into its root |
| `bsdulator` front | the container root's host uid, no capabilities | Reports the program's exit status and passes signals on |
| `bsdulator` tracer | container root, inside the container's namespaces | Translates every FreeBSD syscall of the container's programs (ptrace) |
| Container programs | container uids, inside all of the container's namespaces | The FreeBSD software being run |
| Dashboard (`lochs dashboard`) | host root | HTTP API and the Lochs Desktop page, on 127.0.0.1:8420 by default |
| Lochs Desktop (Windows) | the Windows user | Starts the engine in the `lochs` WSL distro and shows the dashboard in a window |
| Port forwarders (`socat`) | listener: host root; each connection: `nobody` | Publish container ports on the host (`-p`) |

## What is protected

1. **The host:** its files, processes, kernel and other users.
2. **Other containers:** their files, processes and memory.
3. **The operator's data:** host directories mounted into containers,
   named volumes, built images.
4. **Control of Lochs:** the dashboard and its token, which can run
   commands in any container.

## Who we defend against

| Attacker | Starts with | Main concern |
|---|---|---|
| **A1. A hostile program in a container** (the main case), possibly container root | Code execution inside one container | Reaching the host or another container |
| **A2. A hostile image** (from a registry, or a Lochfile's base) | Files that Lochs downloads, unpacks and builds on | Everything A1 can do, plus files handled by the host |
| **A3. A local unprivileged user** on the host | An ordinary account | Reaching Lochs' storage or controlling containers |
| **A4. A web page** in the operator's browser | JavaScript on another origin | Driving the dashboard API on localhost |
| **A5. The network** | Packets to published ports, or to an exposed dashboard | Getting in through what Lochs listens on |

Not in scope: anyone who is already host root (or the Windows user who
owns the WSL distro), bugs in the Linux kernel's own isolation (Lochs
relies on it, see below), physical access, and microarchitectural side
channels.

## Boundaries and defenses

### Container program → host kernel (A1)

Each container has:

- **Its own user namespace and uid range.** Container uid N is host uid
  B+N, with a range B of 65536 ids per container (165536+, 231072+, ...).
  Container root is an unprivileged user on the host and nobody to other
  containers.
- **Its own PID, mount, UTS, IPC, network and cgroup namespaces.**
- **`pivot_root` into the container root.** The host filesystem is not
  in its mount namespace. A private `/proc` shows only the container's
  processes. `/proc/sys`, `sysrq-trigger`, `irq`, `bus` and `fs` are
  read-only, and `kcore`, `keys`, `timer_list`, `sched_debug` and
  `latency_stats` are hidden.
- **Docker's default capability set** (bounding set) and `no_new_privs`.
- **A seccomp filter.**
  - Syscalls that act on the whole host are refused: mounting and
    file-handle syscalls, modules, kexec, reboot, swap, clock setting,
    ptrace and access to other processes' memory, io_uring, BPF, perf,
    userfaultfd, keyrings, and creating or joining namespaces.
  - Anything that is not a native x86-64 syscall kills the process.
- **cgroup v2 limits, on by default.**
  - Each container: half the RAM and 4096 processes, unless set.
  - All containers together: 3/4 of RAM, half the swap, 3/4 of the
    thread limit and 90% of the CPUs.
- **A container root mounted `nodev` and `nosuid`.** Device files that
  came in an image do nothing; the container's `/dev` entries are mounts
  of their own.

### Container program → tracer (A1)

The tracer reads and writes the program's memory and registers, so it is
the most exposed piece of Lochs.

- **It runs inside the container, as container root**, not as host root.
  Only `CAP_SYS_PTRACE` is effective, and only within the container's
  user namespace. It is non-dumpable and has its own seccomp filter. A
  fault in the tracer therefore gives no more than container root.
- **It never runs a program's syscall in its own process.** Indirect
  `syscall(2)` and `__syscall(2)` are unwrapped in the program's
  registers.
- **Every size and count taken from the program is bounded.** This
  covers `kevent` changes and events, `cpuset` sizes, `kern.arandom`,
  control messages and directory entries.
- **Reads are all-or-nothing:** a partial read fails instead of using
  bytes the program never supplied.
- **It is fuzzed.** `tests/freebsd/syscall_fuzz.c` sends hostile
  arguments to the syscalls the tracer parses, under AddressSanitizer
  and UBSan (`tests/fuzz_tracer.sh`).
- **What remains:** a multi-threaded program can change its own memory
  between the tracer's read and the kernel's. This affects only what that
  program asks of the kernel, which is already confined as above. The
  tracer's own memory safety does not depend on it.

### Container → Lochs on the host (A1, A2)

Host-side Lochs touches container files when it starts, stops, builds
and copies.

- **Paths inside a container are resolved the way the container sees
  them.** `openat2` with `RESOLVE_IN_ROOT` keeps every symlink inside the
  container; older kernels get a walk that refuses symlinks.
- **Mounts go onto the file that was opened** (through
  `/proc/self/fd`), never onto a path the container can change.
- **Work done as container root has no host privilege to write:** only
  `CAP_DAC_READ_SEARCH` stays.
- **No program from a container or image runs as host root.**
  - `lochs stop` ends the namespaces and does not call the container's
    `jail` binary.
  - `lochs build` RUN steps run in a throwaway container of their own,
    with the same isolation.
- **The caller's environment stays on the host.** Host variables can hold
  tokens and keys, so container programs (`lochs exec`, `start`'s CMD,
  health checks, the dashboard's exec, `lochs build` RUN steps) get an
  environment built for them, as Docker does: a FreeBSD `PATH`,
  `HOME=/root`, `HOSTNAME`, `TERM` if set, then the image's `ENV` and the
  container's `-e` variables. `bsdulator` keeps its own `BSDULATOR_*`
  settings from the program.
- **Files a container writes and Lochs reads back** (the jail registry)
  are parsed as untrusted data.
- **Lochs storage (`/var/lib/lochs`) is root-only (0700).** Image layers
  keep container ids on disk, setuid files included.

### Container → container (A1)

- **Separate uid ranges:** one container's root is nobody to another
  container's files and processes.
- **Named volumes** are mounted idmapped into each container's own
  range.
- **Each container has its own network namespace with NAT.** Containers
  are **not** firewalled from each other: they can reach each other's
  addresses through the host, as on Docker's default bridge.

### Images (A2)

- **Downloads use HTTPS** (GitHub Releases, the FreeBSD mirrors). There
  is **no checksum or signature check** yet (see Known gaps).
- **Images are unpacked by host root into root-only storage**, with GNU
  tar's defaults: no absolute paths and no `..` outside the target.
  Their files then reach containers only through the `nodev,nosuid`
  overlay, as container ids.

### Dashboard and API (A3, A4, A5)

- **It listens on 127.0.0.1 by default**, so containers cannot reach it:
  their loopback is their own.
- **Every API call needs a bearer token.** The token is random, stored
  root-only (0600), and compared in constant time. Holding it is
  equivalent to running commands in any container.
- **Only its own page can use it:**
  - no CORS headers and no preflight;
  - on loopback, the Host must be a loopback name, which stops DNS
    rebinding;
  - the page carries a Content-Security-Policy and refuses to be framed;
  - responses are `nosniff`, `no-referrer` and `no-store`.
- **Names and image references in paths and bodies are validated.**
  Commands run as argument vectors, never through a shell.
- **Everything shown in the page is escaped**, including logs and
  command output.
- **`--listen 0.0.0.0` exposes the dashboard** to the network. That is
  an explicit choice, and the token is then the only protection. TLS is
  available with `--ssl-cert` and `--ssl-key`.

### Lochs Desktop app (Windows)

- **The token is read from the distro and passed in the URL fragment,**
  which never reaches a server.
- **Neither page gets native APIs**, and the window shows only its splash
  screen and the dashboard. Other links open in the default browser, and
  new windows are refused.

### Port forwarders (A5)

- **They listen on all interfaces**, as Docker's `-p` does.
- **Each connection is handled as `nobody`;** the listening process
  stays root.

### Local users (A3)

- **Lochs storage, its state files and the dashboard token are
  root-only.**
- **On Windows,** anyone who can run `wsl.exe` as the Windows user can
  be root in the `lochs` distro. Lochs' boundary there is the Windows
  account.

## How it is tested

- **The isolation suite,** `tests/isolation_suite.sh`, runs as root on a
  Lochs host and in CI. It starts a throwaway container and checks each
  boundary above with plain operations that must be refused or must find
  nothing. Nothing in it tries to break out.
  - **Inside the container** (`tests/freebsd/isolation_check.c`):
    - the root is the top of the filesystem;
    - a host file is unreachable, directly or through `/proc/1/root`;
    - mounting, `mknod` and module loading are refused;
    - a host process cannot be signalled or traced;
    - `/proc/sys` is read-only;
    - `/dev` holds only the expected entries;
    - the dashboard is unreachable;
    - the hostname is the container's own.
  - **From the host, for every container process:** a uid in the
    container's range, its own namespaces, at most Docker's capabilities
    (`CAP_SYS_PTRACE` alone for the tracer), no_new_privs, seccomp and
    the container's cgroup.
  - **From the host, for Lochs itself:**
    - the root mounted `nodev,nosuid`;
    - root-only storage and token;
    - the host's canary file, process and hostname untouched;
    - a canary variable in the caller's environment not reaching
      `lochs exec`, while the container's own `-e` variable does;
    - Lochs not following a container's symlink to a host file.
- **Tracer fuzzing,** `tests/fuzz_tracer.sh`, sends hostile syscall
  arguments under AddressSanitizer and UBSan.
- **Unit tests** cover the seccomp filter (`make test-seccomp`), the
  signal and ABI translation, and the no-shell exec helpers and container
  environments (`make test-exec`).

## Fallbacks that weaken isolation

Lochs prints a warning in each case:

| Missing | Effect |
|---|---|
| User namespaces | Containers run as host root |
| Idmapped mounts (Linux < 5.19) | All containers share one uid range (100000+); layers are chown-shifted |
| A working `pivot_root` | The host filesystem stays in the container's mount namespace |
| cgroup v2 | No resource limits |
| `-N` (running `bsdulator` directly, outside a container) | The tracer runs as the caller, with no namespaces and no seccomp. For trusted programs only |

## Known gaps

- **No outside review** of the design or the code. This is planned
  before v1.0.
- **No image integrity check.** There are no checksums or signatures
  yet, so trust rests on HTTPS and the hosting.
- **The seccomp filter is a denylist,** not an allowlist.
- **No disk quotas.** A container can fill the disk its storage is on.
- **No network policy.** Containers can reach each other, and any host
  service that listens on all interfaces.
- **The dashboard serves one request at a time.** A token holder can tie
  it up.
- **`lochs cp` out of a container** writes, as host root, where the
  operator says. Its source is resolved inside the container, but the
  files' contents are the container's.

## Security work so far

All of it is on the branch `week2/bsdulator-root-per-container`:

| Area | Change |
|---|---|
| Namespaces | Per-container user, PID, mount, UTS, IPC, network and cgroup namespaces; `pivot_root`; private `/proc` |
| User ids | Per-container uid ranges; idmapped layers and volumes; root-only storage |
| Tracer privilege | Unprivileged tracer inside the container; `lochs build` RUN steps contained |
| Limits | cgroup limits on by default |
| Tracer fuzzing | Fuzzing under sanitizers, and the fixes it and an audit found |
| Container paths | Paths resolved inside containers; no host write privilege as container root |
| Environment | Container programs get a Docker-like environment, none of the caller's variables |
| Dashboard | API locked to its own page |
| Mounts and ports | Container roots `nodev,nosuid`; port-forwarder connections as `nobody` |
