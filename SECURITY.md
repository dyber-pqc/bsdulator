# Security Policy

Lochs runs FreeBSD software in containers on Linux (and on Windows,
through WSL2). Its job is to keep that software away from the host and
from other containers, so we take reports about that seriously.

**Lochs is pre-1.0 and its isolation has not been reviewed by anyone
outside the project.** Read [the threat model](docs/threat-model.md) for
what it defends against, how, and its known gaps. Until that review is
done, run only software you trust.

## Reporting a vulnerability

Please **do not open a public issue.** Email **security@dyber.org** with:

- what the problem is and which component it is in;
- how to reproduce it: steps, a Lochfile or image, and the versions of
  Lochs, bsdulator and the kernel (`uname -r`);
- what an attacker gains, and from which starting point (see "Who we
  defend against" in the threat model);
- a fix or mitigation, if you have one.

A minimal reproduction is more useful than a working exploit. Please
don't test against systems you don't own.

| Action | Timeframe |
|--------|-----------|
| Acknowledgment | 48 hours |
| First assessment | 5 business days |
| Status update | every 10 business days until fixed |
| Fix released (critical: container escape, host compromise) | 30 days |
| Fix released (other) | next release |

We will tell you before we publish, and credit you unless you prefer
otherwise. To encrypt your report, ask for our PGP key at the same
address with the subject "PGP Key Request".

## In scope

These count as vulnerabilities:

- **Container to host.** A program in a container (even as container
  root) gets:
  - host privileges;
  - access to host files outside its mounts;
  - access to host processes or the host kernel's global state;
  - a way to make host-side Lochs act on host paths.
- **Container to container.** One container reads or changes another's
  files, processes or memory.
- **The tracer (bsdulator).** A program crashes it, corrupts its memory,
  hangs it, or makes it act outside the program's own container.
- **Images and builds.** Unpacking, building or running an image affects
  the host beyond that image's own containers.
- **The dashboard and API.** Any of these:
  - it can be driven without the token;
  - another web page can drive it;
  - the token leaks;
  - it shows unescaped content from a container.
- **Lochs Desktop.** A page in the app gets native access, or the window
  loads anything but the dashboard.
- **Resource limits.** A container gets past its cgroup limits.

## Out of scope

- Anything that needs host root, or the Windows account that owns the
  `lochs` WSL distro.
- Bugs in the Linux kernel's own isolation (report them upstream),
  unless Lochs could reasonably avoid exposing them.
- Vulnerabilities in FreeBSD programs themselves (report to
  [FreeBSD security](https://www.freebsd.org/security/)), unless Lochs
  makes them worse.
- Running with an isolation fallback that Lochs warns about, such as no
  user namespaces. See "Fallbacks" in the threat model.
- The gaps the threat model lists as known, such as disk use and network
  policy between containers, unless you found a worse consequence.
- Exposing the dashboard with `--listen 0.0.0.0` and sharing its token.
- Social engineering, physical access and side channels.

## Supported versions

| Version | Supported |
|---------|-----------|
| Latest on the main development branch | Yes |
| Older commits and releases | Best effort |

Before 1.0, fixes go to the development branch only.
