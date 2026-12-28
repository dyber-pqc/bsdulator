/*
 * BSDulator - FreeBSD Runtime Emulation Implementation
 * Provides FreeBSD-compatible sysctl and auxv emulation
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <sys/random.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <time.h>
#include <sys/types.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/syscall.h>
#include <sys/user.h>
#include <elf.h>

#include "freebsd_runtime.h"
#include "bsdulator.h"
#include "bsdulator/jail.h"
#include "bsdulator/pidmap.h"
#include <fcntl.h>
#include <sched.h>
#include <sys/wait.h>

/* Global runtime state */
freebsd_runtime_t g_freebsd_runtime = {0};

/*
 * Read memory from traced process
 */
static ssize_t read_process_mem(pid_t pid, void *local, const void *remote, size_t len) {
    struct iovec local_iov = { local, len };
    struct iovec remote_iov = { (void *)remote, len };
    /* All or nothing: a short read would leave the rest of local as
     * whatever the tracer had there */
    ssize_t n = syscall(SYS_process_vm_readv, pid, &local_iov, 1, &remote_iov, 1, 0);
    if (n >= 0 && (size_t)n != len) {
        errno = EFAULT;
        return -1;
    }
    return n;
}

/*
 * Write memory to traced process
 */
static ssize_t write_process_mem(pid_t pid, const void *local, void *remote, size_t len) {
    struct iovec local_iov = { (void *)local, len };
    struct iovec remote_iov = { remote, len };
    return syscall(SYS_process_vm_writev, pid, &local_iov, 1, &remote_iov, 1, 0);
}

/*
 * Generate random canary for stack protection.
 * FreeBSD uses 64 bytes of random data from /dev/urandom.
 * The canary should not contain null bytes to prevent
 * string-based buffer overflow exploitation.
 */
static void generate_canary(uint8_t *canary, size_t len) {
    /* From the kernel's generator (no /dev needed); never a guessable
     * fallback */
    size_t got = 0;
    while (got < len) {
        ssize_t r = getrandom(canary + got, len - got, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "bsdulator: no random bytes for the stack canary: %s\n", strerror(errno));
            abort();
        }
        got += (size_t)r;
    }
    /* Replace any null bytes - FreeBSD convention */
    for (size_t i = 0; i < len; i++) {
        if (canary[i] == 0) canary[i] = 0x42;
    }
}

int freebsd_runtime_init(void) {
    if (g_freebsd_runtime.initialized) {
        return 0;
    }
    
    BSD_TRACE("Initializing FreeBSD runtime emulation");
    
    /* Set default OS information */
    g_freebsd_runtime.osreldate = FREEBSD_DEFAULT_OSRELDATE;
    strncpy(g_freebsd_runtime.ostype, "FreeBSD", sizeof(g_freebsd_runtime.ostype) - 1);
    strncpy(g_freebsd_runtime.osrelease, "15.0-RELEASE", sizeof(g_freebsd_runtime.osrelease) - 1);
    strncpy(g_freebsd_runtime.version, 
            "FreeBSD 15.0-RELEASE (BSDulator emulation)", 
            sizeof(g_freebsd_runtime.version) - 1);
    strncpy(g_freebsd_runtime.machine, "amd64", sizeof(g_freebsd_runtime.machine) - 1);
    strncpy(g_freebsd_runtime.machine_arch, "amd64", sizeof(g_freebsd_runtime.machine_arch) - 1);
    
    /* Set hardware info */
    g_freebsd_runtime.ncpus = sysconf(_SC_NPROCESSORS_ONLN);
    if (g_freebsd_runtime.ncpus < 1) {
        g_freebsd_runtime.ncpus = FREEBSD_DEFAULT_NCPUS;
    }
    g_freebsd_runtime.pagesize = sysconf(_SC_PAGESIZE);
    if (g_freebsd_runtime.pagesize < 1) {
        g_freebsd_runtime.pagesize = FREEBSD_DEFAULT_PAGESIZE;
    }
    
    /* Default user stack (will be updated when process starts) */
    g_freebsd_runtime.usrstack = 0x7FFFFFFFE000ULL;
    
    /* Generate stack canary */
    generate_canary(g_freebsd_runtime.canary, sizeof(g_freebsd_runtime.canary));
    
    g_freebsd_runtime.initialized = 1;
    
    BSD_INFO("FreeBSD runtime: osreldate=%d, ncpus=%d, pagesize=%d",
             g_freebsd_runtime.osreldate,
             g_freebsd_runtime.ncpus,
             g_freebsd_runtime.pagesize);
    
    return 0;
}

void freebsd_runtime_set_execpath(const char *path) {
    if (path) {
        /* Get absolute path */
        char *abs = realpath(path, NULL);
        if (abs) {
            strncpy(g_freebsd_runtime.execpath, abs, sizeof(g_freebsd_runtime.execpath) - 1);
            free(abs);
        } else {
            strncpy(g_freebsd_runtime.execpath, path, sizeof(g_freebsd_runtime.execpath) - 1);
        }
    }
}

/*
 * Path of each process's program, as the program sees it. With direct
 * execution through ld-elf.so.1 the kernel's view (/proc/pid/exe) is the
 * linker, so it is recorded at exec from the linker's arguments.
 */
#define MAX_EXE_PATHS 512
static struct { pid_t pid; char path[1024]; } exe_paths[MAX_EXE_PATHS];

static int exe_slot(pid_t pid, int create) {
    int free_i = -1;
    for (int i = 0; i < MAX_EXE_PATHS; i++) {
        if (exe_paths[i].pid == pid) return i;
        if (free_i < 0 && exe_paths[i].pid == 0) free_i = i;
    }
    if (!create || free_i < 0) return -1;
    exe_paths[free_i].pid = pid;
    exe_paths[free_i].path[0] = '\0';
    return free_i;
}

const char *freebsd_exe_path(pid_t pid) {
    int i = exe_slot(pid, 0);
    return i >= 0 && exe_paths[i].path[0] ? exe_paths[i].path : NULL;
}

void freebsd_exe_path_inherit(pid_t parent, pid_t child) {
    int p = exe_slot(parent, 0);
    if (p < 0) return;
    int c = exe_slot(child, 1);
    if (c >= 0) memcpy(exe_paths[c].path, exe_paths[p].path, sizeof(exe_paths[c].path));
}

void freebsd_exe_path_forget(pid_t pid) {
    int i = exe_slot(pid, 0);
    if (i >= 0) exe_paths[i].pid = 0;
}

static void set_exe_path(pid_t pid, const char *path) {
    int i = exe_slot(pid, 1);
    if (i < 0) return;
    /* Outside a jail the path is on the host under the FreeBSD root;
     * the program knows it without that prefix. */
    const char *root = bsdulator_get_freebsd_root();
    char absroot[PATH_MAX];  /* realpath needs PATH_MAX */
    if (root && root[0] && realpath(root, absroot)) {
        size_t rl = strlen(absroot);
        if (rl > 1 && strncmp(path, absroot, rl) == 0 && path[rl] == '/') path += rl;
    }
    snprintf(exe_paths[i].path, sizeof(exe_paths[i].path), "%s", path);
}

/*
 * Hostname as seen in pid's UTS namespace: a short-lived helper joins it.
 * Returns 0, or -1 if pid shares the tracer's namespace or it fails.
 */
static int uts_hostname(pid_t pid, char *out, size_t sz) {
    char a[64], b[64], la[64] = "", lb[64] = "";
    snprintf(a, sizeof(a), "/proc/%d/ns/uts", (int)pid);
    snprintf(b, sizeof(b), "/proc/self/ns/uts");
    ssize_t na = readlink(a, la, sizeof(la) - 1), nb = readlink(b, lb, sizeof(lb) - 1);
    if (na <= 0 || nb <= 0) return -1;
    la[na] = lb[nb] = '\0';
    if (strcmp(la, lb) == 0) return -1;
    int fd = open(a, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    int pfd[2];
    if (pipe(pfd) < 0) { close(fd); return -1; }
    pid_t h = fork();
    if (h == 0) {
        char name[256] = "";
        if (setns(fd, CLONE_NEWUTS) == 0) gethostname(name, sizeof(name));
        ssize_t w = write(pfd[1], name, strlen(name) + 1);
        (void)w;
        _exit(0);
    }
    close(fd);
    close(pfd[1]);
    ssize_t n = h > 0 ? read(pfd[0], out, sz - 1) : -1;
    close(pfd[0]);
    if (h > 0) waitpid(h, NULL, 0);
    if (n <= 1) return -1;
    out[n] = '\0';
    return 0;
}

/*
 * Handle kern.* sysctl queries
 */
static long handle_kern_sysctl(int mib1, pid_t pid, uint64_t oldp_addr, uint64_t oldlenp_addr) {
    size_t oldlen = 0;
    
    /* Read oldlenp from process if provided */
    if (oldlenp_addr) {
        if (read_process_mem(pid, &oldlen, (void *)oldlenp_addr, sizeof(oldlen)) < 0) {
            BSD_ERROR("Failed to read oldlenp from process");
            return -EFAULT;
        }
    }
    
    switch (mib1) {
        case KERN_OSTYPE: {
            const char *val = g_freebsd_runtime.ostype;
            size_t len = strlen(val) + 1;
            BSD_TRACE("sysctl: kern.ostype = \"%s\"", val);
            
            if (oldlenp_addr) {
                if (write_process_mem(pid, &len, (void *)oldlenp_addr, sizeof(len)) < 0) {
                    return -EFAULT;
                }
            }
            if (oldp_addr && oldlen >= len) {
                if (write_process_mem(pid, val, (void *)oldp_addr, len) < 0) {
                    return -EFAULT;
                }
            }
            return 0;
        }
        
        case KERN_OSRELEASE: {
            const char *val = g_freebsd_runtime.osrelease;
            size_t len = strlen(val) + 1;
            BSD_TRACE("sysctl: kern.osrelease = \"%s\"", val);
            
            if (oldlenp_addr) {
                if (write_process_mem(pid, &len, (void *)oldlenp_addr, sizeof(len)) < 0) {
                    return -EFAULT;
                }
            }
            if (oldp_addr && oldlen >= len) {
                if (write_process_mem(pid, val, (void *)oldp_addr, len) < 0) {
                    return -EFAULT;
                }
            }
            return 0;
        }
        
        case KERN_OSRELDATE: {
            int val = g_freebsd_runtime.osreldate;
            size_t len = sizeof(val);
            BSD_TRACE("sysctl: kern.osreldate = %d", val);
            
            if (oldlenp_addr) {
                if (write_process_mem(pid, &len, (void *)oldlenp_addr, sizeof(len)) < 0) {
                    return -EFAULT;
                }
            }
            if (oldp_addr && oldlen >= len) {
                if (write_process_mem(pid, &val, (void *)oldp_addr, len) < 0) {
                    return -EFAULT;
                }
            }
            return 0;
        }
        
        case KERN_VERSION: {
            const char *val = g_freebsd_runtime.version;
            size_t len = strlen(val) + 1;
            BSD_TRACE("sysctl: kern.version = \"%s\"", val);
            
            if (oldlenp_addr) {
                if (write_process_mem(pid, &len, (void *)oldlenp_addr, sizeof(len)) < 0) {
                    return -EFAULT;
                }
            }
            if (oldp_addr && oldlen >= len) {
                if (write_process_mem(pid, val, (void *)oldp_addr, len) < 0) {
                    return -EFAULT;
                }
            }
            return 0;
        }
        
        case KERN_HOSTNAME: {
            /* The hostname of the process's UTS namespace (its container) */
            char hostname[256];
            if (uts_hostname(pid, hostname, sizeof(hostname)) < 0 &&
                gethostname(hostname, sizeof(hostname)) < 0) {
                strcpy(hostname, "bsdulator");
            }
            size_t len = strlen(hostname) + 1;
            BSD_TRACE("sysctl: kern.hostname = \"%s\"", hostname);
            
            if (oldlenp_addr) {
                if (write_process_mem(pid, &len, (void *)oldlenp_addr, sizeof(len)) < 0) {
                    return -EFAULT;
                }
            }
            if (oldp_addr && oldlen >= len) {
                if (write_process_mem(pid, hostname, (void *)oldp_addr, len) < 0) {
                    return -EFAULT;
                }
            }
            return 0;
        }
        
        case KERN_USRSTACK: {
            uint64_t val = g_freebsd_runtime.usrstack;
            size_t len = sizeof(val);
            BSD_TRACE("sysctl: kern.usrstack = 0x%llx", (unsigned long long)val);
            
            if (oldlenp_addr) {
                if (write_process_mem(pid, &len, (void *)oldlenp_addr, sizeof(len)) < 0) {
                    return -EFAULT;
                }
            }
            if (oldp_addr && oldlen >= len) {
                if (write_process_mem(pid, &val, (void *)oldp_addr, len) < 0) {
                    return -EFAULT;
                }
            }
            return 0;
        }
        
        case KERN_ARND: {
            /* Random bytes: at most 256 per call, as FreeBSD gives (the
             * program does not get to size the tracer's buffer) */
            BSD_TRACE("sysctl: kern.arnd (random data), len=%zu", oldlen);
            if (oldp_addr && oldlen > 0) {
                uint8_t randbuf[256];
                size_t n = oldlen < sizeof(randbuf) ? oldlen : sizeof(randbuf);
                size_t got = 0;
                while (got < n) {
                    ssize_t r = getrandom(randbuf + got, n - got, 0);
                    if (r < 0) {
                        if (errno == EINTR) continue;
                        return -EIO;
                    }
                    got += (size_t)r;
                }
                if (write_process_mem(pid, randbuf, (void *)oldp_addr, n) < 0)
                    return -EFAULT;
                if (oldlenp_addr &&
                    write_process_mem(pid, &n, (void *)oldlenp_addr, sizeof(n)) < 0)
                    return -EFAULT;
            }
            return 0;
        }

        default:
            BSD_WARN("Unhandled kern sysctl: %d", mib1);
            return -ENOENT;
    }
}

/*
 * Handle hw.* sysctl queries
 */
static long handle_hw_sysctl(int mib1, pid_t pid, uint64_t oldp_addr, uint64_t oldlenp_addr) {
    size_t oldlen = 0;
    
    if (oldlenp_addr) {
        if (read_process_mem(pid, &oldlen, (void *)oldlenp_addr, sizeof(oldlen)) < 0) {
            return -EFAULT;
        }
    }
    
    switch (mib1) {
        case HW_MACHINE: {
            const char *val = g_freebsd_runtime.machine;
            size_t len = strlen(val) + 1;
            BSD_TRACE("sysctl: hw.machine = \"%s\"", val);
            
            if (oldlenp_addr) {
                write_process_mem(pid, &len, (void *)oldlenp_addr, sizeof(len));
            }
            if (oldp_addr && oldlen >= len) {
                write_process_mem(pid, val, (void *)oldp_addr, len);
            }
            return 0;
        }
        
        case HW_MACHINE_ARCH: {
            const char *val = g_freebsd_runtime.machine_arch;
            size_t len = strlen(val) + 1;
            BSD_TRACE("sysctl: hw.machine_arch = \"%s\"", val);
            
            if (oldlenp_addr) {
                write_process_mem(pid, &len, (void *)oldlenp_addr, sizeof(len));
            }
            if (oldp_addr && oldlen >= len) {
                write_process_mem(pid, val, (void *)oldp_addr, len);
            }
            return 0;
        }
        
        case HW_NCPU: {
            int val = g_freebsd_runtime.ncpus;
            size_t len = sizeof(val);
            BSD_TRACE("sysctl: hw.ncpu = %d", val);
            
            if (oldlenp_addr) {
                write_process_mem(pid, &len, (void *)oldlenp_addr, sizeof(len));
            }
            if (oldp_addr && oldlen >= len) {
                write_process_mem(pid, &val, (void *)oldp_addr, len);
            }
            return 0;
        }
        
        case HW_PAGESIZE: {
            int val = g_freebsd_runtime.pagesize;
            size_t len = sizeof(val);
            BSD_TRACE("sysctl: hw.pagesize = %d", val);
            
            if (oldlenp_addr) {
                write_process_mem(pid, &len, (void *)oldlenp_addr, sizeof(len));
            }
            if (oldp_addr && oldlen >= len) {
                write_process_mem(pid, &val, (void *)oldp_addr, len);
            }
            return 0;
        }
        
        default:
            BSD_WARN("Unhandled hw sysctl: %d", mib1);
            return -ENOENT;
    }
}

/*
 * Jail parameter OID table for CTL_SYSCTL name2oid lookups.
 * These are fake OIDs that we recognize when queried.
 * Real FreeBSD uses dynamically assigned OIDs, but we use fixed ones.
 */
typedef struct {
    const char *name;
    int oid[8];
    int oidlen;
    char format;  /* 'I'=int, 'S'=string, 'L'=long */
    size_t size;  /* 0 = variable length string */
} jail_param_oid_t;

/* CTLTYPE values from FreeBSD sys/sysctl.h */
#define CTLTYPE_INT     2   /* integer */
#define CTLTYPE_STRING  3   /* string */
#define CTLTYPE_STRUCT  5   /* structure/opaque */

/* CTLFLAG values */
#define CTLFLAG_RD      0x80000000  /* Read-only */
#define CTLFLAG_WR      0x40000000  /* Write-only */
#define CTLFLAG_RW      (CTLFLAG_RD|CTLFLAG_WR)

static const jail_param_oid_t jail_param_oids[] = {
    { "security.jail.param.jid",           {14, 1, 1, 1}, 4, 'I', sizeof(int) },
    { "security.jail.param.name",          {14, 1, 1, 2}, 4, 'S', 256 },
    { "security.jail.param.path",          {14, 1, 1, 3}, 4, 'S', 1024 },
    { "security.jail.param.host.hostname", {14, 1, 1, 4}, 4, 'S', 256 },
    { "security.jail.param.ip4.addr",      {14, 1, 1, 5}, 4, 'S', 256 },
    { "security.jail.param.ip6.addr",      {14, 1, 1, 6}, 4, 'S', 256 },
    { "security.jail.param.securelevel",   {14, 1, 1, 7}, 4, 'I', sizeof(int) },
    { "security.jail.param.children.max",  {14, 1, 1, 8}, 4, 'I', sizeof(int) },
    { "security.jail.param.children.cur",  {14, 1, 1, 9}, 4, 'I', sizeof(int) },
    { "security.jail.param.persist",       {14, 1, 1, 10}, 4, 'I', sizeof(int) },
    { "security.jail.param.dying",         {14, 1, 1, 11}, 4, 'I', sizeof(int) },
    { "security.jail.param.parent",        {14, 1, 1, 12}, 4, 'I', sizeof(int) },
    { "security.jail.param.allow.set_hostname",  {14, 1, 1, 20}, 4, 'I', sizeof(int) },
    { "security.jail.param.allow.sysvipc",       {14, 1, 1, 21}, 4, 'I', sizeof(int) },
    { "security.jail.param.allow.raw_sockets",   {14, 1, 1, 22}, 4, 'I', sizeof(int) },
    { "security.jail.param.cpuset.id",             {14, 1, 1, 30}, 4, 'I', sizeof(int) },
    { "security.jail.param.osreldate",             {14, 1, 1, 31}, 4, 'I', sizeof(int) },
    { "security.jail.param.osrelease",             {14, 1, 1, 32}, 4, 'S', 32 },
    { "security.jail.param.ip4",                   {14, 1, 1, 33}, 4, 'I', sizeof(int) },
    { "security.jail.param.ip6",                   {14, 1, 1, 34}, 4, 'I', sizeof(int) },
    { "security.jail.param.vnet",                  {14, 1, 1, 35}, 4, 'I', sizeof(int) },
    { NULL, {0}, 0, 0, 0 }
};

/*
 * Handle CTL_SYSCTL (category 0) operations.
 * This is used for sysctl name-to-OID conversion and OID format queries.
 */
static long handle_sysctl_sysctl(int *mib, unsigned int namelen, pid_t pid,
                                  uint64_t oldp_addr, uint64_t oldlenp_addr,
                                  uint64_t newp_addr, size_t newlen) {
    size_t oldlen = 0;
    
    if (oldlenp_addr) {
        if (read_process_mem(pid, &oldlen, (void *)oldlenp_addr, sizeof(oldlen)) < 0) {
            return -EFAULT;
        }
    }
    
    switch (mib[1]) {
        case CTL_SYSCTL_NAME2OID: {
            /* Convert sysctl name to OID */
            /* newp contains the name string, newlen is its length */
            if (newp_addr == 0 || newlen == 0) {
                BSD_WARN("sysctl.name2oid: no name provided");
                return -EINVAL;
            }
            
            char name[256];
            if (newlen >= sizeof(name)) newlen = sizeof(name) - 1;
            
            if (read_process_mem(pid, name, (void *)newp_addr, newlen) < 0) {
                return -EFAULT;
            }
            name[newlen] = '\0';
            
            BSD_TRACE("sysctl.name2oid: looking up '%s'", name);
            
            /* Look up the name in our jail parameter table */
            for (const jail_param_oid_t *p = jail_param_oids; p->name; p++) {
                if (strcmp(name, p->name) == 0) {
                    /* Found - return the OID */
                    size_t oid_size = p->oidlen * sizeof(int);
                    BSD_TRACE("sysctl.name2oid: found '%s' -> oid len=%d", name, p->oidlen);
                    
                    if (oldlenp_addr) {
                        if (write_process_mem(pid, &oid_size, (void *)oldlenp_addr, sizeof(oid_size)) < 0) {
                            return -EFAULT;
                        }
                    }
                    if (oldp_addr && oldlen >= oid_size) {
                        if (write_process_mem(pid, p->oid, (void *)oldp_addr, oid_size) < 0) {
                            return -EFAULT;
                        }
                    }
                    return 0;
                }
            }
            
            /* Check for kern.features.* which jls queries */
            if (strncmp(name, "kern.features.", 14) == 0) {
                BSD_TRACE("sysctl.name2oid: kern.features.* - returning not found");
                return -ENOENT;
            }
            
            BSD_WARN("sysctl.name2oid: '%s' not found", name);
            return -ENOENT;
        }
        
        case CTL_SYSCTL_OIDFMT: {
            /* Get the format of an OID */
            /* The MIB contains: [0, 4, oid[0], oid[1], ...] */
            if (namelen < 3) {
                BSD_WARN("sysctl.oidfmt: namelen too short");
                return -EINVAL;
            }
            
            BSD_TRACE("sysctl.oidfmt: looking up oid[%d,%d,...] len=%u",
                      mib[2], namelen > 3 ? mib[3] : 0, namelen - 2);
            
            /* Find matching OID in our table */
            for (const jail_param_oid_t *p = jail_param_oids; p->name; p++) {
                if (p->oidlen == (int)(namelen - 2)) {
                    int match = 1;
                    for (int i = 0; i < p->oidlen && match; i++) {
                        if (p->oid[i] != mib[i + 2]) match = 0;
                    }
                    if (match) {
                        /* Found - return format info */
                        /* Format is: 4 bytes kind + format string */
                        /* kind = CTLFLAG_* | CTLTYPE_* */
                        struct {
                            uint32_t kind;
                            char fmt[4];
                        } __attribute__((packed)) result;
                        
                        /* Set kind based on format type */
                        uint32_t ctltype;
                        switch (p->format) {
                            case 'I': ctltype = CTLTYPE_INT; break;
                            case 'S': ctltype = CTLTYPE_STRING; break;
                            default:  ctltype = CTLTYPE_STRUCT; break;
                        }
                        result.kind = CTLFLAG_RD | ctltype;
                        result.fmt[0] = p->format;
                        result.fmt[1] = '\0';
                        
                        size_t result_size = sizeof(result.kind) + 2;
                        
                        BSD_TRACE("sysctl.oidfmt: found '%s' format='%c' kind=0x%x", 
                                  p->name, p->format, result.kind);
                        
                        if (oldlenp_addr) {
                            write_process_mem(pid, &result_size, (void *)oldlenp_addr, sizeof(result_size));
                        }
                        if (oldp_addr && oldlen >= result_size) {
                            write_process_mem(pid, &result, (void *)oldp_addr, result_size);
                        }
                        return 0;
                    }
                }
            }
            
            BSD_WARN("sysctl.oidfmt: OID not found");
            return -ENOENT;
        }
        
        default:
            BSD_WARN("sysctl.sysctl: unhandled operation %d", mib[1]);
            return -ENOENT;
    }
}

long freebsd_handle_sysctl(pid_t pid, uint64_t args[6]) {
    /*
     * FreeBSD __sysctl(2):
     *   int __sysctl(const int *name, u_int namelen, void *oldp, 
     *                size_t *oldlenp, const void *newp, size_t newlen);
     */
    uint64_t name_addr = args[0];
    unsigned int namelen = (unsigned int)args[1];
    uint64_t oldp_addr = args[2];
    uint64_t oldlenp_addr = args[3];
    uint64_t newp_addr = args[4];
    size_t newlen = args[5];
    
    if (namelen < 2 || namelen > 24) {
        BSD_WARN("sysctl: invalid namelen %u", namelen);
        return -EINVAL;
    }
    
    /* Read MIB from process */
    int mib[24];
    if (read_process_mem(pid, mib, (void *)name_addr, namelen * sizeof(int)) < 0) {
        BSD_ERROR("Failed to read sysctl MIB from process");
        return -EFAULT;
    }
    
    BSD_TRACE("sysctl: mib[0]=%d mib[1]=%d namelen=%u", mib[0], mib[1], namelen);
    
    switch (mib[0]) {
        case CTL_SYSCTL:
            return handle_sysctl_sysctl(mib, namelen, pid, oldp_addr, oldlenp_addr, newp_addr, newlen);
            
        case CTL_KERN:
            if (mib[1] == 14 /* KERN_PROC */ && namelen >= 4 && mib[2] == 12 /* KERN_PROC_PATHNAME */) {
                pid_t who = mib[3] == -1 ? pid : pid_from_ns((pid_t)mib[3], pid);
                const char *pth = freebsd_exe_path(who);
                if (!pth) return -ENOENT;
                size_t len = strlen(pth) + 1, have = 0;
                if (oldlenp_addr && read_process_mem(pid, &have, (void *)oldlenp_addr, sizeof(have)) < 0)
                    return -EFAULT;
                if (oldp_addr) {
                    if (have < len) return -ENOMEM;
                    if (write_process_mem(pid, pth, (void *)oldp_addr, len) < 0) return -EFAULT;
                }
                if (oldlenp_addr && write_process_mem(pid, &len, (void *)oldlenp_addr, sizeof(len)) < 0)
                    return -EFAULT;
                return 0;
            }
            return handle_kern_sysctl(mib[1], pid, oldp_addr, oldlenp_addr);
            
        case CTL_HW:
            return handle_hw_sysctl(mib[1], pid, oldp_addr, oldlenp_addr);
        
        case CTL_SECURITY: {
            /* security.jail.* sysctls for jail parameter queries */
            /* mib = {14, 1, 1, param_id} for jail params */
            BSD_TRACE("sysctl: security.jail query mib[2]=%d mib[3]=%d", 
                      namelen > 2 ? mib[2] : 0, namelen > 3 ? mib[3] : 0);
            
            size_t oldlen = 0;
            if (oldlenp_addr) {
                read_process_mem(pid, &oldlen, (void *)oldlenp_addr, sizeof(oldlen));
            }
            
            /*
             * When queried directly, jail params return the MAXIMUM SIZE for strings.
             * This tells libjail how much buffer to allocate.
             * Match the OID to find the size.
             */
            for (const jail_param_oid_t *p = jail_param_oids; p->name; p++) {
                if (p->oidlen == (int)namelen) {
                    int match = 1;
                    for (int i = 0; i < p->oidlen && match; i++) {
                        if (p->oid[i] != mib[i]) match = 0;
                    }
                    if (match && p->size > 0) {
                        /* Return the size as an ASCII string (e.g., "256\0") */
                        char size_str[32];
                        int str_len = snprintf(size_str, sizeof(size_str), "%zu", p->size);
                        size_t len = str_len + 1;  /* Include null terminator */
                        BSD_TRACE("sysctl: security.jail.param '%s' -> size '%s' (%zu bytes)", p->name, size_str, len);
                        
                        if (oldlenp_addr) {
                            write_process_mem(pid, &len, (void *)oldlenp_addr, sizeof(len));
                        }
                        if (oldp_addr && oldlen >= len) {
                            write_process_mem(pid, size_str, (void *)oldp_addr, len);
                        }
                        return 0;
                    }
                }
            }
            
            /* Unknown jail param - return 0 size */
            size_t zero = 0;
            if (oldlenp_addr) {
                write_process_mem(pid, &zero, (void *)oldlenp_addr, sizeof(zero));
            }
            
            /* Return success - indicates "no jails" not "error" */
            return 0;
        }
            
        default:
            BSD_WARN("Unhandled sysctl category: %d", mib[0]);
            return -ENOENT;
    }
}

/*
 * Lookup table for sysctlbyname
 */
typedef struct {
    const char *name;
    int mib[4];
    int miblen;
} sysctl_name_entry_t;

static const sysctl_name_entry_t sysctl_names[] = {
    { "kern.ostype",      { CTL_KERN, KERN_OSTYPE },     2 },
    { "kern.osrelease",   { CTL_KERN, KERN_OSRELEASE },  2 },
    { "kern.osreldate",   { CTL_KERN, KERN_OSRELDATE },  2 },
    { "kern.version",     { CTL_KERN, KERN_VERSION },    2 },
    { "kern.hostname",    { CTL_KERN, KERN_HOSTNAME },   2 },
    { "kern.usrstack",    { CTL_KERN, KERN_USRSTACK },   2 },
    { "kern.arandom",     { CTL_KERN, KERN_ARND },       2 },
    { "hw.machine",       { CTL_HW, HW_MACHINE },        2 },
    { "hw.machine_arch",  { CTL_HW, HW_MACHINE_ARCH },   2 },
    { "hw.ncpu",          { CTL_HW, HW_NCPU },           2 },
    { "hw.pagesize",      { CTL_HW, HW_PAGESIZE },       2 },
    { NULL, {0}, 0 }
};

/*
 * vfs.conflist: the filesystem types the "kernel" knows, as an array of
 * FreeBSD's struct xvfsconf. getvfsbyname(3) reads it, and libarchive
 * (tar) calls that for the type statfs reports, so every type our statfs
 * emulation can name must be listed.
 */
struct fbsd_xvfsconf {
    uint64_t vfc_vfsops;        /* kernel pointer; 0 from userland */
    char     vfc_name[16];      /* MFSNAMELEN */
    int32_t  vfc_typenum;
    int32_t  vfc_refcount;
    int32_t  vfc_flags;
    int32_t  pad;
    uint64_t vfc_next;
};
_Static_assert(sizeof(struct fbsd_xvfsconf) == 48, "xvfsconf is 48 bytes on amd64");

#define FBSD_VFCF_SYNTHETIC 0x00080000
#define FBSD_VFCF_LOOPBACK  0x00100000
#define FBSD_VFCF_JAIL      0x00400000

static long vfs_conflist(pid_t pid, uint64_t oldp_addr, uint64_t oldlenp_addr) {
    static const struct { const char *name; int typenum; int flags; } fs[] = {
        { "ufs",     53,  0 },
        { "zfs",     222, FBSD_VFCF_JAIL },
        { "devfs",   113, FBSD_VFCF_SYNTHETIC | FBSD_VFCF_JAIL },
        { "tmpfs",   135, FBSD_VFCF_JAIL },
        { "nullfs",  41,  FBSD_VFCF_LOOPBACK | FBSD_VFCF_JAIL },
        { "procfs",  2,   FBSD_VFCF_SYNTHETIC | FBSD_VFCF_JAIL },
        { "fdescfs", 89,  FBSD_VFCF_SYNTHETIC | FBSD_VFCF_JAIL },
    };
    enum { N = sizeof(fs) / sizeof(fs[0]) };
    struct fbsd_xvfsconf list[N];
    memset(list, 0, sizeof(list));
    for (int i = 0; i < N; i++) {
        snprintf(list[i].vfc_name, sizeof(list[i].vfc_name), "%s", fs[i].name);
        list[i].vfc_typenum = fs[i].typenum;
        list[i].vfc_refcount = 1;
        list[i].vfc_flags = fs[i].flags;
    }
    size_t len = sizeof(list), have = 0;
    if (oldlenp_addr && read_process_mem(pid, &have, (void *)oldlenp_addr, sizeof(have)) < 0)
        return -EFAULT;
    if (oldp_addr) {
        if (have < len) return -ENOMEM;
        if (write_process_mem(pid, list, (void *)oldp_addr, len) < 0) return -EFAULT;
    }
    if (oldlenp_addr && write_process_mem(pid, &len, (void *)oldlenp_addr, sizeof(len)) < 0)
        return -EFAULT;
    return 0;
}

long freebsd_handle_sysctlbyname(pid_t pid, uint64_t args[6]) {
    /*
     * FreeBSD sysctlbyname(3) via syscall 570:
     *   int __sysctlbyname(const char *name, size_t namelen,
     *                      void *oldp, size_t *oldlenp,
     *                      const void *newp, size_t newlen);
     */
    uint64_t name_addr = args[0];
    size_t name_len = args[1];
    uint64_t oldp_addr = args[2];
    uint64_t oldlenp_addr = args[3];
    
    if (name_len > 256) {
        return -ENAMETOOLONG;
    }
    
    /* Read name from process */
    char name[257];
    if (read_process_mem(pid, name, (void *)name_addr, name_len) < 0) {
        return -EFAULT;
    }
    name[name_len] = '\0';
    
    BSD_TRACE("sysctlbyname: \"%s\"", name);

    if (strcmp(name, "vfs.conflist") == 0)
        return vfs_conflist(pid, oldp_addr, oldlenp_addr);

    /* Look up the name */
    for (const sysctl_name_entry_t *e = sysctl_names; e->name; e++) {
        if (strcmp(name, e->name) == 0) {
            /* Found - dispatch to numeric handler */
            switch (e->mib[0]) {
                case CTL_KERN:
                    return handle_kern_sysctl(e->mib[1], pid, oldp_addr, oldlenp_addr);
                case CTL_HW:
                    return handle_hw_sysctl(e->mib[1], pid, oldp_addr, oldlenp_addr);
            }
        }
    }
    
    BSD_WARN("sysctlbyname: unknown name \"%s\"", name);
    return -ENOENT;
}

int freebsd_build_auxv(uint64_t *auxv, int max_entries,
                       uint64_t entry, uint64_t phdr,
                       int phent, int phnum) {
    int i = 0;
    
    if (max_entries < 20) return -1;
    
    /* FBSD_AT_PHDR - Program headers */
    auxv[i++] = FBSD_AT_PHDR;
    auxv[i++] = phdr;
    
    /* FBSD_AT_PHENT - Size of program header entry */
    auxv[i++] = FBSD_AT_PHENT;
    auxv[i++] = phent;
    
    /* FBSD_AT_PHNUM - Number of program headers */
    auxv[i++] = FBSD_AT_PHNUM;
    auxv[i++] = phnum;
    
    /* FBSD_AT_PAGESZ - Page size */
    auxv[i++] = FBSD_AT_PAGESZ;
    auxv[i++] = g_freebsd_runtime.pagesize;
    
    /* FBSD_AT_ENTRY - Entry point */
    auxv[i++] = FBSD_AT_ENTRY;
    auxv[i++] = entry;
    
    /* FBSD_AT_BASE - No interpreter */
    auxv[i++] = FBSD_AT_BASE;
    auxv[i++] = 0;
    
    /* FBSD_AT_FLAGS */
    auxv[i++] = FBSD_AT_FLAGS;
    auxv[i++] = 0;
    
    /* FBSD_AT_OSRELDATE - Critical for FreeBSD! */
    auxv[i++] = FBSD_AT_OSRELDATE;
    auxv[i++] = g_freebsd_runtime.osreldate;
    
    /* FBSD_AT_NCPUS */
    auxv[i++] = FBSD_AT_NCPUS;
    auxv[i++] = g_freebsd_runtime.ncpus;
    
    /* FBSD_AT_PAGESIZES */
    auxv[i++] = FBSD_AT_PAGESIZES;
    auxv[i++] = g_freebsd_runtime.pagesize;
    
    /* FBSD_AT_PAGESIZESLEN */
    auxv[i++] = FBSD_AT_PAGESIZESLEN;
    auxv[i++] = 1;
    
    /* FBSD_AT_STACKPROT - Stack protection */
    auxv[i++] = FBSD_AT_STACKPROT;
    auxv[i++] = 7;  /* PROT_READ | PROT_WRITE | PROT_EXEC */
    
    /* FBSD_AT_NULL - Terminator */
    auxv[i++] = FBSD_AT_NULL;
    auxv[i++] = 0;
    
    return i / 2;  /* Return number of entries */
}

/*
 * Rewrite the auxiliary vector on the process stack from Linux to FreeBSD format.
 * 
 * CRITICAL: Linux and FreeBSD use DIFFERENT auxv type numbers!
 * 
 * | Type# | Linux meaning      | FreeBSD meaning    |
 * |-------|--------------------|--------------------|
 * | 15    | AT_PLATFORM        | AT_EXECPATH        |
 * | 16    | AT_HWCAP (CPU!)    | AT_CANARY (ptr!)   |
 * | 17    | AT_CLKTCK          | AT_CANARYLEN       |
 * | 23    | AT_SECURE          | AT_STACKPROT       |
 * | 25    | AT_RANDOM          | AT_HWCAP           |
 * 
 * If we pass Linux's AT_HWCAP=16 with CPU flags like 0x178bfbff,
 * FreeBSD interprets it as AT_CANARY (a pointer!) and crashes!
 * 
 * Additionally, AT_PAGESIZES must be a POINTER to an array of page sizes,
 * not the raw page size value.
 * 
 * Stack layout at process entry:
 *   RSP -> argc
 *          argv[0], argv[1], ..., NULL
 *          envp[0], envp[1], ..., NULL
 *          auxv[0].type, auxv[0].value
 *          auxv[1].type, auxv[1].value
 *          ...
 *          AT_NULL, 0
 */
int freebsd_setup_stack(pid_t pid, uint64_t entry, uint64_t phdr,
                        int phent, int phnum) {
    BSD_TRACE("Setting up FreeBSD stack environment (auxv rewrite)");
    
    /* Get RSP using PTRACE_GETREGS */
    struct user_regs_struct uregs;
    if (ptrace(PTRACE_GETREGS, pid, NULL, &uregs) < 0) {
        BSD_ERROR("Failed to get registers: %s", strerror(errno));
        return -1;
    }
    
    uint64_t stack_ptr = uregs.rsp;
    uint64_t argc_ptr = (uregs.rsp % 16 == 8) ? uregs.rsp + 8 : uregs.rsp;
    BSD_TRACE("Stack pointer: 0x%llx", (unsigned long long)stack_ptr);
    
    /* Read argc */
    uint64_t argc;
    if (read_process_mem(pid, &argc, (void *)argc_ptr, sizeof(argc)) < 0) {
        BSD_ERROR("Failed to read argc");
        return -1;
    }
    BSD_TRACE("argc = %llu", (unsigned long long)argc);
    
    /* Skip argc and argv (argc+1 pointers including NULL terminator) */
    uint64_t envp_start = argc_ptr + 8 + (argc + 1) * 8;
    
    /* Scan for end of envp (look for NULL) */
    uint64_t ptr = envp_start;
    uint64_t val;
    int envp_count = 0;
    while (envp_count < 1000) {  /* Safety limit */
        if (read_process_mem(pid, &val, (void *)ptr, sizeof(val)) < 0) {
            BSD_ERROR("Failed to read envp");
            return -1;
        }
        if (val == 0) break;
        ptr += 8;
        envp_count++;
    }
    BSD_TRACE("envp count = %d", envp_count);
    
    /* Now ptr points to NULL terminator of envp, auxv starts after */
    uint64_t auxv_start = ptr + 8;
    BSD_TRACE("auxv starts at 0x%llx", (unsigned long long)auxv_start);
    
    /* Read existing Linux auxv to get values we need */
    uint64_t linux_phdr = 0, linux_entry = 0;
    int linux_phent = 0, linux_phnum = 0;
    uint64_t linux_execfn = 0;  /* AT_EXECFN from Linux (type 31) */
    uint64_t linux_base = 0;    /* AT_BASE from Linux (type 7) - interpreter load address */
    uint64_t linux_random = 0;  /* AT_RANDOM from Linux (type 25) - we'll reuse this location */
    
    ptr = auxv_start;
    int auxv_count = 0;
    while (auxv_count < 100) {  /* Safety limit */
        uint64_t type, value;
        if (read_process_mem(pid, &type, (void *)ptr, sizeof(type)) < 0) break;
        if (read_process_mem(pid, &value, (void *)(ptr + 8), sizeof(value)) < 0) break;
        
        if (type == AT_NULL) {
            auxv_count++;  /* Count the NULL terminator */
            break;
        }
        
        /* 
         * Extract values we need from Linux auxv.
         * NOTE: We use Linux AT_* constants here (from <elf.h>).
         * Types 0-14 are the same between Linux and FreeBSD.
         */
        switch (type) {
            case 3:   linux_phdr = value; break;   /* AT_PHDR - same on both */
            case 4:   linux_phent = (int)value; break;  /* AT_PHENT - same */
            case 5:   linux_phnum = (int)value; break;  /* AT_PHNUM - same */
            case 7:   linux_base = value; break;   /* AT_BASE - interpreter base */
            case 9:   linux_entry = value; break;  /* AT_ENTRY - same */
            case 25:  linux_random = value; break; /* Linux AT_RANDOM - points to 16 bytes in info block */
            case 31:  linux_execfn = value; break; /* Linux AT_EXECFN */
        }
        
        ptr += 16;
        auxv_count++;
    }
    
    /* Calculate maximum bytes we can write (don't exceed Linux auxv size) */
    size_t linux_auxv_bytes = auxv_count * 16;
    BSD_TRACE("Linux auxv: %d entries, %zu bytes", auxv_count, linux_auxv_bytes);
    
    BSD_TRACE("Linux auxv: phdr=0x%llx entry=0x%llx phent=%d phnum=%d execfn=0x%llx",
              (unsigned long long)linux_phdr,
              (unsigned long long)linux_entry,
              linux_phent, linux_phnum,
              (unsigned long long)linux_execfn);
    
    /* Use values from Linux auxv if not provided */
    if (phdr == 0) phdr = linux_phdr;
    if (entry == 0) entry = linux_entry;
    if (phent == 0) phent = linux_phent;
    if (phnum == 0) phnum = linux_phnum;
    
    /*
     * Place the canary (64 bytes) and pagesizes (24 bytes) in the
     * information block, above auxv, where stack growth never reaches.
     *
     * Linux lays out the top of a new stack as:
     *   High addresses:
     *     strings: execfn, envp strings, argv strings  (argv[0] lowest)
     *     random gap from arch_align_stack (0..8 KiB)
     *     AT_PLATFORM string, AT_RANDOM 16 bytes
     *     auxv, envp pointers, argv pointers, argc   <- RSP
     *   Low addresses (stack grows down)
     *
     * FreeBSD programs do not use Linux's AT_RANDOM or AT_PLATFORM data, so
     * the free space is everything from the end of auxv up to the lowest
     * string. It is usually large, but the random gap can be almost zero;
     * writing 88 bytes at AT_RANDOM then overwrote argv[0] and the next
     * arguments (about one exec in a hundred). When the space is too
     * small, move the argc/argv/envp/auxv block down to make room.
     */
    const uint64_t info_need = 64 + 24;
    uint64_t auxv_end = auxv_start + (uint64_t)auxv_count * 16;
    uint64_t lowest_str = linux_execfn;
    {
        uint64_t first;
        if (argc > 0 &&
            read_process_mem(pid, &first, (void *)(argc_ptr + 8), sizeof(first)) > 0 &&
            first != 0 && (lowest_str == 0 || first < lowest_str))
            lowest_str = first;
        if (envp_count > 0 &&
            read_process_mem(pid, &first, (void *)envp_start, sizeof(first)) > 0 &&
            first != 0 && (lowest_str == 0 || first < lowest_str))
            lowest_str = first;
    }
    if (lowest_str == 0 || lowest_str < auxv_end) {
        /* Should not happen; assume the AT_RANDOM area as before */
        lowest_str = linux_random ? linux_random + 16 : auxv_end + 0x100;
    }

    if (lowest_str < auxv_end + info_need + 8) {
        const uint64_t shift = 128;  /* multiple of 16: keeps alignment */
        size_t block = (size_t)(auxv_end - stack_ptr);
        uint8_t *buf = malloc(block);
        if (buf && read_process_mem(pid, buf, (void *)stack_ptr, block) == (ssize_t)block &&
            write_process_mem(pid, buf, (void *)(stack_ptr - shift), block) == (ssize_t)block) {
            if (uregs.rdi == argc_ptr) uregs.rdi -= shift;
            uregs.rsp -= shift;
            if (ptrace(PTRACE_SETREGS, pid, NULL, &uregs) < 0) {
                BSD_ERROR("Failed to move the stack block: %s", strerror(errno));
                free(buf);
                return -1;
            }
            stack_ptr -= shift;
            argc_ptr -= shift;
            envp_start -= shift;
            auxv_start -= shift;
            auxv_end -= shift;
            BSD_TRACE("Moved argc/argv/envp/auxv down %llu bytes to make room",
                      (unsigned long long)shift);
        } else {
            BSD_WARN("Could not move the stack block; canary may overlap strings");
        }
        free(buf);
    }

    uint64_t canary_addr = (lowest_str - info_need) & ~7ULL;
    uint64_t pagesizes_addr = canary_addr + 64;
    BSD_TRACE("Canary at 0x%llx, pagesizes at 0x%llx (auxv ends 0x%llx, strings start 0x%llx)",
              (unsigned long long)canary_addr, (unsigned long long)pagesizes_addr,
              (unsigned long long)auxv_end, (unsigned long long)lowest_str);
    
    /* Write canary to process memory */
    if (write_process_mem(pid, g_freebsd_runtime.canary, (void *)canary_addr, 64) < 0) {
        BSD_WARN("Failed to write canary to process memory");
        canary_addr = 0;  /* Don't include in auxv */
    } else {
        /* Print canary value for debugging */
        uint64_t canary_val;
        memcpy(&canary_val, g_freebsd_runtime.canary, sizeof(canary_val));
        BSD_TRACE("Canary written at 0x%llx: value=0x%llx (first 8 bytes)",
                  (unsigned long long)canary_addr, (unsigned long long)canary_val);
        
        /* Read back and verify */
        uint64_t readback = 0;
        if (read_process_mem(pid, &readback, (void *)canary_addr, sizeof(readback)) > 0) {
            if (readback != canary_val) {
                BSD_ERROR("CANARY MISMATCH at AT_CANARY! wrote=0x%llx read=0x%llx",
                          (unsigned long long)canary_val, (unsigned long long)readback);
            } else {
                BSD_TRACE("Canary verified at AT_CANARY location");
            }
        }
    }
    
    /*
     * Write pagesizes array to process memory.
     * FreeBSD supports multiple page sizes: 4KB, 2MB, 1GB on amd64.
     * AT_PAGESIZES points to this array, AT_PAGESIZESLEN is the byte count.
     */
    uint64_t pagesizes_array[3] = {
        0x1000,      /* 4KB - standard page */
        0x200000,    /* 2MB - large page */
        0x40000000   /* 1GB - huge page */
    };
    if (write_process_mem(pid, pagesizes_array, (void *)pagesizes_addr, sizeof(pagesizes_array)) < 0) {
        BSD_WARN("Failed to write pagesizes array");
        pagesizes_addr = 0;
    } else {
        BSD_TRACE("Pagesizes array written at 0x%llx", (unsigned long long)pagesizes_addr);
    }
    
    /* 
     * AT_EXECPATH - Path to the executable.
     * CRITICAL for rtld (dynamic linker) when run directly!
     * We use linux_execfn which points to the executed binary path.
     */
    uint64_t execpath_addr = linux_execfn;  /* Use Linux's AT_EXECFN location */

    /* The program is the linker's argument: ld-elf.so.1 -b <exe> -- ...
     * (execs inside the engine) or ld-elf.so.1 <exe> ... (the first one).
     * Report it as AT_EXECPATH and remember it for kern.proc.pathname. */
    if (argc >= 2) {
        uint64_t av[3] = {0, 0, 0};
        char a1[8] = "";
        (void)read_process_mem(pid, av, (void *)(argc_ptr + 8), sizeof(av));
        if (av[1]) (void)read_process_mem(pid, a1, (void *)av[1], 3);
        uint64_t exe = (strcmp(a1, "-b") == 0 && argc >= 3) ? av[2] : av[1];
        /* Read the string in small pieces: it may end near the top of
         * the stack mapping */
        char pbuf[1024];
        size_t got = 0;
        int done = 0;
        while (exe && !done && got + 64 < sizeof(pbuf)) {
            if (read_process_mem(pid, pbuf + got, (void *)(exe + got), 64) < 0) break;
            if (memchr(pbuf + got, '\0', 64)) done = 1;
            got += 64;
        }
        if (done && pbuf[0]) {
            set_exe_path(pid, pbuf);
            execpath_addr = exe;
        }
    }
    
    /* 
     * Build FreeBSD auxv with CORRECT FreeBSD type numbers!
     * 
     * CRITICAL: We must use FBSD_AT_* constants which have FreeBSD's type numbers.
     * DO NOT use Linux AT_* constants for anything above type 14!
     */
    uint64_t fbsd_auxv[80];  /* Max 40 entries */
    int idx = 0;
    int max_entries = linux_auxv_bytes / 16;  /* Each entry is 16 bytes */
    
    BSD_TRACE("Building FreeBSD auxv (max %d entries)", max_entries);
    
    /* Helper macro to add auxv entry if space permits */
#define ADD_AUXV(t, v) do { \
        if ((idx/2) < (max_entries - 1)) { \
            fbsd_auxv[idx++] = (t); \
            fbsd_auxv[idx++] = (v); \
            BSD_TRACE("  auxv[%d]: type=%llu val=0x%llx", (idx/2)-1, \
                      (unsigned long long)(t), (unsigned long long)(v)); \
        } else { \
            BSD_WARN("  auxv FULL - skipping type=%llu", (unsigned long long)(t)); \
        } \
    } while(0)
    
    /*
     * PRIORITIZED auxv entries for 21-entry limit.
     * 
     * We have space for ~20 entries + NULL terminator.
     * Removed less critical entries:
     *   - AT_BASE (7) - always 0 for static binary
     *   - AT_FLAGS (8) - usually 0
     *   - AT_UID/EUID/GID/EGID (11-14) - programs can syscall for these
     *   - AT_EHDRFLAGS (24) - usually 0
     *   - AT_EXECPATH (15) - programs can use other methods
     * 
     * Keeping critical entries for libthr:
     *   - ELF headers: PHDR, PHENT, PHNUM, PAGESZ, ENTRY (5)
     *   - Stack protection: CANARY, CANARYLEN (2)
     *   - FreeBSD identity: OSRELDATE, NCPUS, BSDFLAGS (3)
     *   - Memory: PAGESIZES, PAGESIZESLEN, STACKPROT (3)
     *   - Arguments: ARGC, ARGV, ENVC, ENVV (4)
     *   - Stack bounds: USRSTACKBASE, USRSTACKLIM (2)
     *   Total: 19 entries + NULL = 20
     */
    
    /* Essential ELF info (types 3-9, same on Linux and FreeBSD) */
    ADD_AUXV(FBSD_AT_PHDR, phdr);
    ADD_AUXV(FBSD_AT_PHENT, phent);
    ADD_AUXV(FBSD_AT_PHNUM, phnum);
    ADD_AUXV(FBSD_AT_PAGESZ, g_freebsd_runtime.pagesize);
    ADD_AUXV(FBSD_AT_ENTRY, entry);
    /* AT_BASE - interpreter load address (critical for dynamic binaries!) 
     * When running ld-elf.so.1 directly, linux_base is 0 because there's no
     * separate interpreter. But rtld NEEDS AT_BASE to know where it's loaded.
     * We can derive it from AT_PHDR - the phdr is typically at load_addr + 0x40.
     */
    if (linux_base != 0) {
        ADD_AUXV(FBSD_AT_BASE, linux_base);
    } else if (phdr != 0) {
        /* Running interpreter directly - derive base from phdr */
        uint64_t derived_base = phdr & ~0xFFFULL;  /* Round down to page */
        if ((phdr & 0xFFF) == 0x40) {
            /* Standard ELF layout: phdr at base + 0x40 */
            derived_base = phdr - 0x40;
        }
        BSD_TRACE("Derived AT_BASE=0x%llx from phdr=0x%llx", 
                  (unsigned long long)derived_base, (unsigned long long)phdr);
        ADD_AUXV(FBSD_AT_BASE, derived_base);
    }
    
    /* AT_EXECPATH = 15 - Path to executable (CRITICAL for rtld!) */
    if (execpath_addr != 0) {
        ADD_AUXV(FBSD_AT_EXECPATH, execpath_addr);
    }
    
    /* AT_CANARY = 16 - POINTER to stack canary (CRITICAL for SSP!) */
    if (canary_addr) {
        ADD_AUXV(FBSD_AT_CANARY, canary_addr);
        ADD_AUXV(FBSD_AT_CANARYLEN, 64);
    }
    
    /* AT_OSRELDATE = 18 - Critical for FreeBSD version checks */
    ADD_AUXV(FBSD_AT_OSRELDATE, g_freebsd_runtime.osreldate);
    
    /* AT_NCPUS = 19 - Used by libthr for thread scheduling */
    ADD_AUXV(FBSD_AT_NCPUS, g_freebsd_runtime.ncpus);
    
    /* AT_PAGESIZES = 20 - POINTER to array of page sizes */
    if (pagesizes_addr) {
        ADD_AUXV(FBSD_AT_PAGESIZES, pagesizes_addr);
        ADD_AUXV(FBSD_AT_PAGESIZESLEN, 24);  /* 3 * 8 bytes */
    }
    
    /* AT_STACKPROT = 23 - Initial stack protection */
    ADD_AUXV(FBSD_AT_STACKPROT, 3);  /* PROT_READ | PROT_WRITE (no exec) */
    
    /* AT_BSDFLAGS = 27 - Indicates FreeBSD binary */
    ADD_AUXV(FBSD_AT_BSDFLAGS, 1);
    
    /* AT_ARGC = 28, AT_ARGV = 29 - CRITICAL for libthr initialization */
    ADD_AUXV(FBSD_AT_ARGC, argc);
    ADD_AUXV(FBSD_AT_ARGV, argc_ptr + 8);  /* argv starts right after argc */
    
    /* AT_ENVC = 30, AT_ENVV = 31 - Environment access */
    ADD_AUXV(FBSD_AT_ENVC, envp_count);
    ADD_AUXV(FBSD_AT_ENVV, envp_start);
    
    /* AT_USRSTACKBASE = 35, AT_USRSTACKLIM = 36 - Stack bounds checking */
    ADD_AUXV(FBSD_AT_USRSTACKBASE, stack_ptr + 0x1000);
    ADD_AUXV(FBSD_AT_USRSTACKLIM, 0x20000000);  /* 512MB stack limit */
    
#undef ADD_AUXV
    
    /* Always add terminator */
    fbsd_auxv[idx++] = FBSD_AT_NULL;
    fbsd_auxv[idx++] = 0;
    
    /* Write FreeBSD auxv to process stack - DON'T exceed Linux auxv size! */
    size_t auxv_size = idx * sizeof(uint64_t);
    if (auxv_size > linux_auxv_bytes) {
        BSD_WARN("FreeBSD auxv (%zu bytes) exceeds Linux auxv (%zu bytes) - truncating",
                 auxv_size, linux_auxv_bytes);
        auxv_size = linux_auxv_bytes;
    }
    BSD_TRACE("Writing %zu bytes of FreeBSD auxv at 0x%llx", 
              auxv_size, (unsigned long long)auxv_start);
    
    if (write_process_mem(pid, fbsd_auxv, (void *)auxv_start, auxv_size) < 0) {
        BSD_ERROR("Failed to write FreeBSD auxv to process");
        return -1;
    }
    
    BSD_INFO("FreeBSD auxv installed: osreldate=%d, ncpus=%d, canary=0x%llx, pagesizes=0x%llx",
             g_freebsd_runtime.osreldate,
             g_freebsd_runtime.ncpus,
             (unsigned long long)canary_addr,
             (unsigned long long)pagesizes_addr);
    
    return 0;
}
