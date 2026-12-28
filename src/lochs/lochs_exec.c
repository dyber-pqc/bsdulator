/*
 * lochs_exec.c - Run external programs without a shell, and validate names
 *
 * Replaces system()/popen() command strings. Arguments go straight to
 * execvp(), so nothing a user controls is ever interpreted by /bin/sh.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/fsuid.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <grp.h>
#include <linux/capability.h>

#define LOCHS_SELF_PATH_MAX 4096

#include "bsdulator/lochs_exec.h"

/* ---------------------------------------------------------------------
 * Container environments
 *
 * A program run in a container gets an environment built for it, never
 * lochs' own: the caller's variables (tokens, keys, WSL and desktop
 * settings) stay on the host.
 * ------------------------------------------------------------------- */

static char *const *child_env = NULL;

void lochs_set_child_env(char *const envp[]) {
    child_env = envp;
}

/* In a child: exec argv with the environment set for it, if any */
static void exec_child(const char *const argv[]) {
    if (child_env)
        execvpe(argv[0], (char *const *)argv, child_env);
    else
        execvp(argv[0], (char *const *)argv);
}

void lochs_env_free(lochs_env_t *e) {
    if (!e) return;
    for (int i = 0; i < e->n; i++) free(e->v[i]);
    free(e->v);
    e->v = NULL;
    e->n = e->cap = 0;
}

int lochs_env_set(lochs_env_t *e, const char *key, const char *value) {
    if (!e || !key || !key[0] || strchr(key, '=') || !value) return -1;
    size_t klen = strlen(key);
    char *entry = malloc(klen + 1 + strlen(value) + 1);
    if (!entry) return -1;
    sprintf(entry, "%s=%s", key, value);

    for (int i = 0; i < e->n; i++) {
        if (strncmp(e->v[i], key, klen) == 0 && e->v[i][klen] == '=') {
            free(e->v[i]);
            e->v[i] = entry;
            return 0;
        }
    }
    if (e->n + 1 >= e->cap) {
        int cap = e->cap ? e->cap * 2 : 16;
        char **v = realloc(e->v, (size_t)cap * sizeof(*v));
        if (!v) {
            free(entry);
            return -1;
        }
        e->v = v;
        e->cap = cap;
    }
    e->v[e->n++] = entry;
    e->v[e->n] = NULL;
    return 0;
}

int lochs_env_init(lochs_env_t *e, const char *hostname) {
    static const char *const passed[] = {
        "TERM", "BSDULATOR_DEBUG", "BSDULATOR_KEEP_STDERR", NULL
    };
    e->v = NULL;
    e->n = e->cap = 0;
    int r = 0;
    r |= lochs_env_set(e, "PATH", LOCHS_CONTAINER_PATH);
    r |= lochs_env_set(e, "HOME", "/root");
    if (hostname && hostname[0]) r |= lochs_env_set(e, "HOSTNAME", hostname);
    for (int i = 0; passed[i]; i++) {
        const char *v = getenv(passed[i]);
        if (v) r |= lochs_env_set(e, passed[i], v);
    }
    if (r) {
        lochs_env_free(e);
        return -1;
    }
    return 0;
}

static int wait_status(pid_t pid) {
    int status;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return -1;
}

static void redirect_to_devnull(int fd) {
    int devnull = open("/dev/null", O_WRONLY);
    if (devnull >= 0) {
        dup2(devnull, fd);
        if (devnull != fd) close(devnull);
    }
}

/* ---------------------------------------------------------------------
 * Acting as the container's root
 *
 * Container files are owned by container ids, and with idmapped layers a
 * file host root creates in the container cannot be stored at all (host
 * uid 0 has no container id). So lochs creates files there as container
 * root: its host uid, with root's capabilities kept.
 * ------------------------------------------------------------------- */

static unsigned int croot_id = 0;

void lochs_croot_set(unsigned int host_id) {
    croot_id = host_id;
}

/* Make the effective (and, for exec, inheritable) capabilities equal to
 * the permitted ones */
static void caps_restore(int for_exec) {
    struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d) < 0) return;
    for (int i = 0; i < 2; i++) {
        d[i].effective = d[i].permitted;
        if (for_exec) d[i].inheritable = d[i].permitted;
    }
    if (syscall(SYS_capset, &h, d) < 0) { /* best effort */ }
}

/* Effective capabilities: what is permitted (on), or only reading and
 * searching any file, CAP_DAC_READ_SEARCH (off) */
static void caps_effective(int on) {
    struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d) < 0) return;
    for (int i = 0; i < 2; i++) d[i].effective = on ? d[i].permitted : 0;
    if (!on) d[0].effective = d[0].permitted & (1u << 2);
    if (syscall(SYS_capset, &h, d) < 0) { /* best effort */ }
}

/*
 * Container root on container files has no host privilege to write: the
 * filesystem ids are container root's and the only effective capability
 * left is reading and searching (to reach the container through lochs'
 * root-only storage), so a path the container made (a symlink to a host
 * file) gives no more write access than an unprivileged user has. Paths
 * inside the container are also opened with lochs_open_in_root and
 * friends (lochs_ns.h).
 */
void lochs_croot_enter(void) {
    if (!croot_id) return;
    setfsgid(croot_id);
    setfsuid(croot_id);
    caps_effective(0);
}

void lochs_croot_leave(void) {
    if (!croot_id) return;
    setfsuid(0);
    setfsgid(0);
    caps_effective(1);
}

/* For mounting the container's overlay over lochs' own paths only: the
 * capabilities stay (the mount needs them) */
void lochs_croot_enter_mounter(void) {
    if (!croot_id) return;
    setfsgid(croot_id);
    setfsuid(croot_id);
    caps_restore(0);   /* setfsuid dropped the file capabilities */
}

/* In a child before exec: become container root, an unprivileged user on
 * the host. One capability stays (ambient, across the exec): reading any
 * file, so a COPY or "lochs cp" source the operator named (in /root, say)
 * can be read; writing needs container root's own rights. */
static void become_croot(void) {
    if (!croot_id) return;
    if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) < 0) _exit(126);
    if (setgroups(0, NULL) < 0 || setresgid(croot_id, croot_id, croot_id) < 0 ||
        setresuid(croot_id, croot_id, croot_id) < 0) _exit(126);
    struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct d[2];
    memset(d, 0, sizeof(d));
    d[0].permitted = d[0].effective = d[0].inheritable = 1u << 2;   /* CAP_DAC_READ_SEARCH */
    if (syscall(SYS_capset, &h, d) < 0) _exit(126);
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, 2, 0, 0) < 0) _exit(126);
}

int lochs_run(const char *const argv[], int flags) {
    return lochs_run_in_cgroup(argv, NULL, flags);
}

int lochs_run_in_cgroup(const char *const argv[], const char *cgroup_procs,
                        int flags) {
    if (!argv || !argv[0]) return -1;

    fflush(stdout);
    fflush(stderr);

    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (flags & LOCHS_RUN_DETACH)
            setsid();
        if (cgroup_procs) {
            int cfd = open(cgroup_procs, O_WRONLY);
            if (cfd < 0) _exit(126);
            char pidbuf[32];
            int n = snprintf(pidbuf, sizeof(pidbuf), "%d\n", (int)getpid());
            if (write(cfd, pidbuf, (size_t)n) != n) _exit(126);
            close(cfd);
        }
        if (flags & LOCHS_RUN_QUIET) {
            redirect_to_devnull(STDOUT_FILENO);
            redirect_to_devnull(STDERR_FILENO);
        }
        if (flags & LOCHS_RUN_AS_CROOT)
            become_croot();
        exec_child(argv);
        _exit(127);
    }
    if (flags & LOCHS_RUN_NOWAIT) return (int)pid;
    return wait_status(pid);
}

static int capture(const char *const argv[], char *out, size_t outsz,
                   int keep_stderr) {
    if (!argv || !argv[0]) return -1;
    if (out && outsz) out[0] = '\0';

    int fds[2];
    if (pipe(fds) < 0) return -1;

    fflush(stdout);
    fflush(stderr);

    pid_t pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    if (pid == 0) {
        close(fds[0]);
        dup2(fds[1], STDOUT_FILENO);
        if (keep_stderr)
            dup2(fds[1], STDERR_FILENO);
        else
            redirect_to_devnull(STDERR_FILENO);
        close(fds[1]);
        exec_child(argv);
        _exit(127);
    }

    close(fds[1]);
    size_t used = 0;
    char buf[4096];
    for (;;) {
        ssize_t n = read(fds[0], buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        if (out && outsz > 1 && used < outsz - 1) {
            size_t room = outsz - 1 - used;
            size_t take = (size_t)n < room ? (size_t)n : room;
            memcpy(out + used, buf, take);
            used += take;
        }
    }
    close(fds[0]);
    if (out && outsz) out[used] = '\0';
    return wait_status(pid);
}

int lochs_run_tee(const char *const argv[], const char *log_path) {
    if (!argv || !argv[0]) return -1;

    int log_fd = open(log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
    int fds[2];
    if (pipe(fds) < 0) {
        if (log_fd >= 0) close(log_fd);
        return -1;
    }

    fflush(stdout);
    fflush(stderr);

    pid_t pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        if (log_fd >= 0) close(log_fd);
        return -1;
    }
    if (pid == 0) {
        close(fds[0]);
        dup2(fds[1], STDOUT_FILENO);
        dup2(fds[1], STDERR_FILENO);
        close(fds[1]);
        exec_child(argv);
        _exit(127);
    }

    close(fds[1]);
    char buf[4096];
    for (;;) {
        ssize_t n = read(fds[0], buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        if (write(STDOUT_FILENO, buf, (size_t)n) < 0) { /* keep logging */ }
        if (log_fd >= 0 && write(log_fd, buf, (size_t)n) < 0) {
            close(log_fd);
            log_fd = -1;
        }
    }
    close(fds[0]);
    if (log_fd >= 0) close(log_fd);
    return wait_status(pid);
}

int lochs_capture(const char *const argv[], char *out, size_t outsz) {
    return capture(argv, out, outsz, 1);
}

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

int lochs_capture_timeout(const char *const argv[], char *out, size_t outsz,
                          int timeout_sec, int *timed_out) {
    if (timed_out) *timed_out = 0;
    if (!argv || !argv[0]) return -1;
    if (out && outsz) out[0] = '\0';

    int fds[2];
    if (pipe(fds) < 0) return -1;

    fflush(stdout);
    fflush(stderr);

    pid_t pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    if (pid == 0) {
        close(fds[0]);
        dup2(fds[1], STDOUT_FILENO);
        dup2(fds[1], STDERR_FILENO);
        close(fds[1]);
        exec_child(argv);
        _exit(127);
    }

    close(fds[1]);
    long deadline = timeout_sec > 0 ? now_ms() + timeout_sec * 1000L : 0;
    size_t used = 0;
    char buf[4096];
    for (;;) {
        int wait_ms = -1;
        if (deadline) {
            long left = deadline - now_ms();
            if (left <= 0) {
                kill(pid, SIGKILL);
                if (timed_out) *timed_out = 1;
                break;
            }
            wait_ms = (int)left;
        }
        struct pollfd pfd = { .fd = fds[0], .events = POLLIN };
        int pr = poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;   /* deadline check at loop top */
        ssize_t n = read(fds[0], buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        if (out && outsz > 1 && used < outsz - 1) {
            size_t room = outsz - 1 - used;
            size_t take = (size_t)n < room ? (size_t)n : room;
            memcpy(out + used, buf, take);
            used += take;
        }
    }
    close(fds[0]);
    if (out && outsz) out[used] = '\0';
    return wait_status(pid);
}

int lochs_capture_stdout(const char *const argv[], char *out, size_t outsz) {
    return capture(argv, out, outsz, 0);
}

static int is_alnum(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9');
}

int lochs_valid_name(const char *s) {
    if (!s || !s[0]) return 0;
    if (!is_alnum(s[0])) return 0;
    size_t len = 0;
    for (const char *p = s; *p; p++, len++) {
        if (len >= 63) return 0;
        if (!is_alnum(*p) && *p != '_' && *p != '.' && *p != '-') return 0;
    }
    if (strstr(s, "..")) return 0;
    return 1;
}

int lochs_valid_image_ref(const char *s) {
    if (!s || !s[0]) return 0;
    if (!is_alnum(s[0])) return 0;
    size_t len = 0;
    for (const char *p = s; *p; p++, len++) {
        if (len >= 255) return 0;
        if (!is_alnum(*p) && *p != '_' && *p != '.' && *p != '-' &&
            *p != ':' && *p != '/' && *p != '@') return 0;
    }
    if (strstr(s, "..")) return 0;
    return 1;
}

int lochs_reject_name(const char *what, const char *value) {
    fprintf(stderr,
            "Error: invalid %s '%s'. Use letters, digits, '.', '_' or '-', "
            "starting with a letter or digit (max 63 characters).\n",
            what, value ? value : "");
    return 0;
}

const char *lochs_self_path(void) {
    static char path[LOCHS_SELF_PATH_MAX];
    if (path[0]) return path;
    ssize_t n = readlink("/proc/self/exe", path, sizeof(path) - 1);
    if (n <= 0) {
        path[0] = '\0';
        return "lochs";
    }
    path[n] = '\0';
    return path;
}

const char *lochs_bsdulator_path(void) {
    static char path[LOCHS_SELF_PATH_MAX];
    if (path[0]) return path;

    const char *self = lochs_self_path();
    const char *slash = strrchr(self, '/');
    if (slash) {
        size_t dir_len = (size_t)(slash - self);
        if (dir_len + sizeof("/bsdulator") < sizeof(path)) {
            memcpy(path, self, dir_len);
            memcpy(path + dir_len, "/bsdulator", sizeof("/bsdulator"));
            if (access(path, X_OK) == 0) return path;
        }
    }
    if (access("./bsdulator", X_OK) == 0) {
        snprintf(path, sizeof(path), "./bsdulator");
        return path;
    }
    snprintf(path, sizeof(path), "bsdulator");
    return path;
}

void lochs_fprint_shell_quoted(FILE *f, const char *value) {
    fputc('\'', f);
    for (const char *p = value; *p; p++) {
        if (*p == '\'')
            fputs("'\\''", f);
        else
            fputc(*p, f);
    }
    fputc('\'', f);
}
