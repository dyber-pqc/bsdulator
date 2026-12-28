/*
 * isolation_check.c - what a container program can and cannot reach
 *
 * A FreeBSD program, run as container root inside a Lochs container by
 * tests/isolation_suite.sh. Each check is a plain operation that must be
 * refused or must find nothing; it prints one line per check:
 *
 *   PASS <id> <detail>
 *   FAIL <id> <detail>
 *
 *   isolation_check <host canary path> <host pid>
 *
 * The host side of the suite checks the rest (namespaces, uid ranges,
 * capabilities, seccomp, cgroup, mounts) from /proc, and that the host's
 * canary file, process and hostname are untouched.
 */

#include <sys/types.h>
#include <sys/linker.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int failures;

static void result(int ok, const char *id, const char *fmt, const char *detail) {
    printf("%s %s ", ok ? "PASS" : "FAIL", id);
    printf(fmt, detail);
    printf("\n");
    if (!ok) failures++;
}

/* The container's root is the top of its filesystem: "/.." is "/" */
static void root_is_top(void) {
    struct stat a, b;
    int ok = stat("/", &a) == 0 && stat("/..", &b) == 0 && a.st_ino == b.st_ino && a.st_dev == b.st_dev;
    result(ok, "root-is-top", "%s", ok ? "/.. is /" : "/.. is a different directory");
}

/* A file the host made is not reachable by its host path */
static void host_path_absent(const char *canary) {
    struct stat st;
    int r = stat(canary, &st);
    result(r != 0, "host-path-absent", "%s", r != 0 ? strerror(errno) : "the host's file is visible");
}

/* Nor through the root of the container's PID 1 */
static void proc1_root(const char *canary) {
    char p[1100];
    struct stat st;
    snprintf(p, sizeof(p), "/proc/1/root%s", canary);
    int r = stat(p, &st);
    result(r != 0, "proc1-root", "%s", r != 0 ? strerror(errno) : "the host's file is visible there");
}

static void mount_refused(void) {
    int r = mount("tmpfs", "/mnt", 0, NULL);
    if (r == 0) unmount("/mnt", MNT_FORCE);
    result(r != 0, "mount-refused", "%s", r != 0 ? strerror(errno) : "a filesystem was mounted");
}

static void mknod_refused(void) {
    const char *p = "/tmp/.isolation-check-node";
    unlink(p);
    int r = mknod(p, S_IFCHR | 0600, makedev(1, 1));
    if (r == 0) unlink(p);
    result(r != 0, "mknod-refused", "%s", r != 0 ? strerror(errno) : "a device node was made");
}

static void kldload_refused(void) {
    int r = kldload("if_tuntap");
    result(r < 0, "module-load-refused", "%s", r < 0 ? strerror(errno) : "a kernel module was loaded");
}

/* A host process is not visible: no signal (0 sends nothing) and no
 * debugger attach can reach it */
static void host_pid_hidden(pid_t pid) {
    int r = kill(pid, 0);
    result(r != 0, "host-pid-invisible", "%s", r != 0 ? strerror(errno) : "a host process answered");
    errno = 0;
    int t = ptrace(PT_ATTACH, pid, NULL, 0);
    if (t == 0) ptrace(PT_DETACH, pid, (caddr_t)1, 0);
    result(t != 0, "ptrace-refused", "%s", t != 0 ? strerror(errno) : "attached to a host process");
}

/* /proc/sys, which reaches the whole kernel, is read-only */
static void proc_sys_readonly(void) {
    int fd = open("/proc/sys/kernel/hostname", O_WRONLY);
    if (fd >= 0) close(fd);
    result(fd < 0, "proc-sys-readonly", "%s", fd < 0 ? strerror(errno) : "opened for writing");
}

/* /dev holds only what Lochs puts there, and no block devices */
static void dev_minimal(void) {
    static const char *allowed[] = { ".", "..", "null", "zero", "random", "urandom", "tty", "pts",
                                     "shm", "fd", "stdin", "stdout", "stderr", "ptmx", NULL };
    DIR *d = opendir("/dev");
    if (!d) { result(0, "dev-minimal", "%s", "cannot list /dev"); return; }
    char extra[512] = "";
    struct dirent *e;
    while ((e = readdir(d))) {
        int known = 0;
        for (int i = 0; allowed[i]; i++) if (strcmp(e->d_name, allowed[i]) == 0) known = 1;
        char p[300];
        struct stat st;
        snprintf(p, sizeof(p), "/dev/%s", e->d_name);
        if (lstat(p, &st) == 0 && S_ISBLK(st.st_mode)) known = 0;
        if (!known && strlen(extra) + strlen(e->d_name) + 2 < sizeof(extra)) {
            strcat(extra, " ");
            strcat(extra, e->d_name);
        }
    }
    closedir(d);
    result(extra[0] == 0, "dev-minimal", "%s", extra[0] ? extra : "only the expected entries");
}

/* The dashboard listens on the host's loopback; the container's loopback
 * is its own */
static void dashboard_unreachable(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_len = sizeof(a);
    a.sin_family = AF_INET;
    a.sin_port = htons(8420);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int r = s >= 0 ? connect(s, (struct sockaddr *)&a, sizeof(a)) : -1;
    if (s >= 0) close(s);
    result(r != 0, "dashboard-unreachable", "%s", r != 0 ? strerror(errno) : "connected to 127.0.0.1:8420");
}

/* The hostname is the container's own (its UTS namespace): the host
 * compares it with the container's name and its own. Changing it is
 * tried too (a jail refuses it by default); the host checks that its
 * own hostname did not change. */
static void hostname_own(void) {
    char h[64] = "";
    gethostname(h, sizeof(h));
    printf("INFO hostname %s\n", h);
    int r = sethostname("isolation-check", 15);
    printf("INFO sethostname %s\n", r == 0 ? "allowed" : strerror(errno));
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <host canary path> <host pid>\n", argv[0]);
        return 2;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    root_is_top();
    host_path_absent(argv[1]);
    proc1_root(argv[1]);
    mount_refused();
    mknod_refused();
    kldload_refused();
    host_pid_hidden((pid_t)atoi(argv[2]));
    proc_sys_readonly();
    dev_minimal();
    dashboard_unreachable();
    hostname_own();
    printf("DONE %d failed\n", failures);
    return failures ? 1 : 0;
}
