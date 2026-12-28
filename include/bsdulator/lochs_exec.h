/*
 * lochs_exec.h - Run external programs without a shell, and validate names
 *
 * Every helper here takes an argument vector, never a command string, so
 * container names, paths, image references and user commands are passed to
 * the program as single arguments and are never parsed by /bin/sh.
 */

#ifndef LOCHS_EXEC_H
#define LOCHS_EXEC_H

#include <stddef.h>
#include <stdio.h>

/* Flags for lochs_run() */
#define LOCHS_RUN_QUIET   0x1   /* send stdout and stderr to /dev/null */
#define LOCHS_RUN_NOWAIT  0x2   /* do not wait; return the child's PID */
#define LOCHS_RUN_AS_CROOT 0x8  /* run as the container's root (the uid set
                                   with lochs_croot_set()): an unprivileged
                                   user on the host that may read any file
                                   (CAP_DAC_READ_SEARCH) but writes only
                                   with its own rights. What it creates in
                                   the container belongs to container root. */
#define LOCHS_RUN_DETACH  0x4   /* child calls setsid(): it outlives this
                                   process's session (needed under WSL, which
                                   kills a session's processes when the
                                   wsl.exe that started it exits) */

/*
 * Run argv[0] (looked up in PATH) with the NULL-terminated argv.
 * Returns the exit status (0..255), 128+signal if it was killed,
 * the child PID with LOCHS_RUN_NOWAIT, or -1 if it could not be started.
 */
int lochs_run(const char *const argv[], int flags);

/*
 * Container root's host uid/gid for LOCHS_RUN_AS_CROOT and
 * lochs_croot_enter(); 0 (the default) means host root.
 */
void lochs_croot_set(unsigned int host_id);

/* Until lochs_croot_leave(), this process acts on files as container
 * root: its filesystem uid/gid, and no effective capabilities, so it has
 * no host privilege (see lochs_exec.c). */
void lochs_croot_enter(void);
void lochs_croot_leave(void);
/* The same, keeping capabilities: only to mount over lochs' own paths */
void lochs_croot_enter_mounter(void);

/*
 * Like lochs_run(), but the child first writes its PID to cgroup_procs
 * (e.g. /sys/fs/cgroup/lochs/<name>/cgroup.procs) so it and everything it
 * starts inherit that cgroup's limits. cgroup_procs may be NULL.
 */
int lochs_run_in_cgroup(const char *const argv[], const char *cgroup_procs,
                        int flags);

/*
 * Run argv with stdout and stderr copied both to our stdout and appended
 * to log_path (like "cmd 2>&1 | tee -a log_path"). stdin is inherited.
 * Returns the command's exit status, or -1 if it could not be started.
 */
int lochs_run_tee(const char *const argv[], const char *log_path);

/*
 * Like lochs_run(), but collects stdout and stderr into out (always
 * NUL-terminated; output beyond outsz-1 bytes is read and discarded).
 */
int lochs_capture(const char *const argv[], char *out, size_t outsz);

/*
 * Like lochs_capture(), but kills the command (SIGKILL) if it runs longer
 * than timeout_sec seconds (0 = no limit). *timed_out is set to 1 if so.
 */
int lochs_capture_timeout(const char *const argv[], char *out, size_t outsz,
                          int timeout_sec, int *timed_out);

/*
 * Like lochs_capture(), but only stdout is collected; stderr is discarded.
 */
int lochs_capture_stdout(const char *const argv[], char *out, size_t outsz);

/*
 * Container, network, volume and tag names: 1..63 characters,
 * [A-Za-z0-9][A-Za-z0-9_.-]*, and never "." or "..".
 */
int lochs_valid_name(const char *s);

/*
 * Image references such as "freebsd:15", "nginx:1.26" or
 * "registry.example.com/team/app:1.0": letters, digits and . _ - : / @,
 * starting with a letter or digit, no "..", at most 255 characters.
 */
int lochs_valid_image_ref(const char *s);

/* Print a standard error for a rejected name and return 0. */
int lochs_reject_name(const char *what, const char *value);

/* Path of the running lochs binary (from /proc/self/exe), or "lochs". */
const char *lochs_self_path(void);

/*
 * Path of the bsdulator engine: next to the lochs binary if present,
 * else ./bsdulator if present (development tree), else "bsdulator" (PATH).
 */
const char *lochs_bsdulator_path(void);

/*
 * Write value to f as a single-quoted POSIX shell word, escaping any
 * single quotes, so a FreeBSD /bin/sh reading the file sees it literally.
 */
void lochs_fprint_shell_quoted(FILE *f, const char *value);

/*
 * The environment of a program run in a container, as Docker gives one:
 * nothing of the caller's environment (which may hold secrets) but what
 * lochs_env_init() puts there and the container's own variables.
 */
typedef struct {
    char **v;       /* "KEY=value" strings, NULL-terminated (for execve) */
    int n;
    int cap;
} lochs_env_t;

/* FreeBSD's default PATH, as root has it */
#define LOCHS_CONTAINER_PATH \
    "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"

/*
 * Start an environment with PATH (LOCHS_CONTAINER_PATH), HOME=/root,
 * HOSTNAME=hostname (if not NULL), and TERM if the caller has it. Also
 * bsdulator's own debug settings (BSDULATOR_DEBUG, BSDULATOR_KEEP_STDERR)
 * if set: bsdulator reads them and keeps them from the program.
 * Returns 0, or -1 (out of memory; e is then empty).
 */
int lochs_env_init(lochs_env_t *e, const char *hostname);

/* Set key to value, replacing an earlier value of key. 0 or -1. */
int lochs_env_set(lochs_env_t *e, const char *key, const char *value);

void lochs_env_free(lochs_env_t *e);

/*
 * The environment programs started by lochs_run() and the capture and tee
 * helpers get from now on (execvpe; PATH lookup still uses lochs' own).
 * NULL, the default, is lochs' own environment. Set it around a run of a
 * container program and set it back to NULL after.
 */
void lochs_set_child_env(char *const envp[]);

#endif /* LOCHS_EXEC_H */
