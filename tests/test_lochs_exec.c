/*
 * Unit tests for src/lochs/lochs_exec.c
 *
 * Build and run:  make test-exec
 *
 * The injection tests pass hostile strings as arguments and check that they
 * arrive unchanged and that no shell ever interprets them (the canary file
 * must never be created).
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include "bsdulator/lochs_exec.h"

static int failures = 0;

#define CHECK(cond, msg) do {                                   \
    if (cond) { printf("  ok   %s\n", msg); }                    \
    else { printf("  FAIL %s\n", msg); failures++; }             \
} while (0)

static const char *CANARY = "/tmp/lochs_exec_test_canary";

static int canary_exists(void) {
    struct stat st;
    return stat(CANARY, &st) == 0;
}

static void test_names(void) {
    printf("lochs_valid_name\n");
    CHECK(lochs_valid_name("web"), "accepts web");
    CHECK(lochs_valid_name("my_app-2.prod"), "accepts my_app-2.prod");
    CHECK(!lochs_valid_name(""), "rejects empty");
    CHECK(!lochs_valid_name("-rf"), "rejects leading dash");
    CHECK(!lochs_valid_name(".hidden"), "rejects leading dot");
    CHECK(!lochs_valid_name("a..b"), "rejects ..");
    CHECK(!lochs_valid_name("a/b"), "rejects slash");
    CHECK(!lochs_valid_name("x';touch /tmp/p;'"), "rejects quote and semicolon");
    CHECK(!lochs_valid_name("$(id)"), "rejects command substitution");
    CHECK(!lochs_valid_name("a b"), "rejects space");
    CHECK(!lochs_valid_name("a\nb"), "rejects newline");
    char long_name[80];
    memset(long_name, 'a', sizeof(long_name) - 1);
    long_name[sizeof(long_name) - 1] = '\0';
    CHECK(!lochs_valid_name(long_name), "rejects 79 characters");

    printf("lochs_valid_image_ref\n");
    CHECK(lochs_valid_image_ref("freebsd:15"), "accepts freebsd:15");
    CHECK(lochs_valid_image_ref("ghcr.io/org/app:1.0"), "accepts registry path");
    CHECK(lochs_valid_image_ref("app@sha256:abc123"), "accepts digest");
    CHECK(!lochs_valid_image_ref("x;id"), "rejects semicolon");
    CHECK(!lochs_valid_image_ref("../../etc"), "rejects ..");
    CHECK(!lochs_valid_image_ref("a b"), "rejects space");
}

static void test_run(void) {
    printf("lochs_run / lochs_capture\n");
    unlink(CANARY);

    const char *ok_argv[] = { "true", NULL };
    CHECK(lochs_run(ok_argv, 0) == 0, "true exits 0");

    const char *fail_argv[] = { "sh", "-c", "exit 3", NULL };
    CHECK(lochs_run(fail_argv, 0) == 3, "exit status is passed back");

    const char *missing_argv[] = { "/nonexistent/binary", NULL };
    CHECK(lochs_run(missing_argv, LOCHS_RUN_QUIET) == 127, "missing binary gives 127");

    /* A hostile argument must reach the program unchanged and unexecuted */
    char hostile[256];
    snprintf(hostile, sizeof(hostile), "x'; touch %s; echo '$(touch %s)`touch %s`",
             CANARY, CANARY, CANARY);
    const char *echo_argv[] = { "printf", "%s", hostile, NULL };
    char out[512];
    int r = lochs_capture(echo_argv, out, sizeof(out));
    CHECK(r == 0, "printf ran");
    CHECK(strcmp(out, hostile) == 0, "hostile argument arrives byte for byte");
    CHECK(!canary_exists(), "no shell interpreted the argument");

    /* Output truncation keeps a terminated buffer */
    const char *big_argv[] = { "printf", "0123456789", NULL };
    char small[5];
    lochs_capture(big_argv, small, sizeof(small));
    CHECK(strcmp(small, "0123") == 0, "capture truncates and terminates");

    /* stdout-only capture drops stderr */
    const char *err_argv[] = { "sh", "-c", "echo out; echo err 1>&2", NULL };
    lochs_capture_stdout(err_argv, out, sizeof(out));
    CHECK(strcmp(out, "out\n") == 0, "capture_stdout ignores stderr");
}

static void test_timeout(void) {
    printf("lochs_capture_timeout\n");
    int timed_out = 0;
    char out[64];
    const char *slow_argv[] = { "sleep", "5", NULL };
    int r = lochs_capture_timeout(slow_argv, out, sizeof(out), 1, &timed_out);
    CHECK(timed_out == 1, "slow command times out");
    CHECK(r == 128 + 9, "killed with SIGKILL");

    const char *fast_argv[] = { "echo", "hi", NULL };
    r = lochs_capture_timeout(fast_argv, out, sizeof(out), 5, &timed_out);
    CHECK(r == 0 && timed_out == 0 && strcmp(out, "hi\n") == 0, "fast command completes");
}

static void test_tee(void) {
    printf("lochs_run_tee\n");
    const char *log = "/tmp/lochs_exec_test_tee.log";
    unlink(log);
    const char *argv[] = { "sh", "-c", "echo one; echo two 1>&2; exit 4", NULL };
    int r = lochs_run_tee(argv, log);
    CHECK(r == 4, "tee returns the command's status");

    FILE *f = fopen(log, "r");
    char buf[64] = "";
    size_t n = f ? fread(buf, 1, sizeof(buf) - 1, f) : 0;
    if (f) fclose(f);
    buf[n] = '\0';
    CHECK(strstr(buf, "one") && strstr(buf, "two"), "log holds stdout and stderr");
    unlink(log);
}

static void test_quote(void) {
    printf("lochs_fprint_shell_quoted\n");
    char *buf = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&buf, &len);
    lochs_fprint_shell_quoted(f, "it's $(x)");
    fclose(f);
    CHECK(strcmp(buf, "'it'\\''s $(x)'") == 0, "single quotes are escaped");

    /* Round trip through a real shell */
    char script[256];
    snprintf(script, sizeof(script), "printf %%s %s", buf);
    const char *argv[] = { "sh", "-c", script, NULL };
    char out[64];
    lochs_capture(argv, out, sizeof(out));
    CHECK(strcmp(out, "it's $(x)") == 0, "shell reads the value literally");
    free(buf);
}

static int env_has(char *const *v, const char *entry) {
    for (; v && *v; v++)
        if (strcmp(*v, entry) == 0) return 1;
    return 0;
}

static int env_has_key(char *const *v, const char *key) {
    size_t k = strlen(key);
    for (; v && *v; v++)
        if (strncmp(*v, key, k) == 0 && (*v)[k] == '=') return 1;
    return 0;
}

static void test_env(void) {
    printf("lochs_env (container environments)\n");
    setenv("LOCHS_TEST_HOST_SECRET", "canary-value", 1);
    setenv("TERM", "xterm-test", 1);
    setenv("HOME", "/home/someone", 1);
    setenv("BSDULATOR_DEBUG", "2", 1);

    lochs_env_t e;
    CHECK(lochs_env_init(&e, "web") == 0, "init succeeds");
    CHECK(env_has(e.v, "PATH=" LOCHS_CONTAINER_PATH), "PATH is FreeBSD's");
    CHECK(env_has(e.v, "HOME=/root"), "HOME is /root, not the caller's");
    CHECK(env_has(e.v, "HOSTNAME=web"), "HOSTNAME is the container's name");
    CHECK(env_has(e.v, "TERM=xterm-test"), "TERM is passed on");
    CHECK(env_has(e.v, "BSDULATOR_DEBUG=2"), "bsdulator's debug level is passed on");
    CHECK(!env_has_key(e.v, "LOCHS_TEST_HOST_SECRET"), "other caller variables are not");
    CHECK(e.v[e.n] == NULL, "NULL-terminated");

    CHECK(lochs_env_set(&e, "APP_MODE", "prod") == 0, "set a variable");
    CHECK(lochs_env_set(&e, "PATH", "/opt/bin:/bin") == 0, "override PATH");
    CHECK(env_has(e.v, "APP_MODE=prod"), "variable is there");
    CHECK(env_has(e.v, "PATH=/opt/bin:/bin") && !env_has(e.v, "PATH=" LOCHS_CONTAINER_PATH),
          "override replaces, not duplicates");
    CHECK(lochs_env_set(&e, "BAD=KEY", "x") < 0 && lochs_env_set(&e, "", "x") < 0,
          "rejects keys with '=' or empty");

    /* A child started with it sees exactly that environment */
    lochs_set_child_env(e.v);
    const char *argv[] = { "env", NULL };
    char out[4096];
    int r = lochs_capture(argv, out, sizeof(out));
    lochs_set_child_env(NULL);
    CHECK(r == 0, "env runs (PATH lookup uses lochs' own PATH)");
    CHECK(strstr(out, "APP_MODE=prod\n") != NULL, "child sees the container variable");
    CHECK(strstr(out, "LOCHS_TEST_HOST_SECRET") == NULL, "child does not see the host canary");
    CHECK(strstr(out, "HOME=/home/someone") == NULL, "child does not see the caller's HOME");

    /* After reset, children get lochs' own environment again */
    const char *pargv[] = { "printenv", "LOCHS_TEST_HOST_SECRET", NULL };
    r = lochs_capture(pargv, out, sizeof(out));
    CHECK(r == 0 && strcmp(out, "canary-value\n") == 0,
          "reset restores lochs' own environment for host helpers");

    lochs_env_free(&e);
    CHECK(e.v == NULL && e.n == 0, "free empties it");
    unsetenv("LOCHS_TEST_HOST_SECRET");
    unsetenv("BSDULATOR_DEBUG");
}

int main(void) {
    test_names();
    test_run();
    test_timeout();
    test_tee();
    test_quote();
    test_env();
    unlink(CANARY);
    printf("\n%s (%d failure%s)\n", failures ? "FAILED" : "PASSED",
           failures, failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}
