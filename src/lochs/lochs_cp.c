/*
 * lochs cp - Copy files between host and container
 *
 * Usage:
 *   lochs cp <container>:<path> <host_path>    (copy from container)
 *   lochs cp <host_path> <container>:<path>    (copy into container)
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include "bsdulator/lochs_ns.h"
#include "bsdulator/lochs.h"
#include "bsdulator/lochs_exec.h"

extern lochs_jail_t lochs_jails[];
extern int lochs_jail_count;
#define jails lochs_jails
#define jail_count lochs_jail_count

/* Parse "container:/path" format. Returns 1 if container ref found. */
static int parse_container_path(const char *arg, char *name, size_t name_max,
                                char *path, size_t path_max) {
    const char *colon = strchr(arg, ':');
    if (!colon || colon == arg) return 0;

    /* Check it's not a Windows drive letter like C:\ */
    if (colon == arg + 1) return 0;

    size_t nlen = (size_t)(colon - arg);
    if (nlen >= name_max) nlen = name_max - 1;
    memcpy(name, arg, nlen);
    name[nlen] = '\0';

    const char *p = colon + 1;
    if (*p == '\0') p = "/";
    size_t plen = strlen(p);
    if (plen >= path_max) plen = path_max - 1;
    memcpy(path, p, plen);
    path[plen] = '\0';

    return 1;
}

int lochs_cmd_cp(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: lochs cp <container>:<path> <host_path>\n");
        fprintf(stderr, "       lochs cp <host_path> <container>:<path>\n");
        return 1;
    }

    const char *src = argv[1];
    const char *dst = argv[2];

    char cname[128], cpath[256];
    char resolved_src[1536], resolved_dst[1536];
    int src_is_container = 0, dst_is_container = 0;

    /* Determine direction */
    if (parse_container_path(src, cname, sizeof(cname), cpath, sizeof(cpath))) {
        src_is_container = 1;
    } else if (parse_container_path(dst, cname, sizeof(cname), cpath, sizeof(cpath))) {
        dst_is_container = 1;
    } else {
        fprintf(stderr, "Error: one argument must be in <container>:<path> format\n");
        return 1;
    }

    /* Find the container */
    lochs_jail_t *jail = lochs_jail_find(cname);
    if (!jail) {
        fprintf(stderr, "Error: container '%s' not found\n", cname);
        return 1;
    }

    /*
     * The container's files are only there while it runs (its overlay),
     * and a path in it is the container's to resolve: opened inside its
     * root (symlinks stay inside), and handed to cp(1) as that very file
     * or directory (/proc/self/fd/N), never as a host path it could
     * redirect. Copies in are written as container root, with no host
     * privilege beyond reading the source the operator named.
     */
    if (lochs_ns_pid(cname) <= 0 || jail->state != JAIL_STATE_RUNNING) {
        fprintf(stderr, "Error: container '%s' is not running (start it first)\n", cname);
        return 1;
    }

    char base[256];
    {
        const char *b = strrchr(cpath, '/');
        b = b ? b + 1 : cpath;
        snprintf(base, sizeof(base), "%s", *b ? b : ".");
    }

    (void)dst_is_container;   /* otherwise src_is_container */
    int r;
    int cfd = -1;
    struct stat st;
    if (src_is_container) {
        cfd = lochs_open_in_root(jail->path, cpath, O_PATH, 0);
        if (cfd < 0 || fstat(cfd, &st) != 0) {
            fprintf(stderr, "Error: source '%s' not found\n", src);
            if (cfd >= 0) close(cfd);
            return 1;
        }
        if (!S_ISDIR(st.st_mode) && !S_ISREG(st.st_mode)) {
            fprintf(stderr, "Error: '%s' is not a file or directory\n", src);
            close(cfd);
            return 1;
        }
        fcntl(cfd, F_SETFD, 0);   /* cp gets it */
        /* Into an existing host directory: under the source's name */
        struct stat dst_st;
        if (stat(dst, &dst_st) == 0 && S_ISDIR(dst_st.st_mode) && strcmp(base, ".") != 0)
            snprintf(resolved_dst, sizeof(resolved_dst), "%s/%s", dst, base);
        else
            snprintf(resolved_dst, sizeof(resolved_dst), "%s", dst);
        if (S_ISDIR(st.st_mode)) {
            /* The directory's contents, so the copy takes resolved_dst's name */
            snprintf(resolved_src, sizeof(resolved_src), "/proc/self/fd/%d/.", cfd);
            const char *cp_argv[] = { "cp", "-R", "-p", "--", resolved_src, resolved_dst, NULL };
            r = lochs_run(cp_argv, 0);
        } else {
            snprintf(resolved_src, sizeof(resolved_src), "/proc/self/fd/%d", cfd);
            const char *cp_argv[] = { "cp", "-p", "--", resolved_src, resolved_dst, NULL };
            r = lochs_run(cp_argv, 0);
        }
    } else {
        if (stat(src, &st) != 0) {
            fprintf(stderr, "Error: source '%s' not found\n", src);
            return 1;
        }
        snprintf(resolved_src, sizeof(resolved_src), "%s", src);
        lochs_croot_set(lochs_ns_base(cname));
        /* The destination's directory, made and opened inside the root */
        char parent[sizeof(cpath)];
        snprintf(parent, sizeof(parent), "%s", cpath);
        char *slash = strrchr(parent, '/');
        if (slash) *slash = '\0';
        else parent[0] = '\0';
        lochs_croot_enter();
        int mk = parent[0] ? lochs_mkdir_in_root(jail->path, parent, 0755) : 0;
        lochs_croot_leave();
        if (mk == 0) cfd = lochs_open_in_root(jail->path, parent, O_PATH | O_DIRECTORY, 0);
        if (cfd < 0) {
            fprintf(stderr, "Error: failed to create parent directory\n");
            return 1;
        }
        fcntl(cfd, F_SETFD, 0);
        if (strcmp(base, ".") == 0)
            snprintf(resolved_dst, sizeof(resolved_dst), "/proc/self/fd/%d", cfd);
        else
            snprintf(resolved_dst, sizeof(resolved_dst), "/proc/self/fd/%d/%s", cfd, base);
        /* Host owners mean nothing in a container: copies in belong to
         * container root */
        const char *keep = "--preserve=mode,timestamps";
        if (S_ISDIR(st.st_mode)) {
            const char *cp_argv[] = { "cp", "-R", keep, "--", resolved_src, resolved_dst, NULL };
            r = lochs_run(cp_argv, LOCHS_RUN_AS_CROOT);
        } else {
            const char *cp_argv[] = { "cp", keep, "--", resolved_src, resolved_dst, NULL };
            r = lochs_run(cp_argv, LOCHS_RUN_AS_CROOT);
        }
    }
    close(cfd);
    if (r == 0) {
        printf("Copied %s -> %s\n", src, dst);
    } else {
        fprintf(stderr, "Error: copy failed\n");
        return 1;
    }

    return 0;
}
