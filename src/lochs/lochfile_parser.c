/*
 * Lochfile Parser
 * 
 * Parses Dockerfile-like Lochfile format for building jail images.
 * 
 * Supported directives:
 *   FROM <image>           - Base image (required)
 *   RUN <command>          - Run command in jail during build
 *   COPY <src> <dst>       - Copy files from build context
 *   ENV <key>=<value>      - Set environment variable
 *   WORKDIR <path>         - Set working directory
 *   USER <user>            - Set user
 *   EXPOSE <port>          - Document exposed ports
 *   ENTRYPOINT [...]       - Default entrypoint
 *   CMD [...]              - Default command
 *   LABEL <key>=<value>    - Add metadata label
 */

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <dirent.h>
#include <limits.h>

#include <fcntl.h>
#include <sys/mount.h>

#include "bsdulator/lochs.h"
#include "bsdulator/lochs_exec.h"
#include "bsdulator/lochs_ns.h"

/* Safe string copy */
static void safe_strcpy(char *dst, const char *src, size_t dst_size) {
    if (dst_size == 0) return;
    size_t len = strlen(src);
    if (len >= dst_size) len = dst_size - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

/* Build context */
typedef struct {
    char base_image[128];
    char tag[128];
    char workdir[256];
    char user[64];
    
    /* Build steps */
    struct {
        char src[512];
        char dst[512];
    } copies[64];
    int copy_count;
    
    char *run_commands[128];
    int run_count;
    
    struct {
        char key[64];
        char value[256];
    } env[64];
    int env_count;
    
    struct {
        char key[64];
        char value[256];
    } labels[32];
    int label_count;
    
    int expose_ports[32];
    int expose_count;
    
    char entrypoint[1024];
    char cmd[1024];

    /* Volume mount points */
    char volume_paths[16][512];
    int volume_count;

    /* Health check */
    char healthcheck_cmd[1024];
    int healthcheck_interval;
    int healthcheck_timeout;
    int healthcheck_retries;
    int healthcheck_start_period;
    int healthcheck_none;

    /* Build context directory */
    char context_dir[512];

    /* Build directory */
    char build_dir[512];

} lochfile_context_t;

/*
 * Trim whitespace from string
 */
static char *trim(char *str) {
    while (isspace((unsigned char)*str)) str++;
    if (*str == 0) return str;
    
    char *end = str + strlen(str) - 1;
    while (end > str && isspace((unsigned char)*end)) end--;
    end[1] = '\0';
    
    return str;
}

/*
 * Generate short hash for image ID
 */
static void generate_hash(char *out, size_t out_size) {
    unsigned long hash = (unsigned long)time(NULL) ^ (unsigned long)getpid();
    snprintf(out, out_size, "%08lx%04x", hash, (unsigned)(rand() & 0xFFFF));
}

/*
 * Parse duration string: "30s" -> 30, "5m" -> 300, plain number -> seconds
 */
static int parse_duration(const char *s) {
    int val = atoi(s);
    const char *p = s;
    while (*p && (isdigit((unsigned char)*p) || *p == '.')) p++;
    if (*p == 'm') val *= 60;
    return val > 0 ? val : 30;
}

/*
 * Parse a single Lochfile line
 */
static int parse_line(lochfile_context_t *ctx, const char *line, int line_num) {
    char *line_copy = strdup(line);
    if (!line_copy) return -1;
    char *trimmed = trim(line_copy);
    
    /* Skip empty lines and comments */
    if (trimmed[0] == '\0' || trimmed[0] == '#') {
        free(line_copy);
        return 0;
    }
    
    /* Find directive */
    char directive[32] = {0};
    const char *args = trimmed;
    int i = 0;
    while (*args && !isspace((unsigned char)*args) && i < 31) {
        directive[i++] = (char)toupper((unsigned char)*args);
        args++;
    }
    directive[i] = '\0';
    
    /* Skip whitespace after directive */
    while (*args && isspace((unsigned char)*args)) args++;
    
    /* Process directives */
    if (strcmp(directive, "FROM") == 0) {
        safe_strcpy(ctx->base_image, args, sizeof(ctx->base_image));
    }
    else if (strcmp(directive, "COPY") == 0 || strcmp(directive, "ADD") == 0) {
        if (ctx->copy_count < 64) {
            char src[512] = {0}, dst[512] = {0};
            if (sscanf(args, "%511s %511s", src, dst) >= 1) {
                safe_strcpy(ctx->copies[ctx->copy_count].src, src, sizeof(ctx->copies[0].src));
                /* If no dest, use same as source */
                if (dst[0]) {
                    safe_strcpy(ctx->copies[ctx->copy_count].dst, dst, sizeof(ctx->copies[0].dst));
                } else {
                    safe_strcpy(ctx->copies[ctx->copy_count].dst, src, sizeof(ctx->copies[0].dst));
                }
                ctx->copy_count++;
            } else {
                fprintf(stderr, "Lochfile:%d: Invalid COPY syntax\n", line_num);
            }
        }
    }
    else if (strcmp(directive, "RUN") == 0) {
        if (ctx->run_count < 128) {
            ctx->run_commands[ctx->run_count++] = strdup(args);
        }
    }
    else if (strcmp(directive, "ENV") == 0) {
        if (ctx->env_count < 64) {
            /* Handle both "ENV KEY=value" and "ENV KEY value" */
            const char *eq = strchr(args, '=');
            if (eq) {
                size_t key_len = (size_t)(eq - args);
                if (key_len > 63) key_len = 63;
                memcpy(ctx->env[ctx->env_count].key, args, key_len);
                ctx->env[ctx->env_count].key[key_len] = '\0';
                safe_strcpy(ctx->env[ctx->env_count].value, eq + 1, sizeof(ctx->env[0].value));
            } else {
                /* "ENV KEY value" format */
                char key[64], value[256];
                if (sscanf(args, "%63s %255[^\n]", key, value) == 2) {
                    safe_strcpy(ctx->env[ctx->env_count].key, key, sizeof(ctx->env[0].key));
                    safe_strcpy(ctx->env[ctx->env_count].value, value, sizeof(ctx->env[0].value));
                }
            }
            ctx->env_count++;
        }
    }
    else if (strcmp(directive, "LABEL") == 0) {
        if (ctx->label_count < 32) {
            const char *eq = strchr(args, '=');
            if (eq) {
                size_t key_len = (size_t)(eq - args);
                if (key_len > 63) key_len = 63;
                memcpy(ctx->labels[ctx->label_count].key, args, key_len);
                ctx->labels[ctx->label_count].key[key_len] = '\0';
                /* Remove quotes from value */
                const char *val = eq + 1;
                if (*val == '"') val++;
                safe_strcpy(ctx->labels[ctx->label_count].value, val, sizeof(ctx->labels[0].value));
                size_t vlen = strlen(ctx->labels[ctx->label_count].value);
                if (vlen > 0 && ctx->labels[ctx->label_count].value[vlen-1] == '"') {
                    ctx->labels[ctx->label_count].value[vlen-1] = '\0';
                }
                ctx->label_count++;
            }
        }
    }
    else if (strcmp(directive, "EXPOSE") == 0) {
        char *port_list = strdup(args);
        if (!port_list) { free(line_copy); return -1; }
        char *saveptr;
        char *token = strtok_r(port_list, " \t,", &saveptr);
        while (token && ctx->expose_count < 32) {
            int port = atoi(token);
            if (port > 0 && port < 65536) {
                ctx->expose_ports[ctx->expose_count++] = port;
            }
            token = strtok_r(NULL, " \t,", &saveptr);
        }
        free(port_list);
    }
    else if (strcmp(directive, "WORKDIR") == 0) {
        safe_strcpy(ctx->workdir, args, sizeof(ctx->workdir));
    }
    else if (strcmp(directive, "USER") == 0) {
        safe_strcpy(ctx->user, args, sizeof(ctx->user));
    }
    else if (strcmp(directive, "ENTRYPOINT") == 0) {
        safe_strcpy(ctx->entrypoint, args, sizeof(ctx->entrypoint));
    }
    else if (strcmp(directive, "CMD") == 0) {
        safe_strcpy(ctx->cmd, args, sizeof(ctx->cmd));
    }
    else if (strcmp(directive, "MAINTAINER") == 0) {
        /* Deprecated but supported - convert to label */
        if (ctx->label_count < 32) {
            strcpy(ctx->labels[ctx->label_count].key, "maintainer");
            safe_strcpy(ctx->labels[ctx->label_count].value, args, sizeof(ctx->labels[0].value));
            ctx->label_count++;
        }
    }
    else if (strcmp(directive, "VOLUME") == 0) {
        /* Parse VOLUME directive - declares default mount points */
        /* Syntax: VOLUME /path  or  VOLUME ["/path1", "/path2"] */
        if (args[0] == '[') {
            /* JSON array format: ["/path1", "/path2"] */
            char *copy = strdup(args);
            if (!copy) { free(line_copy); return -1; }
            char *p = copy + 1;  /* Skip [ */
            char *end = strrchr(p, ']');
            if (end) *end = '\0';
            char *saveptr;
            char *tok = strtok_r(p, ",", &saveptr);
            while (tok && ctx->volume_count < 16) {
                /* Strip whitespace and quotes */
                while (*tok == ' ' || *tok == '"') tok++;
                char *e = tok + strlen(tok) - 1;
                while (e > tok && (*e == '"' || *e == ' ')) { *e = '\0'; e--; }
                if (tok[0] == '/') {
                    safe_strcpy(ctx->volume_paths[ctx->volume_count], tok, 512);
                    ctx->volume_count++;
                }
                tok = strtok_r(NULL, ",", &saveptr);
            }
            free(copy);
        } else if (args[0] == '/') {
            /* Simple path format: VOLUME /data */
            if (ctx->volume_count < 16) {
                safe_strcpy(ctx->volume_paths[ctx->volume_count], args, 512);
                ctx->volume_count++;
            }
        }
    }
    else if (strcmp(directive, "HEALTHCHECK") == 0) {
        if (strncmp(args, "NONE", 4) == 0) {
            ctx->healthcheck_none = 1;
            ctx->healthcheck_cmd[0] = '\0';
        } else {
            /* Set defaults */
            ctx->healthcheck_interval = 30;
            ctx->healthcheck_timeout = 30;
            ctx->healthcheck_retries = 3;
            ctx->healthcheck_start_period = 0;

            /* Parse options before CMD keyword */
            const char *p = args;
            while (*p == '-') {
                if (strncmp(p, "--interval=", 11) == 0)
                    ctx->healthcheck_interval = parse_duration(p + 11);
                else if (strncmp(p, "--timeout=", 10) == 0)
                    ctx->healthcheck_timeout = parse_duration(p + 10);
                else if (strncmp(p, "--retries=", 10) == 0)
                    ctx->healthcheck_retries = atoi(p + 10);
                else if (strncmp(p, "--start-period=", 15) == 0)
                    ctx->healthcheck_start_period = parse_duration(p + 15);
                /* Advance to next token */
                while (*p && !isspace((unsigned char)*p)) p++;
                while (*p && isspace((unsigned char)*p)) p++;
            }

            /* Expect "CMD <command>" */
            if (strncmp(p, "CMD ", 4) == 0) {
                safe_strcpy(ctx->healthcheck_cmd, p + 4, sizeof(ctx->healthcheck_cmd));
            } else {
                fprintf(stderr, "Lochfile:%d: HEALTHCHECK requires CMD or NONE\n", line_num);
            }
        }
    }
    else if (strcmp(directive, "ARG") == 0 ||
             strcmp(directive, "SHELL") == 0 ||
             strcmp(directive, "STOPSIGNAL") == 0 ||
             strcmp(directive, "ONBUILD") == 0) {
        /* Recognized but not implemented - just warn */
        fprintf(stderr, "Lochfile:%d: Warning: %s not yet implemented, skipping\n",
                line_num, directive);
    }
    else {
        fprintf(stderr, "Lochfile:%d: Unknown directive '%s'\n", line_num, directive);
        free(line_copy);
        return -1;
    }
    
    free(line_copy);
    return 0;
}

/*
 * Parse a Lochfile
 */
static int lochfile_parse(const char *path, lochfile_context_t *ctx) {
    FILE *f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "Error: Cannot open Lochfile '%s': %s\n", path, strerror(errno));
        return -1;
    }
    
    memset(ctx, 0, sizeof(*ctx));
    strcpy(ctx->workdir, "/");
    
    char line[4096];
    int line_num = 0;
    int error = 0;
    
    while (fgets(line, sizeof(line), f)) {
        line_num++;
        
        /* Remove trailing newline */
        size_t len = strlen(line);
        if (len > 0 && line[len-1] == '\n') line[len-1] = '\0';
        if (len > 1 && line[len-2] == '\r') line[len-2] = '\0';
        
        /* Handle line continuation */
        len = strlen(line);
        while (len > 0 && line[len-1] == '\\') {
            line[len-1] = ' ';
            if (!fgets(line + len, (int)(sizeof(line) - len), f)) break;
            len = strlen(line);
            if (len > 0 && line[len-1] == '\n') line[len-1] = '\0';
            line_num++;
        }
        
        if (parse_line(ctx, line, line_num) != 0) {
            error = 1;
        }
    }
    
    fclose(f);
    
    /* Validate required fields */
    if (ctx->base_image[0] == '\0') {
        fprintf(stderr, "Error: Lochfile requires FROM directive\n");
        return -1;
    }
    
    return error ? -1 : 0;
}

/*
 * Free lochfile context
 */
static void lochfile_free(lochfile_context_t *ctx) {
    for (int i = 0; i < ctx->run_count; i++) {
        free(ctx->run_commands[i]);
    }
}

/*
 * RUN steps run in a container of their own, like `lochs run`: the build
 * root gets an id range and is mounted idmapped (container ids on disk), a
 * minimal /dev, a network namespace with NAT, and a holder (user, PID,
 * mount, UTS and IPC namespaces, pivoted into the root). Each step runs
 * with "bsdulator -N", so its tracer moves into the container too and
 * nothing from the image ever runs as host root.
 */
typedef struct {
    char name[64];          /* "build-<image id>": ids, holder, network */
    char root[600];         /* where the build root is mounted for the box */
    char netns[64];
    uid_t ids;
    int mounted;
    int dev_made[8];        /* /dev files this box created (removed after) */
    int dev_bound[8];
    int holder;
} build_box_t;

static const char *box_devices[] = { "null", "zero", "random", "urandom", NULL };

static void box_down(build_box_t *b) {
    if (b->holder) lochs_ns_stop(b->name);
    lochs_cgroup_destroy(b->name);
    if (b->netns[0]) lochs_ns_net_down(b->name);
    /* Paths in the build root (the image's files): resolved inside it */
    for (int i = 0; box_devices[i]; i++) {
        char rel[64];
        snprintf(rel, sizeof(rel), "/dev/%s", box_devices[i]);
        if (b->dev_bound[i]) lochs_umount_in_root(b->root, rel);
        if (b->dev_made[i]) {
            lochs_croot_enter();
            lochs_unlink_in_root(b->root, rel, 0);
            lochs_croot_leave();
        }
    }
    if (b->mounted) umount2(b->root, MNT_DETACH);
    rmdir(b->root);
    char dir[600];
    snprintf(dir, sizeof(dir), "/var/lib/lochs/idmnt/%s", b->name);
    rmdir(dir);
    lochs_ids_free(b->name);
    memset(b, 0, sizeof(*b));
}

static int box_up(build_box_t *b, const char *image_id, const char *build_dir, int idmapped) {
    memset(b, 0, sizeof(*b));
    snprintf(b->name, sizeof(b->name), "build-%s", image_id);
    lochs_storage_lockdown();

    /* The build root, at a mount point of its own */
    char dir[128];
    snprintf(dir, sizeof(dir), "/var/lib/lochs/idmnt/%s", b->name);
    mkdir(dir, 0700);
    snprintf(b->root, sizeof(b->root), "/var/lib/lochs/idmnt/%s/root", b->name);
    mkdir(b->root, 0700);
    if (idmapped) {
        b->ids = lochs_ids_alloc(b->name);
        /* nosuid and nodev, as a container's root */
        if (lochs_idmap_bind(build_dir, b->root, 0, 0, b->ids, LOCHS_ID_COUNT, 0, 1) != 0) {
            fprintf(stderr, "Error: cannot mount the build root: %s\n", strerror(errno));
            box_down(b);
            return -1;
        }
    } else {
        b->ids = LOCHS_ID_BASE;
        if (mount(build_dir, b->root, NULL, MS_BIND, NULL) != 0 ||
            mount(NULL, b->root, NULL, MS_BIND | MS_REMOUNT | MS_NODEV | MS_NOSUID, NULL) != 0) {
            fprintf(stderr, "Error: cannot mount the build root: %s\n", strerror(errno));
            b->mounted = 1;
            box_down(b);
            return -1;
        }
    }
    b->mounted = 1;
    lochs_ns_set_base(b->name, b->ids);
    lochs_croot_set(b->ids);

    /* Minimal /dev: the host's null, zero, random and urandom. The build
     * root holds the image's files: every path in it is resolved inside
     * it, and devices go onto the very file opened (lochs_ns.h) */
    {
        lochs_croot_enter();
        lochs_mkdir_in_root(b->root, "/dev", 0755);
        lochs_owner_writable_in_root(b->root, "/dev");
        lochs_croot_leave();
        for (int i = 0; box_devices[i]; i++) {
            char host[64];
            snprintf(host, sizeof(host), "/dev/%s", box_devices[i]);
            int fd = lochs_open_in_root(b->root, host, O_PATH | O_NOFOLLOW, 0);
            if (fd >= 0) close(fd);
            else b->dev_made[i] = errno == ENOENT;
            if (lochs_bind_file_in_root(host, b->root, host) == 0) b->dev_bound[i] = 1;
            else fprintf(stderr, "Warning: no /dev/%s in the build: %s\n", box_devices[i],
                         strerror(errno));
        }
    }

    /* Network: package installs need it */
    if (lochs_ns_net_up(b->name, b->netns, sizeof(b->netns)) != 0) {
        fprintf(stderr, "Warning: no network for the build\n");
        b->netns[0] = '\0';
    }

    /* The default resource limits, as for any container */
    if (lochs_cgroup_setup(b->name, 0, 0, 0, 0, 0) != 0)
        fprintf(stderr, "Warning: no resource limits for the build\n");

    if (lochs_ns_start(b->name, b->root) < 0) {
        fprintf(stderr, "Error: cannot create the build's namespaces\n");
        box_down(b);
        return -1;
    }
    b->holder = 1;
    return 0;
}

/*
 * Execute a RUN command in the build container.
 *
 * Like Docker's shell form, the command is handed to the image's own
 * /bin/sh as a single "-c" argument. The host never parses it.
 */
static int run_in_jail(const build_box_t *b, const lochfile_context_t *ctx,
                       const char *command) {
    char ld_path[700], sh_path[700], ns_arg[16];
    snprintf(ld_path, sizeof(ld_path), "%s/libexec/ld-elf.so.1", b->root);
    snprintf(sh_path, sizeof(sh_path), "%s/bin/sh", b->root);

    const char *argv[16];
    int n = 0;
    argv[n++] = lochs_bsdulator_path();
    argv[n++] = "-r";
    argv[n++] = b->root;
    if (!lochs_ns_add_args(b->name, argv, &n, ns_arg, sizeof(ns_arg))) {
        fprintf(stderr, "Error: the build container is gone\n");
        return -1;
    }
    if (b->netns[0]) {
        argv[n++] = "--netns";
        argv[n++] = b->netns;
    }
    argv[n++] = ld_path;
    argv[n++] = sh_path;
    argv[n++] = "-c";
    argv[n++] = command;
    argv[n] = NULL;

    /* The step gets the Lochfile's ENV and lochs' defaults, none of the
     * caller's environment */
    lochs_env_t env;
    if (lochs_env_init(&env, b->name) < 0) return -1;
    for (int i = 0; i < ctx->env_count; i++) {
        if (lochs_env_set(&env, ctx->env[i].key, ctx->env[i].value) < 0) {
            lochs_env_free(&env);
            return -1;
        }
    }
    lochs_set_child_env(env.v);
    int ret = lochs_run(argv, 0);
    lochs_set_child_env(NULL);
    lochs_env_free(&env);
    return ret;
}

/*
 * Resolve a COPY source against the build context and refuse anything
 * that ends up outside it (absolute paths, "..", or symlinks leading out),
 * so a Lochfile cannot read arbitrary host files into an image.
 * Returns 0 and fills out on success.
 */
static int resolve_copy_source(const char *context_dir, const char *src,
                               char *out, size_t out_size) {
    char ctx_real[PATH_MAX], joined[PATH_MAX * 2], src_real[PATH_MAX];

    if (!realpath(context_dir, ctx_real)) return -1;
    if (src[0] == '/') {
        fprintf(stderr, "  ✗ COPY source must be relative to the build context: %s\n", src);
        return -1;
    }
    snprintf(joined, sizeof(joined), "%s/%s", ctx_real, src);
    if (!realpath(joined, src_real)) return -1;

    size_t clen = strlen(ctx_real);
    if (strncmp(src_real, ctx_real, clen) != 0 ||
        (src_real[clen] != '/' && src_real[clen] != '\0')) {
        fprintf(stderr, "  ✗ COPY source is outside the build context: %s\n", src);
        return -1;
    }
    safe_strcpy(out, src_real, out_size);
    return 0;
}

/*
 * Build image from Lochfile
 */
int lochs_build_from_lochfile(const char *lochfile_path, const char *context_dir, const char *tag) {
    lochfile_context_t ctx;
    int ret;
    
    printf("\033[1m=== Building image from %s ===\033[0m\n\n", lochfile_path);
    
    /* Parse Lochfile */
    if (lochfile_parse(lochfile_path, &ctx) != 0) {
        return -1;
    }
    
    safe_strcpy(ctx.context_dir, context_dir, sizeof(ctx.context_dir));
    if (tag) {
        safe_strcpy(ctx.tag, tag, sizeof(ctx.tag));
    }
    
    /* Show build plan */
    printf("Build plan:\n");
    printf("  Base image: %s\n", ctx.base_image);
    printf("  COPY steps: %d\n", ctx.copy_count);
    printf("  RUN steps:  %d\n", ctx.run_count);
    printf("  ENV vars:   %d\n", ctx.env_count);
    if (tag) printf("  Tag:        %s\n", tag);
    printf("\n");
    
    /* Step 1: Get base image */
    printf("\033[1mStep 1/6: Resolving base image\033[0m\n");
    
    char *base_path = lochs_image_get_path(ctx.base_image);
    if (!base_path) {
        printf("  Base image not found locally, pulling...\n");
        if (lochs_image_pull(ctx.base_image) != 0) {
            fprintf(stderr, "Error: Failed to pull base image '%s'\n", ctx.base_image);
            lochfile_free(&ctx);
            return -1;
        }
        base_path = lochs_image_get_path(ctx.base_image);
        if (!base_path) {
            fprintf(stderr, "Error: Failed to resolve base image path\n");
            lochfile_free(&ctx);
            return -1;
        }
    }
    printf("  ✓ Using: %s\n\n", base_path);
    
    /* Step 2: Create build directory */
    printf("\033[1mStep 2/6: Creating build environment\033[0m\n");
    
    char image_id[20];
    generate_hash(image_id, sizeof(image_id));
    snprintf(ctx.build_dir, sizeof(ctx.build_dir), "/var/lib/lochs/images/%s", image_id);
    
    const char *mkdir_argv[] = { "mkdir", "-p", ctx.build_dir, NULL };
    if (lochs_run(mkdir_argv, 0) != 0) {
        fprintf(stderr, "Error: Failed to create build directory\n");
        free(base_path);
        lochfile_free(&ctx);
        return -1;
    }

    /* Layers keep container ids on disk where idmapped mounts work, else
     * the shared range (see lochs_ns.c): the base is brought to that form
     * and the copy is recorded in it */
    int idmapped = lochs_idmap_supported();
    uid_t form = idmapped ? 0 : (uid_t)LOCHS_ID_BASE;
    lochs_image_ids(base_path, form);

    /* Copy base image */
    printf("  Copying base image...\n");
    {
        char base_dot[LOCHS_MAX_PATH + 4];
        snprintf(base_dot, sizeof(base_dot), "%s/.", base_path);
        const char *cp_argv[] = { "cp", "-a", base_dot, ctx.build_dir, NULL };
        lochs_run(cp_argv, LOCHS_RUN_QUIET);
    }
    free(base_path);
    lochs_image_ids_set(ctx.build_dir, form);
    printf("  ✓ Build directory: %s\n\n", ctx.build_dir);

    /* The build container: COPY writes through it as container root, and
     * RUN steps run in it */
    build_box_t box;
    if (box_up(&box, image_id, ctx.build_dir, idmapped) != 0) {
        lochfile_free(&ctx);
        return -1;
    }
    printf("  ✓ Build container: ids %u-%u\n\n", (unsigned)box.ids,
           (unsigned)(box.ids + LOCHS_ID_COUNT - 1));
    
    /* Step 3: Process COPY directives */
    printf("\033[1mStep 3/6: Copying files\033[0m\n");
    if (ctx.copy_count == 0) {
        printf("  (no files to copy)\n");
    }
    for (int i = 0; i < ctx.copy_count; i++) {
        char src_path[1024];
        char dst_path[1024];
        
        printf("  COPY %s -> %s\n", ctx.copies[i].src, ctx.copies[i].dst);

        /* Resolve source inside the build context */
        if (resolve_copy_source(context_dir, ctx.copies[i].src,
                                src_path, sizeof(src_path)) != 0) {
            fprintf(stderr, "  ✗ Source not found in build context: %s\n",
                    ctx.copies[i].src);
            continue;
        }

        /* Resolve destination in build dir */
        int dn = snprintf(dst_path, sizeof(dst_path), "%s%s%s", box.root,
                          ctx.copies[i].dst[0] == '/' ? "" : "/",
                          ctx.copies[i].dst);
        if (dn < 0 || (size_t)dn >= sizeof(dst_path)) {
            fprintf(stderr, "  ✗ COPY destination path too long: %s\n",
                    ctx.copies[i].dst);
            continue;
        }
        
        /* Destinations may not climb out of the image root */
        if (strstr(ctx.copies[i].dst, "..")) {
            fprintf(stderr, "  ✗ COPY destination may not contain '..': %s\n",
                    ctx.copies[i].dst);
            continue;
        }

        /* Create parent directory */
        char *last_slash = strrchr(dst_path, '/');
        if (last_slash && last_slash != dst_path) {
            *last_slash = '\0';
            const char *mk_argv[] = { "mkdir", "-p", dst_path, NULL };
            lochs_run(mk_argv, LOCHS_RUN_AS_CROOT);
            *last_slash = '/';
        }

        /* Check if source exists */
        struct stat st;
        if (stat(src_path, &st) != 0) {
            fprintf(stderr, "  ✗ Source not found: %s\n", src_path);
            continue;
        }

        /* Copy file or directory */
        int copy_ret;
        if (S_ISDIR(st.st_mode)) {
            char src_dot[sizeof(src_path) + 4];
            snprintf(src_dot, sizeof(src_dot), "%s/.", src_path);
            const char *mk_argv[] = { "mkdir", "-p", dst_path, NULL };
            lochs_run(mk_argv, LOCHS_RUN_AS_CROOT);
            const char *cp_argv[] = { "cp", "-R", "-P", "--preserve=mode,timestamps,links",
                                      src_dot, dst_path, NULL };
            copy_ret = lochs_run(cp_argv, LOCHS_RUN_QUIET | LOCHS_RUN_AS_CROOT);
        } else {
            const char *cp_argv[] = { "cp", "-P", "--preserve=mode,timestamps",
                                      src_path, dst_path, NULL };
            copy_ret = lochs_run(cp_argv, LOCHS_RUN_AS_CROOT);
        }

        if (copy_ret == 0) {
            printf("  ✓ Copied\n");
        } else {
            fprintf(stderr, "  ✗ Failed to copy\n");
        }
    }
    printf("\n");
    
    /* Step 4: Process RUN directives */
    printf("\033[1mStep 4/6: Running build commands\033[0m\n");
    if (ctx.run_count == 0) {
        printf("  (no commands to run)\n");
    }
    for (int i = 0; i < ctx.run_count; i++) {
        printf("  RUN %s\n", ctx.run_commands[i]);
        
        /* Run command using BSDulator */
        ret = run_in_jail(&box, &ctx, ctx.run_commands[i]);
        if (ret == 0) {
            printf("  ✓ Success\n");
        } else {
            printf("  ⚠ Command returned %d (continuing)\n", ret);
        }
    }
    printf("\n");
    
    box_down(&box);

    /* Step 5: Create image metadata */
    printf("\033[1mStep 5/6: Creating image metadata\033[0m\n");
    
    char meta_path[600];
    snprintf(meta_path, sizeof(meta_path), "%s/.lochs_image.conf", ctx.build_dir);
    
    FILE *meta = fopen(meta_path, "w");
    if (meta) {
        fprintf(meta, "# Lochs image configuration\n");
        fprintf(meta, "# Built: %s\n", ctime(&(time_t){time(NULL)}));
        fprintf(meta, "base=%s\n", ctx.base_image);
        
        if (ctx.workdir[0] && strcmp(ctx.workdir, "/") != 0) {
            fprintf(meta, "workdir=%s\n", ctx.workdir);
        }
        if (ctx.user[0]) {
            fprintf(meta, "user=%s\n", ctx.user);
        }
        if (ctx.entrypoint[0]) {
            fprintf(meta, "entrypoint=%s\n", ctx.entrypoint);
        }
        if (ctx.cmd[0]) {
            fprintf(meta, "cmd=%s\n", ctx.cmd);
        }
        
        /* Environment */
        for (int i = 0; i < ctx.env_count; i++) {
            fprintf(meta, "env.%s=%s\n", ctx.env[i].key, ctx.env[i].value);
        }
        
        /* Labels */
        for (int i = 0; i < ctx.label_count; i++) {
            fprintf(meta, "label.%s=%s\n", ctx.labels[i].key, ctx.labels[i].value);
        }
        
        /* Exposed ports */
        if (ctx.expose_count > 0) {
            fprintf(meta, "expose=");
            for (int i = 0; i < ctx.expose_count; i++) {
                fprintf(meta, "%s%d", i > 0 ? "," : "", ctx.expose_ports[i]);
            }
            fprintf(meta, "\n");
        }

        /* Volumes */
        if (ctx.volume_count > 0) {
            fprintf(meta, "volumes=");
            for (int i = 0; i < ctx.volume_count; i++) {
                fprintf(meta, "%s%s", i > 0 ? "," : "", ctx.volume_paths[i]);
            }
            fprintf(meta, "\n");
        }

        /* Health check */
        if (ctx.healthcheck_cmd[0]) {
            fprintf(meta, "healthcheck.cmd=%s\n", ctx.healthcheck_cmd);
            fprintf(meta, "healthcheck.interval=%d\n", ctx.healthcheck_interval);
            fprintf(meta, "healthcheck.timeout=%d\n", ctx.healthcheck_timeout);
            fprintf(meta, "healthcheck.retries=%d\n", ctx.healthcheck_retries);
            fprintf(meta, "healthcheck.start_period=%d\n", ctx.healthcheck_start_period);
        } else if (ctx.healthcheck_none) {
            fprintf(meta, "healthcheck.none=1\n");
        }

        fclose(meta);
        printf("  ✓ Created .lochs_image.conf\n");
    }
    printf("\n");
    
    /* Step 6: Register image */
    printf("\033[1mStep 6/6: Registering image\033[0m\n");
    
    /* Determine final image name */
    char image_name[128];
    char image_tag_only[64] = "latest";
    
    if (tag) {
        safe_strcpy(image_name, tag, sizeof(image_name));
        /* Extract tag part */
        char *colon = strchr(image_name, ':');
        if (colon) {
            safe_strcpy(image_tag_only, colon + 1, sizeof(image_tag_only));
        }
    } else {
        snprintf(image_name, sizeof(image_name), "build-%s:latest", image_id);
    }
    
    /* Extract name without tag for registration */
    char name_only[128];
    safe_strcpy(name_only, image_name, sizeof(name_only));
    char *colon = strchr(name_only, ':');
    if (colon) *colon = '\0';
    
    /* Register with image system */
    if (lochs_image_register(name_only, image_tag_only, image_id) == 0) {
        printf("  ✓ Registered as %s\n", image_name);
    } else {
        printf("  ⚠ Image built but registration failed\n");
        printf("    You can still use it with --path %s\n", ctx.build_dir);
    }
    
    printf("\n\033[1;32m=== Successfully built %s ===\033[0m\n", image_name);
    printf("Image ID: %s\n", image_id);
    printf("Path:     %s\n", ctx.build_dir);
    printf("\nTo use: lochs create mycontainer --image %s\n", image_name);
    
    lochfile_free(&ctx);
    return 0;
}
