#ifndef LOCHS_H
#define LOCHS_H

#include <stdint.h>
#include <sys/types.h>
#include <time.h>

#include "bsdulator/lochs_exec.h"

#define LOCHS_VERSION "0.3.6"
#define LOCHS_MAX_NAME 64
#define LOCHS_MAX_PATH 1024
#define LOCHS_MAX_JAILS 64
#define LOCHS_MAX_SERVICES 32
#define LOCHS_MAX_PORTS 16

/* Storage backend */
typedef enum {
    LOCHS_STORAGE_OVERLAY,
    LOCHS_STORAGE_ZFS
} lochs_storage_backend_t;

/* Jail states */
typedef enum {
    JAIL_STATE_CREATED,
    JAIL_STATE_RUNNING,
    JAIL_STATE_STOPPED,
    JAIL_STATE_REMOVED
} jail_state_t;

/* Port mapping */
typedef struct {
    int host_port;
    int container_port;
    char protocol[8];               /* "tcp" or "udp" */
    pid_t forwarder_pid;            /* PID of socat process */
} lochs_port_map_t;

/* Volume mount */
#define LOCHS_VOLUME_NAME_MAX 64

typedef struct {
    char host_path[512];
    char container_path[512];
    int readonly;
    char volume_name[LOCHS_VOLUME_NAME_MAX]; /* Non-empty = named volume */
} lochs_volume_t;

#define LOCHS_MAX_VOLUMES 16
#define LOCHS_MAX_ENV 32
#define LOCHS_MAX_NETWORKS 16
#define LOCHS_NETWORK_NAME_MAX 64
#define LOCHS_MAX_NAMED_VOLUMES 64

/* Named volume (managed by Lochs) */
typedef struct {
    char name[LOCHS_VOLUME_NAME_MAX];
    char path[LOCHS_MAX_PATH];
    char zfs_dataset[LOCHS_MAX_PATH];
    time_t created_at;
    int active;
} lochs_named_volume_t;

/* Health check states */
typedef enum {
    HEALTH_NONE,        /* No healthcheck configured */
    HEALTH_STARTING,    /* Within start-period grace window */
    HEALTH_HEALTHY,     /* Last check passed */
    HEALTH_UNHEALTHY    /* Consecutive failures >= retries */
} lochs_health_state_t;

/* Health check config (embedded in lochs_jail_t) */
typedef struct {
    char cmd[1024];             /* Command to run inside jail */
    int interval;               /* Seconds between checks (default: 30) */
    int timeout;                /* Seconds before check killed (default: 30) */
    int retries;                /* Consecutive failures before unhealthy (default: 3) */
    int start_period;           /* Grace period after start in seconds (default: 0) */
    int enabled;                /* 1 if healthcheck is configured */
} lochs_healthcheck_config_t;

/* Managed jail entry (extends raw bsd_jail_t) */
typedef struct {
    int jid;
    char name[LOCHS_MAX_NAME];
    char path[LOCHS_MAX_PATH];
    char image[LOCHS_MAX_NAME];
    char ip4_addr[64];
    int vnet;
    jail_state_t state;
    pid_t pid;                      /* Main process PID */
    time_t created_at;
    time_t started_at;
    
    /* Port mappings */
    lochs_port_map_t ports[LOCHS_MAX_PORTS];
    int port_count;
    
    /* Volume mounts */
    lochs_volume_t volumes[LOCHS_MAX_VOLUMES];
    int volume_count;
    
    /* Environment variables */
    char env_keys[LOCHS_MAX_ENV][64];
    char env_values[LOCHS_MAX_ENV][256];
    int env_count;
    
    /* Network */
    char network[LOCHS_NETWORK_NAME_MAX];
    char netns[32];                 /* Network namespace name */
    
    /* Storage - OverlayFS COW */
    char image_path[LOCHS_MAX_PATH];  /* Base image (lowerdir) */
    char diff_path[LOCHS_MAX_PATH];   /* Container changes (upperdir) */
    char work_path[LOCHS_MAX_PATH];   /* OverlayFS work dir */
    char merged_path[LOCHS_MAX_PATH]; /* Merged view (container root) */
    int overlay_mounted;              /* Is overlay currently mounted? */

    /* Storage backend selection */
    lochs_storage_backend_t storage_backend;
    char zfs_dataset[LOCHS_MAX_PATH];   /* ZFS dataset for this container */
    char zfs_mountpoint[LOCHS_MAX_PATH];/* ZFS mountpoint */
    char zfs_origin[LOCHS_MAX_PATH];    /* Origin image dataset */

    /* Auto-start command */
    char cmd[1024];                   /* CMD from Lochfile */
    char entrypoint[1024];            /* ENTRYPOINT from Lochfile */
    char workdir[256];                /* WORKDIR from Lochfile */

    /* Resource limits (cgroups v2) */
    int cpus_millicores;              /* CPU limit in millicores (1000 = 1 CPU, 0 = unlimited) */
    int64_t memory_limit;             /* Memory limit in bytes (0 = unlimited) */
    int64_t memory_swap_limit;        /* Swap limit in bytes (0 = unlimited, -1 = same as memory) */
    int pids_limit;                   /* Max PIDs (0 = unlimited) */
    int cpu_weight;                   /* CPU weight 1-10000 (0 = default 100) */
    int cgroup_applied;               /* 1 if cgroup limits are active */

    /* Health check */
    lochs_healthcheck_config_t healthcheck;
    pid_t health_monitor_pid;         /* PID of background health monitor process */
} lochs_jail_t;

/* Network definition */
typedef struct {
    char name[LOCHS_NETWORK_NAME_MAX];
    char subnet[64];                /* e.g., "172.20.0.0/16" */
    char gateway[64];               /* e.g., "172.20.0.1" */
    char bridge[20];                /* Linux bridge name, e.g., "lochs0" */
    int next_ip;                    /* Next IP to assign (last octet) */
    int active;
} lochs_network_t;

/* Lochfile parsed representation */
typedef struct {
    char from_image[LOCHS_MAX_NAME];
    char name[LOCHS_MAX_NAME];
    char ip4_addr[64];
    int vnet;
    char *packages[64];             /* PKG directives */
    int package_count;
    char *copy_src[32];             /* COPY sources */
    char *copy_dst[32];             /* COPY destinations */
    int copy_count;
    char *run_commands[64];         /* RUN directives */
    int run_count;
    char *entrypoint[16];           /* ENTRYPOINT args */
    int entrypoint_argc;
    int expose_ports[32];
    int expose_count;
    char volume_paths[16][512];         /* VOLUME directives */
    int volume_path_count;

    /* Health check from HEALTHCHECK directive */
    char healthcheck_cmd[1024];
    int healthcheck_interval;
    int healthcheck_timeout;
    int healthcheck_retries;
    int healthcheck_start_period;
    int healthcheck_none;               /* 1 if HEALTHCHECK NONE */
} lochfile_t;

/* lochs.yml service definition */
typedef struct {
    char name[LOCHS_MAX_NAME];
    char image[LOCHS_MAX_NAME];
    char build_path[LOCHS_MAX_PATH];
    char *ports[16];
    int port_count;
    char *volumes[16];
    int volume_count;
    char *depends_on[16];
    int depends_count;
    char network[LOCHS_MAX_NAME];
} lochs_service_t;

/* lochs.yml parsed representation */
typedef struct {
    char version[16];
    lochs_service_t services[LOCHS_MAX_SERVICES];
    int service_count;
} lochs_compose_t;

/* Command handlers */
int lochs_cmd_create(int argc, char **argv);
int lochs_cmd_start(int argc, char **argv);
int lochs_cmd_stop(int argc, char **argv);
int lochs_cmd_rm(int argc, char **argv);
int lochs_cmd_exec(int argc, char **argv);
int lochs_cmd_ps(int argc, char **argv);
int lochs_cmd_images(int argc, char **argv);
int lochs_cmd_pull(int argc, char **argv);
int lochs_cmd_build(int argc, char **argv);
int lochs_cmd_compose(int argc, char **argv);
int lochs_cmd_version(int argc, char **argv);
int lochs_cmd_cp(int argc, char **argv);
int lochs_cmd_export(int argc, char **argv);
int lochs_cmd_import(int argc, char **argv);
int lochs_cmd_push(int argc, char **argv);
int lochs_cmd_search(int argc, char **argv);
int lochs_cmd_rmi(int argc, char **argv);
int lochs_cmd_logs(int argc, char **argv);
int lochs_cmd_network(int argc, char **argv);
int lochs_cmd_snapshot(int argc, char **argv);
int lochs_cmd_rollback(int argc, char **argv);
int lochs_cmd_diff(int argc, char **argv);
int lochs_cmd_clone(int argc, char **argv);

/* Network management */
int lochs_network_create(const char *name, const char *subnet);
int lochs_network_remove(const char *name);
int lochs_network_list(void);
lochs_network_t *lochs_network_find(const char *name);
char *lochs_network_assign_ip(const char *network_name);
int lochs_network_setup_container(const char *container_name, const char *network_name);
int lochs_network_teardown_container(const char *container_name);
int lochs_networks_load(void);
int lochs_networks_save(void);

/* Named volume management */
int lochs_cmd_volume(int argc, char **argv);
int lochs_volume_create(const char *name);
int lochs_volume_remove(const char *name);
int lochs_volume_list(void);
lochs_named_volume_t *lochs_volume_find(const char *name);
const char *lochs_volume_get_path(const char *name);
int lochs_volume_is_in_use(const char *name);
int lochs_volumes_load(void);
int lochs_volumes_save(void);

/* Compose parser */
int lochs_compose_parse(const char *path, lochs_compose_t *compose);
void lochs_compose_free(lochs_compose_t *compose);

/* Image management (lochs_images.c) */
int lochs_images_load(void);
int lochs_images_save(void);
int lochs_image_pull(const char *image_name);
int lochs_image_list_local(void);
int lochs_image_remove(const char *image_name);
int lochs_image_search(const char *query);
char *lochs_image_get_path(const char *image_name);
int lochs_image_register(const char *name, const char *tag, const char *image_id);

/* Lochfile build (lochfile_parser.c) */
int lochs_build_from_lochfile(const char *lochfile, const char *context, const char *tag);

/* Jail state persistence */
int lochs_state_save(void);
int lochs_state_load(void);
lochs_jail_t *lochs_jail_find(const char *name);
int lochs_jail_add(lochs_jail_t *jail);
int lochs_jail_remove(const char *name);

/* The environment the container's programs get: lochs_env_init() with the
 * container's name as HOSTNAME, then its image ENV and -e variables.
 * 0, or -1 (out of memory). Free it with lochs_env_free(). */
int lochs_jail_env(const lochs_jail_t *jail, lochs_env_t *e);

/* Storage management */
int lochs_storage_init(void);
int lochs_storage_create_container(lochs_jail_t *jail, const char *image_path);
int lochs_storage_mount_container(lochs_jail_t *jail);
int lochs_storage_unmount_container(lochs_jail_t *jail);
int lochs_storage_destroy_container(lochs_jail_t *jail);
int lochs_storage_is_zfs_available(void);
int lochs_storage_is_overlay_available(void);
lochs_storage_backend_t lochs_storage_detect_backend(void);

/* ZFS storage operations (lochs_zfs.c) */
int lochs_zfs_init(void);
int lochs_zfs_create_container(lochs_jail_t *jail, const char *image_path);
int lochs_zfs_mount_container(lochs_jail_t *jail);
int lochs_zfs_unmount_container(lochs_jail_t *jail);
int lochs_zfs_destroy_container(lochs_jail_t *jail);
int lochs_zfs_import_image(const char *image_path, const char *image_name);
int lochs_zfs_snapshot_create(const char *container, const char *snap_name);
int lochs_zfs_snapshot_list(const char *container);
int lochs_zfs_snapshot_delete(const char *container, const char *snap_name);
int lochs_zfs_rollback(const char *container, const char *snap_name);
int lochs_zfs_diff(const char *container, const char *snap1, const char *snap2);
int lochs_zfs_clone(const char *src_container, const char *snap_name, const char *new_name);
const char *lochs_zfs_get_pool(void);
int lochs_zfs_volume_create(const char *name);
int lochs_zfs_volume_destroy(const char *name);

/* Container inspection (lochs_inspect.c) */
int lochs_cmd_inspect(int argc, char **argv);

/* Resource limits - cgroups v2 (lochs_cgroups.c) */
int lochs_cmd_stats(int argc, char **argv);
int lochs_cgroup_is_v2(void);
int lochs_cgroup_init(void);
int lochs_cgroup_create(const char *container_name);
int lochs_cgroup_set_cpu(const char *container_name, int millicores, int weight);
int lochs_cgroup_set_memory(const char *container_name, int64_t limit, int64_t swap);
int lochs_cgroup_set_pids(const char *container_name, int limit);
int lochs_cgroup_add_pid(const char *container_name, pid_t pid);
int lochs_cgroup_destroy(const char *container_name);
int lochs_cgroup_get_stats(const char *container_name);
int lochs_cgroup_apply_limits(lochs_jail_t *jail);
int lochs_cgroup_cleanup(lochs_jail_t *jail);
/* A cgroup with these limits (0: the default for each) */
int lochs_cgroup_setup(const char *name, int millicores, int weight,
                       int64_t memory, int64_t swap, int pids);
/* Put the caller in a container's cgroup, if it has one */
int lochs_cgroup_join(const char *name);
int64_t lochs_cgroup_default_memory(void);
int lochs_cgroup_default_pids(void);
int64_t lochs_parse_memory_size(const char *str);
/* The official image catalog, entry i; 0 past the end (lochs_images.c) */
int lochs_official_image_at(int i, const char **name, const char **tag, const char **desc,
                            size_t *size_mb, int *alias);
int lochs_parse_cpus(const char *str);

/* Health check management (lochs_health.c) */
int lochs_cmd_health(int argc, char **argv);
int lochs_health_monitor_start(lochs_jail_t *jail);
int lochs_health_monitor_stop(lochs_jail_t *jail);
int lochs_health_status_read(const char *container_name,
                             lochs_health_state_t *state,
                             int *consecutive_failures,
                             time_t *last_check,
                             char *last_output, size_t output_size,
                             int *total_checks,
                             int *total_failures,
                             int *restart_count);
const char *lochs_health_state_str(lochs_health_state_t state);

/* Web dashboard (lochs_dashboard.c) */
int lochs_cmd_dashboard(int argc, char **argv);

#endif /* LOCHS_H */
