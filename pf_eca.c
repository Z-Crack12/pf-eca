/*
 * ============================================================
 *  PF-ECA  —  Process Forensics & Execution Chain Analyzer
 *  Single-file implementation in C (Linux)
 *
 *  Build:  gcc -Wall -O2 -o pf-eca pf_eca.c
 *  Run:    sudo ./pf-eca              (monitor mode)
 *          ./pf-eca --pid 1337        (query lineage)
 * ============================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <signal.h>
#include <time.h>
#include <ctype.h>
#include <sys/types.h>

/* ============================================================
 *  CONSTANTS
 * ============================================================ */
#define MAX_NAME      256
#define MAX_CMDLINE   512
#define MAX_EXE       512
#define HASH_SIZE     4096   /* must be power of 2 */
#define MAX_PIDS      65536
#define POLL_INTERVAL 1      /* seconds between scans */
#define MAX_ANCESTORS 8
#define MAX_LINEAGE   64
#define LOG_FILE      "events.json"

/* ============================================================
 *  DATA STRUCTURES
 * ============================================================ */

/* Raw info read from /proc */
typedef struct {
    pid_t  pid;
    pid_t  ppid;
    char   name[MAX_NAME];
    char   cmdline[MAX_CMDLINE];
    char   exe[MAX_EXE];
    time_t seen_at;
} ProcessInfo;

/* Tree node — doubly linked via parent/child/sibling */
typedef struct ProcessNode {
    ProcessInfo         info;
    struct ProcessNode *parent;
    struct ProcessNode *first_child;
    struct ProcessNode *next_sibling;
    struct ProcessNode *hash_next;   /* hash-table collision chain */
} ProcessNode;

/* Hash-table based process tree */
typedef struct {
    ProcessNode *table[HASH_SIZE];
    int          count;
} ProcessTree;

/* Alert produced by the analyzer */
typedef enum {
    RISK_NONE = 0,
    RISK_LOW,
    RISK_MEDIUM,
    RISK_HIGH,
    RISK_CRITICAL
} RiskLevel;

typedef struct {
    RiskLevel level;
    char      reason[256];
    pid_t     pid;
} Alert;

/* ============================================================
 *  GLOBALS
 * ============================================================ */
static volatile int  g_running = 1;
static FILE         *g_logfile  = NULL;

static const char *RISK_LABEL[] = {
    "NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"
};

/* ============================================================
 *  SIGNAL HANDLER
 * ============================================================ */
static void on_signal(int s) { (void)s; g_running = 0; }

/* ============================================================
 *  /proc READER
 * ============================================================ */

static int read_status(pid_t pid, ProcessInfo *p) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;

    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if      (strncmp(line, "Name:", 5) == 0)
            sscanf(line + 5, " %255s", p->name);
        else if (strncmp(line, "PPid:", 5) == 0)
            sscanf(line + 5, " %d",    &p->ppid);
    }
    fclose(f);
    return 0;
}

static void read_cmdline(pid_t pid, ProcessInfo *p) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
    FILE *f = fopen(path, "r");
    if (!f) return;
    int len = (int)fread(p->cmdline, 1, MAX_CMDLINE - 1, f);
    fclose(f);
    /* null-separated args → space-separated */
    for (int i = 0; i < len - 1; i++)
        if (p->cmdline[i] == '\0') p->cmdline[i] = ' ';
    p->cmdline[len] = '\0';
}

static void read_exe(pid_t pid, ProcessInfo *p) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/exe", pid);
    ssize_t n = readlink(path, p->exe, MAX_EXE - 1);
    if (n > 0) p->exe[n] = '\0';
}

static int read_process_info(pid_t pid, ProcessInfo *out) {
    memset(out, 0, sizeof(*out));
    out->pid     = pid;
    out->seen_at = time(NULL);
    if (read_status(pid, out) != 0) return -1;
    read_cmdline(pid, out);
    read_exe(pid, out);
    return 0;
}

static int scan_all_pids(pid_t *pids, int max_count) {
    DIR *d = opendir("/proc");
    if (!d) return 0;
    int count = 0;
    struct dirent *entry;
    while ((entry = readdir(d)) && count < max_count)
        if (isdigit((unsigned char)entry->d_name[0]))
            pids[count++] = (pid_t)atoi(entry->d_name);
    closedir(d);
    return count;
}

/* ============================================================
 *  PROCESS TREE
 * ============================================================ */

static int hash_pid(pid_t pid) { return (int)((unsigned)pid & (HASH_SIZE - 1)); }

static void tree_init(ProcessTree *t) { memset(t, 0, sizeof(*t)); }

static ProcessNode *tree_insert(ProcessTree *t, ProcessInfo *info) {
    ProcessNode *n = calloc(1, sizeof(*n));
    if (!n) return NULL;
    n->info = *info;
    int h = hash_pid(info->pid);
    n->hash_next  = t->table[h];
    t->table[h]   = n;
    t->count++;
    return n;
}

static ProcessNode *tree_lookup(ProcessTree *t, pid_t pid) {
    ProcessNode *n = t->table[hash_pid(pid)];
    while (n) {
        if (n->info.pid == pid) return n;
        n = n->hash_next;
    }
    return NULL;
}

/* Wire parent pointers and first_child/next_sibling links */
static void tree_link_parents(ProcessTree *t) {
    /* Reset existing links first */
    for (int i = 0; i < HASH_SIZE; i++)
        for (ProcessNode *n = t->table[i]; n; n = n->hash_next)
            n->parent = n->first_child = n->next_sibling = NULL;

    for (int i = 0; i < HASH_SIZE; i++) {
        for (ProcessNode *n = t->table[i]; n; n = n->hash_next) {
            ProcessNode *par = tree_lookup(t, n->info.ppid);
            if (par && par != n) {
                n->parent          = par;
                n->next_sibling    = par->first_child;
                par->first_child   = n;
            }
        }
    }
}

/* Print ASCII tree recursively */
static void tree_print(ProcessNode *node, int depth) {
    for (int i = 0; i < depth; i++) printf("  ");
    printf("+-[%d] %s  %s\n",
           node->info.pid,
           node->info.name,
           node->info.cmdline[0] ? node->info.cmdline : "(no cmdline)");
    for (ProcessNode *c = node->first_child; c; c = c->next_sibling)
        tree_print(c, depth + 1);
}

/* Walk up tree collecting ancestor PIDs (index 0 = immediate parent) */
static void tree_get_lineage(ProcessTree *t, pid_t pid,
                              pid_t *out, int *out_len, int max) {
    *out_len = 0;
    ProcessNode *n = tree_lookup(t, pid);
    while (n && *out_len < max) {
        out[(*out_len)++] = n->info.pid;
        n = n->parent;
    }
}

/* ============================================================
 *  JSON LOGGER
 * ============================================================ */

typedef enum { EVT_SPAWN, EVT_EXIT } EventType;

static int logger_init(const char *filepath) {
    g_logfile = fopen(filepath, "a");
    return g_logfile ? 0 : -1;
}

static void logger_write(EventType type, ProcessInfo *info) {
    if (!g_logfile) return;

    char ts[32];
    struct tm *tm_info = localtime(&info->seen_at);
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S", tm_info);

    /* Escape quotes in cmdline */
    char safe_cmd[MAX_CMDLINE * 2];
    int  j = 0;
    for (int i = 0; info->cmdline[i] && j < (int)sizeof(safe_cmd) - 2; i++) {
        if (info->cmdline[i] == '"') safe_cmd[j++] = '\\';
        safe_cmd[j++] = info->cmdline[i];
    }
    safe_cmd[j] = '\0';

    fprintf(g_logfile,
        "{\"event\":\"%s\",\"ts\":\"%s\","
        "\"pid\":%d,\"ppid\":%d,"
        "\"name\":\"%s\",\"cmdline\":\"%s\","
        "\"exe\":\"%s\"}\n",
        type == EVT_SPAWN ? "SPAWN" : "EXIT",
        ts,
        info->pid, info->ppid,
        info->name, safe_cmd,
        info->exe);

    fflush(g_logfile);
}

static void logger_close(void) {
    if (g_logfile) { fclose(g_logfile); g_logfile = NULL; }
}

/* ============================================================
 *  ANOMALY DETECTION ENGINE
 * ============================================================ */

static int exe_is(const char *exe, const char *name) {
    const char *p    = strrchr(exe, '/');
    const char *base = p ? p + 1 : exe;
    return strcmp(base, name) == 0;
}

static void get_ancestor_names(ProcessNode *node,
                                char names[][64], int *count, int max) {
    *count = 0;
    ProcessNode *n = node->parent;
    while (n && *count < max) {
        const char *p    = strrchr(n->info.exe, '/');
        const char *base = p ? p + 1 : n->info.exe;
        strncpy(names[(*count)++], base, 63);
        n = n->parent;
    }
}

static RiskLevel analyze_spawn(ProcessTree *t, ProcessNode *node, Alert *alert) {
    (void)t;  /* reserved for future cross-node checks */

    alert->level = RISK_NONE;
    alert->pid   = node->info.pid;

    const char *exe = node->info.exe;
    const char *cmd = node->info.cmdline;

    /* --- Rule 1: orphan process (ppid=1, not a known system service) --- */
    if (node->info.ppid == 1 &&
        !exe_is(exe, "systemd") &&
        !exe_is(exe, "init")    &&
        !exe_is(exe, "cron")    &&
        !exe_is(exe, "sshd")    &&
        !exe_is(exe, "dbus-daemon")) {
        alert->level = RISK_MEDIUM;
        snprintf(alert->reason, sizeof(alert->reason),
                 "Orphan process: %s (pid=%d) has ppid=1 but is not a known system service",
                 node->info.name, node->info.pid);
        return alert->level;
    }

    /* --- Gather ancestor exe basenames --- */
    char ancestors[MAX_ANCESTORS][64];
    int  anc_count;
    get_ancestor_names(node, ancestors, &anc_count, MAX_ANCESTORS);

    int parent_is_browser = 0;
    int parent_is_shell   = 0;
    for (int i = 0; i < anc_count; i++) {
        if (strstr(ancestors[i], "firefox") ||
            strstr(ancestors[i], "chrome")  ||
            strstr(ancestors[i], "chromium") ||
            strstr(ancestors[i], "libreoffice"))
            parent_is_browser = 1;
        if (!strcmp(ancestors[i], "bash") ||
            !strcmp(ancestors[i], "sh")   ||
            !strcmp(ancestors[i], "zsh")  ||
            !strcmp(ancestors[i], "dash"))
            parent_is_shell = 1;
    }

    /* --- Rule 2: browser/office spawned a shell --- */
    if (parent_is_browser &&
        (exe_is(exe, "bash") || exe_is(exe, "sh") ||
         exe_is(exe, "zsh")  || exe_is(exe, "dash"))) {
        alert->level = RISK_HIGH;
        snprintf(alert->reason, sizeof(alert->reason),
                 "Browser/office app spawned shell: %s -> %s (pid=%d). Possible exploit.",
                 anc_count > 0 ? ancestors[0] : "unknown",
                 node->info.name, node->info.pid);
        return alert->level;
    }

    /* --- Rule 3: shell -> curl/wget (download-and-execute chain) --- */
    if (parent_is_shell &&
        (exe_is(exe, "curl") || exe_is(exe, "wget"))) {
        alert->level = RISK_HIGH;
        snprintf(alert->reason, sizeof(alert->reason),
                 "Download-in-shell chain: bash -> %s (pid=%d). Possible C2 download.",
                 node->info.name, node->info.pid);
        return alert->level;
    }

    /* --- Rule 4: encoded/inline execution in cmdline --- */
    if (strstr(cmd, "base64")    ||
        strstr(cmd, "python -c") ||
        strstr(cmd, "perl -e")   ||
        strstr(cmd, "ruby -e")   ||
        strstr(cmd, "exec(")     ||
        strstr(cmd, "eval(")) {
        alert->level = RISK_CRITICAL;
        snprintf(alert->reason, sizeof(alert->reason),
                 "Encoded/inline execution in cmdline of pid=%d: %.100s",
                 node->info.pid, cmd);
        return alert->level;
    }

    /* --- Rule 5: python/perl/ruby spawned by a shell (scripting LOLbin) --- */
    if (parent_is_shell &&
        (exe_is(exe, "python")  || exe_is(exe, "python3") ||
         exe_is(exe, "perl")    || exe_is(exe, "ruby")    ||
         exe_is(exe, "node"))) {
        alert->level = RISK_LOW;
        snprintf(alert->reason, sizeof(alert->reason),
                 "Shell spawned interpreter %s (pid=%d) — monitor further.",
                 node->info.name, node->info.pid);
        return alert->level;
    }

    return RISK_NONE;
}

/* ============================================================
 *  QUERY MODE  (./pf-eca --pid <pid>)
 * ============================================================ */

static void query_lineage(pid_t target) {
    ProcessTree t;
    tree_init(&t);

    pid_t pids[MAX_PIDS];
    int   n = scan_all_pids(pids, MAX_PIDS);
    for (int i = 0; i < n; i++) {
        ProcessInfo info;
        if (read_process_info(pids[i], &info) == 0)
            tree_insert(&t, &info);
    }
    tree_link_parents(&t);

    ProcessNode *target_node = tree_lookup(&t, target);
    if (!target_node) {
        printf("PID %d not found in /proc (may have exited).\n", target);
        return;
    }

    pid_t chain[MAX_LINEAGE];
    int   chain_len;
    tree_get_lineage(&t, target, chain, &chain_len, MAX_LINEAGE);

    printf("\nLineage for PID %d (%s):\n", target, target_node->info.name);
    printf("------------------------------------------------\n");
    for (int i = chain_len - 1; i >= 0; i--) {
        ProcessNode *nd = tree_lookup(&t, chain[i]);
        int depth = chain_len - 1 - i;
        for (int d = 0; d < depth; d++) printf("  ");
        if (depth > 0) printf("+-");
        printf("[%d] %s  (%s)\n",
               chain[i],
               nd ? nd->info.name    : "?",
               nd ? nd->info.cmdline : "?");
    }
    printf("------------------------------------------------\n\n");
}

/* ============================================================
 *  MONITOR MODE  (./pf-eca)
 * ============================================================ */

static void run_monitor(void) {
    signal(SIGINT,  on_signal);
    signal(SIGTERM, on_signal);

    if (logger_init(LOG_FILE) != 0) {
        perror("Cannot open " LOG_FILE);
        exit(1);
    }

    ProcessTree tree;
    tree_init(&tree);

    /* Seed with processes already running — don't alert on them */
    pid_t initial[MAX_PIDS];
    int   initial_count = scan_all_pids(initial, MAX_PIDS);
    for (int i = 0; i < initial_count; i++) {
        ProcessInfo info;
        if (read_process_info(initial[i], &info) == 0)
            tree_insert(&tree, &info);
    }
    tree_link_parents(&tree);

    printf("[PF-ECA] Monitoring started. Log -> %s\n", LOG_FILE);
    printf("[PF-ECA] Press Ctrl+C to stop.\n\n");

    while (g_running) {
        sleep(POLL_INTERVAL);

        pid_t current[MAX_PIDS];
        int   current_count = scan_all_pids(current, MAX_PIDS);

        /* Detect new PIDs */
        for (int i = 0; i < current_count; i++) {
            if (tree_lookup(&tree, current[i])) continue;  /* already known */

            ProcessInfo info;
            if (read_process_info(current[i], &info) != 0) continue;

            ProcessNode *node = tree_insert(&tree, &info);
            if (!node) continue;
            tree_link_parents(&tree);
            logger_write(EVT_SPAWN, &info);

            printf("[SPAWN] pid=%-6d ppid=%-6d name=%-20s  %s\n",
                   info.pid, info.ppid, info.name,
                   info.cmdline[0] ? info.cmdline : info.exe);

            /* Run security rules */
            Alert alert;
            RiskLevel risk = analyze_spawn(&tree, node, &alert);
            if (risk > RISK_NONE) {
                printf("  *** ALERT [%s] %s\n\n",
                       RISK_LABEL[risk], alert.reason);
            }
        }
    }

    printf("\n[PF-ECA] Stopped. Events saved to %s\n", LOG_FILE);
    logger_close();
}

/* ============================================================
 *  ENTRY POINT
 * ============================================================ */

int main(int argc, char *argv[]) {
    if (argc == 3 && strcmp(argv[1], "--pid") == 0) {
        query_lineage((pid_t)atoi(argv[2]));
        return 0;
    }

    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        printf("Usage:\n");
        printf("  sudo ./pf-eca              Monitor all process spawns\n");
        printf("  ./pf-eca --pid <pid>       Print full lineage of a PID\n");
        return 0;
    }

    run_monitor();
    return 0;
}
