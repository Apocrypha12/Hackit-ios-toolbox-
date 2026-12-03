#include "tools/shim.h"
#include "util/config.h"
#include "util/exitcodes.h"
#include "util/log.h"
#include "util/logfile.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

int shim_resolve(struct shim *s, const char *config_key)
{
    if (!s || !s->name) return EX_USAGE;

    if (config_key) {
        const char *cfg = config_get(config_key);
        if (cfg && cfg[0] && access(cfg, X_OK) == 0) {
            s->path = cfg;
            return EX_OK;
        }
    }

    const char *path_env = getenv("PATH");
    if (!path_env) {
        log_error("shim_resolve: PATH unset for %s", s->name);
        return EX_DEVICE;
    }

    char *copy = strdup(path_env);
    if (!copy) return EX_INTERNAL;

    char *saveptr = NULL;
    for (char *dir = strtok_r(copy, ":", &saveptr); dir;
         dir = strtok_r(NULL, ":", &saveptr)) {
        char cand[1024];
        snprintf(cand, sizeof(cand), "%s/%s", dir, s->name);
        if (access(cand, X_OK) == 0) {
            s->path = strdup(cand);
            free(copy);
            return s->path ? EX_OK : EX_INTERNAL;
        }
    }

    free(copy);
    log_error("shim_resolve: %s not found in config or PATH", s->name);
    return EX_DEVICE;
}

int shim_run(const struct shim *s, char *const argv[],
             int (*map_exit)(int), int json)
{
    if (!s || !s->name || !s->path || !argv) return EX_USAGE;

    const char *ver = s->version ? s->version : "?";
    logfile_write("tool=%s version=%s path=%s", s->name, ver, s->path);

    int pfd[2];
    if (pipe(pfd) != 0) return EX_INTERNAL;

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return EX_INTERNAL;
    }

    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        dup2(pfd[1], STDERR_FILENO);
        close(pfd[1]);
        execv(s->path, argv);
        _exit(127);
    }

    close(pfd[1]);
    FILE *fp = fdopen(pfd[0], "r");
    if (fp) {
        char line[1024];
        while (fgets(line, sizeof(line), fp)) {
            size_t len = strlen(line);
            if (len > 0 && line[len - 1] == '\n') line[len - 1] = '\0';
            if (!json)
                fprintf(stderr, "[%s %s %s] %s\n", s->name, ver, s->path, line);
            logfile_write("[%s %s %s] %s", s->name, ver, s->path, line);
        }
        fclose(fp);
    } else {
        close(pfd[0]);
    }

    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return EX_INTERNAL;
    int raw = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
    if (map_exit) return map_exit(raw);
    return raw == 0 ? EX_OK : EX_INTERNAL;
}
