#ifndef CLI_H
#define CLI_H

#include <stdbool.h>
#include <libplist/libplist.h>

#ifndef TR4MPASS_VERSION
#define TR4MPASS_VERSION "0.3.0"
#endif

struct cli {
    bool json;
    bool reveal;
    bool dry_run;
    bool verbose;
    bool yes;
    bool help;
    int  rest_argc;
    char **rest_argv;      /* advanced past the subcommand by main() */
};

int  cli_parse(int argc, char **argv, struct cli *c);
void cli_usage(const char *tool, const char *synopsis);
void cli_begin(const char *tool);
void cli_field(const char *k, const char *fmt, ...);
void cli_plist(const char *k, plist_t v);
void cli_end(int rc);

#endif
