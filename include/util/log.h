#ifndef LOG_H
#define LOG_H

#include <stdarg.h>
#include <stdio.h>

enum log_level { L_DEBUG = 0, L_INFO, L_WARN, L_ERROR };

void log_set_level(enum log_level l);
void log_set_json(int on);            /* suppress prose when emitting JSON */
void log_msg(enum log_level l, const char *fmt, ...);

#define log_debug(...) log_msg(L_DEBUG, __VA_ARGS__)
#define log_info(...)  log_msg(L_INFO,  __VA_ARGS__)
#define log_warn(...)  log_msg(L_WARN,  __VA_ARGS__)
#define log_error(...) log_msg(L_ERROR, __VA_ARGS__)

static inline int log_fail(const char *why, int code) { log_error("%s", why); return code; }

#endif
