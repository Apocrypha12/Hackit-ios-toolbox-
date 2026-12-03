#ifndef LOGFILE_H
#define LOGFILE_H

/* Append-only session log. Forensics output needs a record of what was done
 * and when, independent of terminal scrollback. */
int  logfile_open(const char *dir, const char *udid);
void logfile_write(const char *fmt, ...);
void logfile_close(void);

#endif
