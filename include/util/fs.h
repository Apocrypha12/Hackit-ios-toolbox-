#ifndef FS_H
#define FS_H

#include <stddef.h>

const char *certs_dir(void);
int  read_file(const char *path, char **out);
int  mkdir_p(const char *path, int mode);
int  copy_file(const char *src, const char *dst);

#endif
