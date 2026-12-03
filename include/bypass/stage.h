#ifndef STAGE_H
#define STAGE_H

#include <stddef.h>

int stage_upload_script(const char *local_dir);
int stage_interpret_output(const char *line);

#endif
