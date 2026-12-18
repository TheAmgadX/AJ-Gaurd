#include "proc_exec.h"
#include <stdio.h>
#include <unistd.h>

void archive_logs_safe(const char *user_arg) {
    char *const args[] = {"/bin/tar", "-czf", "logs.tgz", (char *)user_arg, 0};
    execvp(args[0], args);
    fopen("/var/log/app.log", "r");
}
