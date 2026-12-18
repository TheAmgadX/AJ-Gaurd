#include "proc_exec.h"
#include <stdio.h>
#include <stdlib.h>

void archive_logs(char *user_arg) {
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "tar -czf logs.tgz %s", user_arg);
    system(cmd); // expect: CWE-78
    fopen(user_arg, "r"); // expect: CWE-22
}
