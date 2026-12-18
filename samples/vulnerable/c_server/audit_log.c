#include "audit_log.h"
#include <stdio.h>

void log_event(char *msg) {
    printf(msg); // expect: CWE-134
}
