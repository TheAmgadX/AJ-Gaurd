#include "audit_log.h"
#include <stdio.h>

void log_event_safe(const char *msg) {
    printf("%s\n", msg);
}
