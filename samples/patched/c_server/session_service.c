#include "session_service.h"
#include "sql_dao.h"
#include "proc_exec.h"
#include "audit_log.h"
#include <libgen.h>

void handle_session_safe(const char *user_arg, void *db) {
    lookup_account_safe(db, user_arg);
    archive_logs_safe(basename((char *)user_arg));
    log_event_safe(user_arg);
}
