#include "session_service.h"
#include "sql_dao.h"
#include "proc_exec.h"
#include "audit_log.h"

void handle_session(char *user_arg, void *db) {
    lookup_account(db, user_arg);
    archive_logs(user_arg);
    log_event(user_arg);
}
