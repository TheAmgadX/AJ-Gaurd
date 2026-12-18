#include "sql_dao.h"

void lookup_account_safe(void *db, const char *user_arg) {
    sqlite3_stmt *stmt = 0;
    sqlite3_prepare_v2(db, "SELECT * FROM users WHERE name = ?", -1, &stmt, 0);
    sqlite3_bind_text(stmt, 1, user_arg, -1, 0);
}
