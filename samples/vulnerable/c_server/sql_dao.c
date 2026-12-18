#include "sql_dao.h"
#include <stdio.h>

void lookup_account(void *db, char *user_arg) {
    char query[256];
    snprintf(query, sizeof(query), "SELECT * FROM users WHERE name='%s'", user_arg);
    sqlite3_exec(db, query, 0, 0, 0); // expect: CWE-89
}
