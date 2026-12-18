#include "request_router.h"
#include "session_service.h"

void route_request_safe(const char *user_arg, void *db) {
    handle_session_safe(user_arg, db);
}
