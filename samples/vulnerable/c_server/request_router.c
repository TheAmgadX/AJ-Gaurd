#include "request_router.h"
#include "session_service.h"

void route_request(char *user_arg, void *db) {
    handle_session(user_arg, db);
}
