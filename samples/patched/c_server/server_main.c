#include "request_router.h"

int main(int argc, char **argv) {
    const char *user_arg = argv[1];
    route_request_safe(user_arg, 0);
    return 0;
}
