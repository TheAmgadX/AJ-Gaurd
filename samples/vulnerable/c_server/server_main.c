#include "request_router.h"

int main(int argc, char **argv) {
    char *user_arg = argv[1];
    route_request(user_arg, 0);
    return 0;
}
