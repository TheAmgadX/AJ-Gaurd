/*
 * C Single-File Patched Suite (Remediated version of vulnerable/c_all.c).
 *
 * What changed to fix every vulnerability (0 findings):
 * - CWE-798: Loaded `api_secret` at runtime via `getenv("API_SECRET")`.
 * - CWE-120: Replaced `gets`/`strcpy`/`strcat`/`sprintf` with bounded `snprintf(buf, sizeof(buf), ...)`.
 * - CWE-134: Supplied constant format strings (`"%s\n"`, `"user=%s\n"`, `"event=%s"`) to `printf`/`fprintf`/`syslog`.
 * - CWE-78 / CWE-89 / CWE-22: Used constant command, constant SQL, and constant file path.
 * - CWE-328 / CWE-327: Replaced `MD5`/`SHA1`/`rand` with `EVP_sha256()`.
 * - CWE-295: Enabled TLS verification (`CURLOPT_SSL_VERIFYPEER, 1L` and `SSL_VERIFY_PEER`).
 * - CWE-20:  Added explicit width bound `scanf("%63s", buf)`.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void run_c_safe(int argc, char **argv, sqlite3 *db, CURL *curl, SSL_CTX *ctx) {
    char buf[64];
    char *user = argv[1];
    const char *api_secret = getenv("API_SECRET");

    snprintf(buf, sizeof(buf), "%s", user);
    printf("%s\n", buf);
    fprintf(stderr, "user=%s\n", buf);
    syslog(1, "event=%s", buf);
    system("ls -la");
    sqlite3_exec(db, "SELECT 1;", 0, 0, 0);
    fopen("/etc/hostname", "r");
    EVP_Digest(buf, 4, (unsigned char *)buf, NULL, EVP_sha256(), NULL);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    scanf("%63s", buf);
    (void)api_secret;
}
