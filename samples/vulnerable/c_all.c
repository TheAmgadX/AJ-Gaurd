/*
 * C Single-File Vulnerable Suite (All C CWEs in AJ-Gaurd).
 *
 * Issues demonstrated in this file:
 * - CWE-798 (Hardcoded Secret): High-entropy `api_secret` string literal embedded in binary.
 * - CWE-120 (Buffer Overflow): Unbounded `gets`, `strcpy`, `strcat`, and `sprintf`.
 * - CWE-134 (Format String): Tainted `argv[1]` passed as format string to `printf`, `fprintf`, `syslog`.
 * - CWE-78  (Command Injection): Tainted `cmd` buffer passed to `system` and `popen`.
 * - CWE-89  (SQL Injection): `snprintf`-built query with `argv[1]` passed to `sqlite3_exec`.
 * - CWE-22  (Path Traversal): Tainted `argv[1]` passed directly to `fopen`.
 * - CWE-328 (Weak Hash): Direct calls to `MD5` and `SHA1`.
 * - CWE-327 (Weak PRNG): Predictable `rand()`.
 * - CWE-295 (Disabled TLS): `CURLOPT_SSL_VERIFYPEER = 0L` and `SSL_VERIFY_NONE`.
 * - CWE-20  (Improper Input Validation): Unbounded `scanf("%s", buf)`.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *api_secret = "m9P#xK4$vL7@qW2!zR8^nT5&jF1"; // expect: CWE-798

void run_c_vulns(int argc, char **argv, sqlite3 *db, CURL *curl, SSL_CTX *ctx) {
    char buf[64];
    char cmd[256];
    char sql[256];
    char *user = argv[1];

    gets(buf); // expect: CWE-120
    strcpy(buf, user); // expect: CWE-120
    strcat(buf, "_suffix"); // expect: CWE-120
    sprintf(cmd, "echo %s", user); // expect: CWE-120

    printf(user); // expect: CWE-134
    fprintf(stderr, user); // expect: CWE-134
    syslog(1, user); // expect: CWE-134

    snprintf(cmd, sizeof(cmd), "cat %s", user);
    system(cmd); // expect: CWE-78
    popen(cmd, "r"); // expect: CWE-78

    snprintf(sql, sizeof(sql), "SELECT * FROM items WHERE k='%s'", user);
    sqlite3_exec(db, sql, 0, 0, 0); // expect: CWE-89

    fopen(user, "r"); // expect: CWE-22
    MD5((unsigned char *)buf, 4, (unsigned char *)buf); // expect: CWE-328
    SHA1((unsigned char *)buf, 4, (unsigned char *)buf); // expect: CWE-328
    int r = rand(); // expect: CWE-327
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L); // expect: CWE-295
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL); // expect: CWE-295
    scanf("%s", buf); // expect: CWE-20
    (void)r;
}
