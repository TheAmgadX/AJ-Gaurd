import type { Language } from '../types/scan';

export interface SamplePreset {
  id: string;
  label: string;
  filename: string;
  language: Language;
  code: string;
}

export const SAMPLE_PRESETS: SamplePreset[] = [
  {
    id: 'py-sqli',
    label: 'Python SQLi + TLS',
    filename: 'app.py',
    language: 'python',
    code: `import requests

def fetch_user(request, cursor):
    uid = request.args.get("id")
    query = f"SELECT id, email FROM users WHERE id = '{uid}'"
    cursor.execute(query)
    return requests.get("https://internal.local/health", verify=False)
`,
  },
  {
    id: 'go-chi',
    label: 'Go Chi SQLi + CMDi',
    filename: 'handler.go',
    language: 'go',
    code: `package main

import (
\t"context"
\t"fmt"
\t"net/http"
\t"os/exec"
\t"github.com/go-chi/chi/v5"
\t"github.com/jackc/pgx/v5/pgxpool"
)

func handleUser(w http.ResponseWriter, r *http.Request, pool *pgxpool.Pool) {
\tid := chi.URLParam(r, "id")
\tq := fmt.Sprintf("SELECT id, name FROM users WHERE id = '%s'", id)
\t_, _ = pool.Query(context.Background(), q)
\t_ = exec.Command("sh", "-c", "ls "+r.URL.Query().Get("dir"))
}
`,
  },
  {
    id: 'js-xss',
    label: 'JS XSS + Secret',
    filename: 'controller.js',
    language: 'javascript',
    code: `const secretKey = "k8Q#mZ4$vP9@wR2!xL6^nT3&bY5";

function renderBio(req, el) {
  el.innerHTML = req.body.bio;
  return eval(req.query.expr);
}
`,
  },
  {
    id: 'c-mem',
    label: 'C Overflow + Format',
    filename: 'server.c',
    language: 'c',
    code: `#include <stdio.h>
#include <string.h>

void handle_input(int argc, char **argv) {
    char buf[64];
    strcpy(buf, argv[1]);
    printf(argv[1]);
}
`,
  },
];
