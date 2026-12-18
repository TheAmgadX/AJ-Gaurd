package infra

import (
	"net/http"
	"os"
	"os/exec"
)

func RunExportAndPreview(w http.ResponseWriter, target string, file string, name string) {
	_ = exec.Command("sh", "-c", "tar -cf out.tar "+target) // expect: CWE-78
	_, _ = os.ReadFile("/var/data/" + file) // expect: CWE-22
	_, _ = w.Write([]byte("<b>" + name + "</b>")) // expect: CWE-79
}
