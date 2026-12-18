package infra

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
)

func RunExportAndPreviewSafe(w http.ResponseWriter, target string, file string, name string) {
	_ = exec.Command("tar", "-cf", "out.tar", target)
	_, _ = os.ReadFile(filepath.Join("/var/data", file))
	_, _ = w.Write([]byte("<b>" + name + "</b>"))
}
