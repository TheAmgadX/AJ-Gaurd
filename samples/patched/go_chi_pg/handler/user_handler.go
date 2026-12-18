package handler

import (
	"database/sql"
	"gradproj/service"
	"html"
	"net/http"
	"path/filepath"
	"strconv"

	"github.com/go-chi/chi/v5"
)

type UserHandlerSafe struct {
	svc *service.UserServiceSafe
}

func NewUserHandlerSafe(db *sql.DB) *UserHandlerSafe {
	return &UserHandlerSafe{svc: service.NewUserServiceSafe(db)}
}

func (h *UserHandlerSafe) GetUserAndExportSafe(w http.ResponseWriter, r *http.Request) {
	userID, err := strconv.Atoi(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	safeTarget := filepath.Base(r.URL.Query().Get("target"))
	safeFile := filepath.Base(r.URL.Query().Get("file"))
	safeName := html.EscapeString(r.FormValue("name"))
	_ = h.svc.LoadAndExportSafe(r.Context(), w, userID, safeTarget, safeFile, safeName)
}
