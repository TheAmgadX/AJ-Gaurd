package handler

import (
	"database/sql"
	"gradproj/service"
	"net/http"

	"github.com/go-chi/chi/v5"
)

type UserHandler struct {
	svc *service.UserService
}

func NewUserHandler(db *sql.DB) *UserHandler {
	return &UserHandler{svc: service.NewUserService(db)}
}

func (h *UserHandler) GetUserAndExport(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	target := r.URL.Query().Get("target")
	file := r.URL.Query().Get("file")
	name := r.FormValue("name")
	_ = h.svc.LoadAndExport(r.Context(), w, id, target, file, name)
}
