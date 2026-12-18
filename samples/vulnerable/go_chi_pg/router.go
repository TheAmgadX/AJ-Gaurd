package main

import (
	"database/sql"
	"gradproj/handler"
	"net/http"

	"github.com/go-chi/chi/v5"
)

func NewAppRouter(db *sql.DB) http.Handler {
	r := chi.NewRouter()
	h := handler.NewUserHandler(db)
	r.Get("/users/{id}", h.GetUserAndExport)
	return r
}
