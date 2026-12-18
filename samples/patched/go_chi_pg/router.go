package main

import (
	"database/sql"
	"gradproj/handler"
	"net/http"

	"github.com/go-chi/chi/v5"
)

func NewAppRouterSafe(db *sql.DB) http.Handler {
	r := chi.NewRouter()
	h := handler.NewUserHandlerSafe(db)
	r.Get("/users/{id}", h.GetUserAndExportSafe)
	return r
}
