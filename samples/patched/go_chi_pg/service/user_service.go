package service

import (
	"context"
	"database/sql"
	"gradproj/infra"
	"gradproj/repo"
	"net/http"
)

type UserServiceSafe struct {
	repo *repo.PostgresRepoSafe
}

func NewUserServiceSafe(db *sql.DB) *UserServiceSafe {
	return &UserServiceSafe{repo: repo.NewPostgresRepoSafe(db)}
}

func (s *UserServiceSafe) LoadAndExportSafe(ctx context.Context, w http.ResponseWriter, id int, target string, file string, name string) error {
	if err := s.repo.FindUserByIDSafe(ctx, id); err != nil {
		return err
	}
	infra.RunExportAndPreviewSafe(w, target, file, name)
	return nil
}
