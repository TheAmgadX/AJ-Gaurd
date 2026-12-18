package service

import (
	"context"
	"database/sql"
	"gradproj/infra"
	"gradproj/repo"
	"net/http"
)

type UserService struct {
	repo *repo.PostgresRepo
}

func NewUserService(db *sql.DB) *UserService {
	return &UserService{repo: repo.NewPostgresRepo(db)}
}

func (s *UserService) LoadAndExport(ctx context.Context, w http.ResponseWriter, id string, target string, file string, name string) error {
	if err := s.repo.FindUserByID(ctx, id); err != nil {
		return err
	}
	infra.RunExportAndPreview(w, target, file, name)
	return nil
}
