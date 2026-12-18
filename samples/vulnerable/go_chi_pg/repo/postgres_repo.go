package repo

import (
	"context"
	"database/sql"
	"fmt"
)

type PostgresRepo struct {
	pool *sql.DB
}

func NewPostgresRepo(pool *sql.DB) *PostgresRepo {
	return &PostgresRepo{pool: pool}
}

func (p *PostgresRepo) FindUserByID(ctx context.Context, id string) error {
	query := fmt.Sprintf("SELECT id, email FROM users WHERE id = '%s'", id)
	_, err := p.pool.QueryContext(ctx, query) // expect: CWE-89
	return err
}
