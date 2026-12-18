package repo

import (
	"context"
	"database/sql"
)

type PostgresRepoSafe struct {
	pool *sql.DB
}

func NewPostgresRepoSafe(pool *sql.DB) *PostgresRepoSafe {
	return &PostgresRepoSafe{pool: pool}
}

func (p *PostgresRepoSafe) FindUserByIDSafe(ctx context.Context, id int) error {
	_, err := p.pool.QueryContext(ctx, "SELECT id, email FROM users WHERE id = $1", id)
	return err
}
