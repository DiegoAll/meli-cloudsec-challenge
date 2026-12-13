package postgresql

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// NewPostgresDB abre el pool de conexiones a PostgreSQL con el driver pgx y verifica que responda.
// El DSN contiene la contraseña: no se incluye en los errores.
func NewPostgresDB(dsn string) (*sql.DB, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("no se pudo preparar la conexión: %w", err)
	}

	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	db.SetConnMaxIdleTime(5 * time.Minute)

	// Ping para verificar la conexión; si falla se cierra el pool para liberar recursos
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("PostgreSQL no responde: %w", err)
	}

	return db, nil
}
