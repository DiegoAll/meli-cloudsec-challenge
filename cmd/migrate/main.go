// Comando migrate: aplica las migraciones de la base de datos con goose y termina.
// En el clúster corre como initContainer del pod de la API: aplica las migraciones y termina antes
// de que arranque la API. Solo crea el esquema; no carga datos.
//
//	vuln-tracker-migrate up       aplica las migraciones pendientes (por defecto)
//	vuln-tracker-migrate status   muestra el estado de cada migración
package main

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // Driver de PostgreSQL para database/sql
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/config"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/pkg/logger"
	"github.com/DiegoAll/meli-cloudsec-challenge/migrations"
)

func main() {
	log := logger.Init()

	command := "up"
	if len(os.Args) > 1 {
		command = os.Args[1]
	}

	if err := run(command, log); err != nil {
		log.Error("Error en las migraciones", "comando", command, "error", err)
		os.Exit(1)
	}
}

func run(command string, log *slog.Logger) error {
	dbConfig, err := config.LoadDBConfig()
	if err != nil {
		return err
	}

	db, err := sql.Open("pgx", dbConfig.DSN())
	if err != nil {
		return fmt.Errorf("no se pudo preparar la conexión: %w", err)
	}
	defer db.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// Candado de sesión en PostgreSQL (pg_advisory_lock): si dos réplicas arrancan a la vez, una aplica
	// las migraciones y la otra espera; al tomar el candado ve la base al día y no hace nada.
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		return fmt.Errorf("no se pudo crear el candado de migraciones: %w", err)
	}

	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS, goose.WithSessionLocker(locker))
	if err != nil {
		return fmt.Errorf("no se pudo inicializar goose: %w", err)
	}

	switch command {
	case "up":
		results, err := provider.Up(ctx)
		for _, r := range results {
			log.Info("Migración aplicada", "version", r.Source.Version, "archivo", r.Source.Path, "duracion", r.Duration.String())
		}
		if err != nil {
			return err
		}
		if len(results) == 0 {
			log.Info("La base de datos ya está al día")
		}
	case "status":
		statuses, err := provider.Status(ctx)
		if err != nil {
			return err
		}
		for _, s := range statuses {
			log.Info("Estado de la migración", "version", s.Source.Version, "archivo", s.Source.Path, "estado", string(s.State))
		}
	default:
		return fmt.Errorf("comando desconocido %q: se espera up o status", command)
	}

	return nil
}
