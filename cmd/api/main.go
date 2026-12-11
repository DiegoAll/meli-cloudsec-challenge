package main

import (
	"log/slog"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/pkg/logger"
)

type application struct {
	logger *slog.Logger
}

func main() {
	log := logger.Init()

	app := &application{
		logger: log,
	}

	app.logger.Info("Iniciando vuln-tracker")
}
