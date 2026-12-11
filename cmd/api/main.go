package main

import (
	"log/slog"
	"os"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/config"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/pkg/logger"
)

type application struct {
	config *config.Config
	logger *slog.Logger
}

func main() {
	log := logger.Init()

	config, err := config.LoadConfig()
	if err != nil {
		log.Error("Error al cargar la configuración", "error", err)
		os.Exit(1)
	}

	app := &application{
		config: config,
		logger: log,
	}

	app.logger.Info("Configuración cargada", "puerto", app.config.ServerConfig.Port)
}
