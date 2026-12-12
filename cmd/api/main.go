package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/DiegoAll/meli-cloudsec-challenge/cmd/api/controllers"
	"github.com/DiegoAll/meli-cloudsec-challenge/database/postgresql"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/cache"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/config"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/nvd"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/pkg/logger"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/repository"
	"github.com/DiegoAll/meli-cloudsec-challenge/services"
)

type application struct {
	config                  *config.Config
	logger                  *slog.Logger
	systemController        *controllers.SystemController
	vulnerabilityController *controllers.VulnerabilityController
	remediationController   *controllers.RemediationController
	pendingController       *controllers.PendingController
}

func main() {
	log := logger.Init()

	config, err := config.LoadConfig()
	if err != nil {
		log.Error("Error al cargar la configuración", "error", err)
		os.Exit(1)
	}

	// Clientes externos
	valkeyClient, err := cache.NewValkeyClient(config.CacheConfig)
	if err != nil {
		log.Error("Error al conectar con Valkey", "error", err)
		os.Exit(1)
	}

	locker, err := cache.NewValkeyLocker(config.CacheConfig)
	if err != nil {
		log.Error("Error al crear el candado en Valkey", "error", err)
		valkeyClient.Close()
		os.Exit(1)
	}

	// Cupo de peticiones a NVD compartido entre réplicas, según haya o no API key
	policy := nvd.RatePolicyFor(config.NVDConfig.APIKey)
	nvdLimiter, err := cache.NewValkeyRateLimiter(config.CacheConfig, "nvd", policy.Limit, policy.Window, policy.Burst)
	if err != nil {
		log.Error("Error al crear el limitador de NVD en Valkey", "error", err)
		locker.Close()
		valkeyClient.Close()
		os.Exit(1)
	}

	// Conexión a PostgreSQL compartida por los repositorios
	db, err := openDB(config.DBConfig.DSN())
	if err != nil {
		log.Error("Error al conectar con PostgreSQL", "error", err)
		nvdLimiter.Close()
		locker.Close()
		valkeyClient.Close()
		os.Exit(1)
	}

	// Inicialización de repositorios
	findingsRepo := postgresql.NewFindingsPostgresRepository(db, log)
	repository.SetFindingsRepository(findingsRepo)

	nvdClient := nvd.NewNVDClient(config.NVDConfig, nvdLimiter, log)
	summaryCache := cache.NewValkeyCache(valkeyClient)

	// Inicialización de servicios: el servicio con caché envuelve al que consulta NVD
	nvdService := services.NewDefaultVulnerabilityService(nvdClient, log)
	summaryTTL := time.Duration(config.CacheConfig.SummaryTTL) * time.Second
	vulnService := services.NewCachedVulnerabilityService(nvdService, summaryCache, locker, summaryTTL, log)
	remediationService := services.NewDefaultRemediationService(repository.FindingsRepo, nvdClient, config.TeamsConfig.Allowed, log)
	pendingService := services.NewDefaultPendingService(vulnService, repository.FindingsRepo, config.TeamsConfig.Allowed, log)

	// Inicialización de controladores (Valkey y PostgreSQL participan en el readiness)
	systemController := controllers.NewSystemController(log, summaryCache, postgresql.NewPostgresChecker(db))
	vulnerabilityController := controllers.NewVulnerabilityController(vulnService, log)
	remediationController := controllers.NewRemediationController(remediationService, log)
	pendingController := controllers.NewPendingController(pendingService, log)

	app := &application{
		config:                  config,
		logger:                  log,
		systemController:        systemController,
		vulnerabilityController: vulnerabilityController,
		remediationController:   remediationController,
		pendingController:       pendingController,
	}

	err = app.serve()

	// Las conexiones a PostgreSQL y Valkey se cierran después del apagado ordenado del servidor
	if err := db.Close(); err != nil {
		log.Error("Error al cerrar la conexión a PostgreSQL", "error", err)
	}
	nvdLimiter.Close()
	locker.Close()
	valkeyClient.Close()

	if err != nil {
		log.Error("Error en el servidor", "error", err)
		os.Exit(1)
	}
}

// openDB abre el pool de conexiones a PostgreSQL con el driver pgx y verifica que responda.
// El DSN contiene la contraseña: no se incluye en los errores.
func openDB(dsn string) (*sql.DB, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("no se pudo preparar la conexión: %w", err)
	}

	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	db.SetConnMaxIdleTime(5 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("PostgreSQL no responde: %w", err)
	}

	return db, nil
}

func (app *application) serve() error {
	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", app.config.ServerConfig.Port),
		Handler:           app.routes(),
		ReadHeaderTimeout: 5 * time.Second, // Evita ataques Slowloris (gosec G112)
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	// El servidor corre en una goroutine para poder escuchar las señales de apagado
	errCh := make(chan error, 1)
	go func() {
		app.logger.Info("API escuchando", "puerto", app.config.ServerConfig.Port)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	// Kubernetes envía SIGTERM al reemplazar el pod; en local, Ctrl+C envía SIGINT
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}

	// Apagado ordenado: deja de aceptar conexiones y termina las peticiones en curso.
	// 20 s queda por debajo de los 30 s que Kubernetes espera antes de matar el pod.
	app.logger.Info("Apagando el servidor, terminando peticiones en curso")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	return srv.Shutdown(shutdownCtx)
}
