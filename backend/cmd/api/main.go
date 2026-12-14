package main

import (
	"context"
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
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/middleware"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/nvd"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/pkg/logger"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/pkg/token"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/repository"
	"github.com/DiegoAll/meli-cloudsec-challenge/services"
	"github.com/MicahParks/keyfunc/v3"
)

type application struct {
	config                  *config.Config
	logger                  *slog.Logger
	systemController        *controllers.SystemController
	vulnerabilityController *controllers.VulnerabilityController
	remediationController   *controllers.RemediationController
	pendingController       *controllers.PendingController
	middleware              *middleware.Middleware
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
	db, err := postgresql.NewPostgresDB(config.DBConfig.DSN())
	if err != nil {
		log.Error("Error al conectar con PostgreSQL", "error", err)
		nvdLimiter.Close()
		locker.Close()
		valkeyClient.Close()
		os.Exit(1)
	}

	// Llaves públicas de Auth0 (JWKS) para verificar la firma de los access tokens. keyfunc las
	// refresca en segundo plano: si Auth0 rota la llave, la API no necesita reiniciarse.
	jwksCtx, jwksCancel := context.WithCancel(context.Background())
	jwks, err := keyfunc.NewDefaultCtx(jwksCtx, []string{config.AuthConfig.Issuer + ".well-known/jwks.json"})
	if err != nil {
		log.Error("Error al cargar las llaves públicas de Auth0", "error", err)
		jwksCancel()
		_ = db.Close()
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

	// Inicialización de middlewares
	tokenValidator := token.NewJWTValidator(config.AuthConfig, jwks.Keyfunc)
	authMiddleware := middleware.NewMiddleware(tokenValidator, log)

	app := &application{
		config:                  config,
		logger:                  log,
		systemController:        systemController,
		vulnerabilityController: vulnerabilityController,
		remediationController:   remediationController,
		pendingController:       pendingController,
		middleware:              authMiddleware,
	}

	err = app.serve()

	// Las conexiones a PostgreSQL y Valkey se cierran después del apagado ordenado del servidor
	if err := db.Close(); err != nil {
		log.Error("Error al cerrar la conexión a PostgreSQL", "error", err)
	}
	jwksCancel()
	nvdLimiter.Close()
	locker.Close()
	valkeyClient.Close()

	if err != nil {
		log.Error("Error en el servidor", "error", err)
		os.Exit(1)
	}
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
