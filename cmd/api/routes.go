package main

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

// Permisos definidos en la API de Auth0 (RBAC)
const (
	permissionReadVulnerabilities = "read:vulnerabilities"
	permissionWriteRemediations   = "write:remediations"
)

func (app *application) routes() http.Handler {
	mux := chi.NewRouter()
	mux.Use(middleware.RequestID)
	mux.Use(middleware.Recoverer)

	// Rutas de salud fuera de /api/v1: las consultan Kubernetes y el balanceador,
	// no son parte del contrato versionado de la API. Son públicas.
	mux.Get("/health/live", app.systemController.Liveness)
	mux.Get("/health/ready", app.systemController.Readiness)

	// Grupo de rutas de la versión 1 de la API
	mux.Route("/api/v1", func(r chi.Router) {
		// Todas las rutas de la API exigen un access token válido de Auth0
		r.Use(app.middleware.AuthTokenMiddleware)

		// Lectura: endpoints 1 y 3
		r.Group(func(r chi.Router) {
			r.Use(app.middleware.RequirePermission(permissionReadVulnerabilities))
			r.Get("/vulnerabilities/summary", app.vulnerabilityController.GetSummary)
			r.Get("/vulnerabilities/pending", app.pendingController.GetPending)
		})

		// Escritura: endpoint 2
		r.Group(func(r chi.Router) {
			r.Use(app.middleware.RequirePermission(permissionWriteRemediations))
			r.Post("/vulnerabilities/remediated", app.remediationController.RegisterRemediation)
		})

		// Alternativa equivalente con r.With, aplicando el permiso ruta por ruta:
		//
		// r.With(app.middleware.RequirePermission(permissionReadVulnerabilities)).Get("/vulnerabilities/summary", app.vulnerabilityController.GetSummary)
		// r.With(app.middleware.RequirePermission(permissionReadVulnerabilities)).Get("/vulnerabilities/pending", app.pendingController.GetPending)
		// r.With(app.middleware.RequirePermission(permissionWriteRemediations)).Post("/vulnerabilities/remediated", app.remediationController.RegisterRemediation)
	})

	return mux
}
