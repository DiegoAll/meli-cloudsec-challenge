package main

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	chimiddleware "github.com/go-chi/chi/v5/middleware"
)

func (app *application) routes() http.Handler {
	mux := chi.NewRouter()
	mux.Use(chimiddleware.RequestID)
	mux.Use(chimiddleware.Recoverer)

	// Rutas de salud fuera de /api/v1: las consultan Kubernetes y el balanceador,
	// no son parte del contrato versionado de la API.
	mux.Get("/health/live", app.systemController.Liveness)
	mux.Get("/health/ready", app.systemController.Readiness)

	// Grupo de rutas de la versión 1 de la API
	mux.Route("/api/v1", func(r chi.Router) {
		r.Get("/vulnerabilities/summary", app.vulnerabilityController.GetSummary)
		r.Post("/vulnerabilities/remediated", app.remediationController.RegisterRemediation)
		r.Get("/vulnerabilities/pending", app.pendingController.GetPending)
	})

	return mux
}
