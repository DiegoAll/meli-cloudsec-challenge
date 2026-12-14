package main

import (
	"net/http"
	"strings"

	"github.com/DiegoAll/meli-cloudsec-challenge/openapi"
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

	// Documentación: Swagger UI y la especificación OpenAPI, embebidos en el binario. Es pública para
	// que los evaluadores prueben la API; cada llamada a /api/v1 sigue exigiendo un access token.
	mux.Get("/docs", http.RedirectHandler("/docs/", http.StatusMovedPermanently).ServeHTTP)
	mux.Group(func(r chi.Router) {
		r.Use(app.middleware.SecurityHeaders(app.docsContentSecurityPolicy()))
		r.Get("/docs/vuln-tracker.yaml", app.OpenAPISpec)
		r.Handle("/docs/*", http.StripPrefix("/docs", http.FileServerFS(openapi.SwaggerUI())))
	})

	// Grupo de rutas de la versión 1 de la API
	mux.Route("/api/v1", func(r chi.Router) {
		// Una línea de auditoría por petición, incluidos los intentos rechazados: va antes de la autenticación
		r.Use(app.middleware.AuditLog)

		// Todas las rutas de la API exigen un access token válido de Auth0
		r.Use(app.middleware.AuthTokenMiddleware)

		// Lectura: endpoints 1 y 3, y el listado de remediaciones del equipo (FR-006)
		r.Group(func(r chi.Router) {
			r.Use(app.middleware.RequirePermission(permissionReadVulnerabilities))
			r.Get("/vulnerabilities/summary", app.vulnerabilityController.GetSummary)
			r.Get("/vulnerabilities/pending", app.pendingController.GetPending)
			r.Get("/vulnerabilities/remediated", app.remediationController.ListRemediations)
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
		// r.With(app.middleware.RequirePermission(permissionReadVulnerabilities)).Get("/vulnerabilities/remediated", app.remediationController.ListRemediations)
		// r.With(app.middleware.RequirePermission(permissionWriteRemediations)).Post("/vulnerabilities/remediated", app.remediationController.RegisterRemediation)
	})

	return mux
}

// docsContentSecurityPolicy arma la CSP de /docs. Solo se permiten scripts servidos por la API (sin
// inline ni CDN) y conexiones a la propia API y a Auth0, donde Swagger canjea el código por el token.
// style-src permite estilos inline porque Swagger UI los usa; los scripts inline siguen bloqueados.
func (app *application) docsContentSecurityPolicy() string {
	authOrigin := strings.TrimSuffix(app.config.AuthConfig.Issuer, "/")

	return strings.Join([]string{
		"default-src 'none'",
		"script-src 'self'",
		"style-src 'self' 'unsafe-inline'",
		"img-src 'self' data:",
		"font-src 'self'",
		"connect-src 'self' " + authOrigin,
		"frame-ancestors 'none'",
		"base-uri 'none'",
		"form-action 'self'",
	}, "; ")
}

// OpenAPISpec entrega la especificación OpenAPI embebida.
func (app *application) OpenAPISpec(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	if _, err := w.Write(openapi.Spec); err != nil {
		app.logger.Error("Error al escribir la especificación OpenAPI", "error", err)
	}
}
