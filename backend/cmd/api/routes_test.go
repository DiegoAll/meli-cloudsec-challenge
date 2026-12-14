package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/config"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/middleware"
)

func TestDocsRoutes(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	app := &application{
		config:     &config.Config{AuthConfig: config.AuthConfig{Issuer: "https://vuln-tracker.us.auth0.com/", Audience: "https://vuln-tracker.api"}},
		logger:     logger,
		middleware: middleware.NewMiddleware(nil, logger),
	}
	router := app.routes()

	tests := []struct {
		name        string
		path        string
		wantStatus  int
		wantBody    string
		wantHeaders bool // Si la respuesta debe traer la CSP y los headers de seguridad
	}{
		{name: "sin barra final redirige", path: "/docs", wantStatus: http.StatusMovedPermanently},
		{name: "Swagger UI", path: "/docs/", wantStatus: http.StatusOK, wantBody: `<div id="swagger-ui">`, wantHeaders: true},
		{name: "configuración con PKCE", path: "/docs/swagger-initializer.js", wantStatus: http.StatusOK, wantBody: "usePkceWithAuthorizationCodeGrant: true", wantHeaders: true},
		{name: "redirect de OAuth", path: "/docs/oauth2-redirect.html", wantStatus: http.StatusOK, wantBody: "oauth2-redirect.js", wantHeaders: true},
		{name: "especificación", path: "/docs/vuln-tracker.yaml", wantStatus: http.StatusOK, wantBody: "openapi: 3.1.0", wantHeaders: true},
		{name: "archivo inexistente", path: "/docs/no-existe.js", wantStatus: http.StatusNotFound, wantHeaders: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tt.path, nil))

			if w.Code != tt.wantStatus {
				t.Fatalf("status = %d; se esperaba %d", w.Code, tt.wantStatus)
			}
			if tt.wantBody != "" && !strings.Contains(w.Body.String(), tt.wantBody) {
				t.Errorf("el cuerpo no contiene %q", tt.wantBody)
			}
			if !tt.wantHeaders {
				return
			}
			csp := w.Header().Get("Content-Security-Policy")
			for _, directive := range []string{"script-src 'self'", "connect-src 'self' https://vuln-tracker.us.auth0.com", "frame-ancestors 'none'"} {
				if !strings.Contains(csp, directive) {
					t.Errorf("la CSP %q no contiene %q", csp, directive)
				}
			}
			if w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Error("falta X-Content-Type-Options: nosniff")
			}
		})
	}
}
