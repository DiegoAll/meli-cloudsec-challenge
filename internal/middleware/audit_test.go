package middleware

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/pkg/token"
	"github.com/go-chi/chi/v5"
	chimiddleware "github.com/go-chi/chi/v5/middleware"
)

func TestAuditLog(t *testing.T) {
	claims := &token.Claims{Permissions: []string{"read:vulnerabilities"}, Team: "cloudsec"}
	claims.Subject = "google-oauth2|123"

	tests := []struct {
		name       string
		header     string
		wantStatus float64
		wantSub    string
		wantTeam   string
		wantRoute  string
	}{
		{name: "petición autenticada", header: "Bearer valido", wantStatus: http.StatusOK, wantSub: "google-oauth2|123", wantTeam: "cloudsec", wantRoute: "/api/v1/vulnerabilities/summary"},
		// Rechazada en la autenticación: chi solo resolvió el patrón del grupo
		{name: "sin token", header: "", wantStatus: http.StatusUnauthorized, wantRoute: "/api/v1/*"},
		{name: "token inválido", header: "Bearer falso", wantStatus: http.StatusUnauthorized, wantRoute: "/api/v1/*"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			mw := NewMiddleware(&stubValidator{claims: claims}, slog.New(slog.NewJSONHandler(&logs, nil)))

			// Mismo orden que en routes.go: RequestID, auditoría y luego autenticación
			router := chi.NewRouter()
			router.Use(chimiddleware.RequestID)
			router.Route("/api/v1", func(r chi.Router) {
				r.Use(mw.AuditLog)
				r.Use(mw.AuthTokenMiddleware)
				r.Get("/vulnerabilities/summary", func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
				})
			})

			r := httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities/summary", nil)
			if tt.header != "" {
				r.Header.Set("Authorization", tt.header)
			}
			router.ServeHTTP(httptest.NewRecorder(), r)

			entry := findAuditLine(t, logs.String())
			if entry["status"] != tt.wantStatus {
				t.Errorf("status = %v; se esperaba %v", entry["status"], tt.wantStatus)
			}
			if entry["sub"] != tt.wantSub || entry["team"] != tt.wantTeam {
				t.Errorf("sub = %v, team = %v; se esperaba %q y %q", entry["sub"], entry["team"], tt.wantSub, tt.wantTeam)
			}
			if entry["route"] != tt.wantRoute || entry["method"] != http.MethodGet {
				t.Errorf("ruta = %v, método = %v", entry["route"], entry["method"])
			}
			if entry["request_id"] == "" || entry["request_id"] == nil {
				t.Error("falta el request_id")
			}
			if strings.Contains(logs.String(), "valido") || strings.Contains(logs.String(), "falso") {
				t.Error("el log no debe contener el token")
			}
		})
	}
}

// findAuditLine busca la línea de auditoría entre los logs en JSON.
func findAuditLine(t *testing.T, logs string) map[string]any {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err == nil && entry["audit"] == true {
			return entry
		}
	}
	t.Fatalf("no se encontró la línea de auditoría en los logs:\n%s", logs)
	return nil
}
