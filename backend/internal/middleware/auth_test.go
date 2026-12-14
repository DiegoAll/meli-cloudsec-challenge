package middleware

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/pkg/token"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/pkg/utils"
)

var testLogger = slog.New(slog.NewTextHandler(io.Discard, nil))

// stubValidator acepta solo el token "valido" y entrega los claims configurados.
type stubValidator struct {
	claims *token.Claims
}

func (f *stubValidator) ExtractJWTToken(r *http.Request) (string, error) {
	return (&token.JWTValidator{}).ExtractJWTToken(r)
}

func (f *stubValidator) ValidateAccessToken(tokenString string) (*token.Claims, error) {
	if tokenString != "valido" {
		return nil, token.ErrInvalidToken
	}
	return f.claims, nil
}

// okHandler registra si se llegó al handler protegido y qué claims recibió.
func okHandler(reached *bool, gotClaims **token.Claims) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*reached = true
		*gotClaims, _ = ClaimsFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})
}

func TestAuthTokenMiddleware(t *testing.T) {
	claims := &token.Claims{Permissions: []string{"read:vulnerabilities"}}
	claims.Subject = "auth0|123"
	mw := NewMiddleware(&stubValidator{claims: claims}, testLogger)

	tests := []struct {
		name        string
		header      string
		wantStatus  int
		wantReached bool
	}{
		{name: "token válido", header: "Bearer valido", wantStatus: http.StatusOK, wantReached: true},
		{name: "sin token", header: "", wantStatus: http.StatusUnauthorized},
		{name: "token inválido", header: "Bearer falso", wantStatus: http.StatusUnauthorized},
		{name: "otro esquema", header: "Basic dXNlcjpwYXNz", wantStatus: http.StatusUnauthorized},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var reached bool
			var got *token.Claims
			r := httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities/summary", nil)
			if tt.header != "" {
				r.Header.Set("Authorization", tt.header)
			}
			w := httptest.NewRecorder()

			mw.AuthTokenMiddleware(okHandler(&reached, &got)).ServeHTTP(w, r)

			if w.Code != tt.wantStatus || reached != tt.wantReached {
				t.Fatalf("status %d, handler alcanzado %v; se esperaba %d y %v", w.Code, reached, tt.wantStatus, tt.wantReached)
			}
			if tt.wantReached && got.Subject != "auth0|123" {
				t.Errorf("el handler no recibió los claims: %+v", got)
			}
			if !tt.wantReached {
				if w.Header().Get("WWW-Authenticate") == "" {
					t.Error("falta el header WWW-Authenticate")
				}
				var response utils.JSONResponse
				_ = json.Unmarshal(w.Body.Bytes(), &response)
				if response.Message != "Token no proporcionado o formato inválido" && response.Message != "Autenticación fallida" {
					t.Errorf("mensaje = %q; no debe revelar el motivo del rechazo", response.Message)
				}
			}
		})
	}
}

func TestRequirePermission(t *testing.T) {
	mw := NewMiddleware(&stubValidator{}, testLogger)
	reader := &token.Claims{Permissions: []string{"read:vulnerabilities"}}

	tests := []struct {
		name        string
		claims      *token.Claims
		wantStatus  int
		wantReached bool
	}{
		{name: "con el permiso", claims: reader, wantStatus: http.StatusOK, wantReached: true},
		{name: "sin el permiso", claims: &token.Claims{Permissions: []string{"otro"}}, wantStatus: http.StatusForbidden},
		{name: "sin claims en el contexto", claims: nil, wantStatus: http.StatusForbidden},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var reached bool
			var got *token.Claims
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			if tt.claims != nil {
				r = r.WithContext(WithClaims(r.Context(), tt.claims))
			}
			w := httptest.NewRecorder()

			mw.RequirePermission("read:vulnerabilities")(okHandler(&reached, &got)).ServeHTTP(w, r)

			if w.Code != tt.wantStatus || reached != tt.wantReached {
				t.Errorf("status %d, handler alcanzado %v; se esperaba %d y %v", w.Code, reached, tt.wantStatus, tt.wantReached)
			}
		})
	}
}
