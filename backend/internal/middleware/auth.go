package middleware

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/pkg/token"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/pkg/utils"
)

// Middleware contiene las dependencias para los middlewares.
type Middleware struct {
	TokenValidator token.TokenValidator
	Logger         *slog.Logger
}

// NewMiddleware crea una nueva instancia de Middleware.
func NewMiddleware(tokenValidator token.TokenValidator, logger *slog.Logger) *Middleware {
	return &Middleware{
		TokenValidator: tokenValidator,
		Logger:         logger,
	}
}

// AuthTokenMiddleware es un middleware que valida el access token de la solicitud.
func (mw *Middleware) AuthTokenMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mw.Logger.Debug("Ejecutando AuthTokenMiddleware...")

		tokenString, err := mw.TokenValidator.ExtractJWTToken(r)
		if err != nil {
			payload := utils.JSONResponse{
				Error:   true,
				Message: "Token no proporcionado o formato inválido",
			}
			mw.Logger.Warn("Error al extraer token", "error", err)
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`) // RFC 6750
			_ = utils.WriteJSON(w, http.StatusUnauthorized, payload)
			return
		}

		// Valida firma, tipo (at+jwt), emisor, audiencia y expiración del token.
		// El motivo del rechazo va solo al log: al cliente no se le dice por qué falló.
		userClaims, err := mw.TokenValidator.ValidateAccessToken(tokenString)
		if err != nil {
			payload := utils.JSONResponse{
				Error:   true,
				Message: "Autenticación fallida",
			}
			mw.Logger.Warn("Validación de token fallida", "error", err)
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`) // RFC 6750
			_ = utils.WriteJSON(w, http.StatusUnauthorized, payload)
			return
		}

		// Se anota quién hizo la petición para el log de auditoría (AuditLog).
		if entry, ok := auditEntryFromContext(r.Context()); ok {
			entry.subject = userClaims.Subject
			entry.team = userClaims.Team
		}

		// Se añaden los claims del token al contexto para que los handlers posteriores accedan a ellos.
		ctx := context.WithValue(r.Context(), userClaimsKey, userClaims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
