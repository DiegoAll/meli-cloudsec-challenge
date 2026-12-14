package middleware

import (
	"context"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	chimiddleware "github.com/go-chi/chi/v5/middleware"
)

// auditEntry guarda quién hizo la petición. AuditLog lo crea antes de la autenticación y
// AuthTokenMiddleware lo completa cuando el token es válido.
type auditEntry struct {
	subject string
	team    string
}

// AuditLog es un middleware que escribe una línea de auditoría por cada petición a la API: quién la
// hizo, a qué ruta, con qué resultado y cuánto tardó. Va antes de AuthTokenMiddleware para registrar
// también los intentos rechazados (401 y 403). Nunca registra el token, el body ni la IP.
func (mw *Middleware) AuditLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		entry := &auditEntry{}
		ctx := context.WithValue(r.Context(), auditEntryKey, entry)
		ww := chimiddleware.NewWrapResponseWriter(w, r.ProtoMajor)

		next.ServeHTTP(ww, r.WithContext(ctx))

		status := ww.Status()
		if status == 0 {
			// El handler no llamó a WriteHeader: net/http responde 200
			status = http.StatusOK
		}

		mw.Logger.Info("Auditoría de acceso",
			"audit", true,
			"request_id", chimiddleware.GetReqID(r.Context()),
			"sub", entry.subject,
			"team", entry.team,
			"method", r.Method,
			"route", routePattern(r),
			"status", status,
			"duration_ms", time.Since(start).Milliseconds(),
		)
	})
}

// routePattern retorna el patrón de la ruta (/api/v1/vulnerabilities/summary) en lugar de la URL, para
// no registrar datos que envía el cliente. Si la petición se rechazó en la autenticación, chi solo
// alcanzó a resolver el patrón del grupo (/api/v1/*).
func routePattern(r *http.Request) string {
	if rctx := chi.RouteContext(r.Context()); rctx != nil && rctx.RoutePattern() != "" {
		return rctx.RoutePattern()
	}
	return "desconocida"
}
