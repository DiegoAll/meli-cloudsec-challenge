package middleware

import (
	"net/http"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/pkg/utils"
)

// RequirePermission es un middleware que exige un permiso en el token. Va después de
// AuthTokenMiddleware, que deja los claims en el contexto.
func (mw *Middleware) RequirePermission(permission string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			userClaims, ok := ClaimsFromContext(r.Context())
			if !ok || !userClaims.HasPermission(permission) {
				payload := utils.JSONResponse{
					Error:   true,
					Message: "Permisos insuficientes",
				}
				mw.Logger.Warn("Acceso denegado por permisos", "permiso", permission, "ruta", r.URL.Path)
				w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`) // RFC 6750
				_ = utils.WriteJSON(w, http.StatusForbidden, payload)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
