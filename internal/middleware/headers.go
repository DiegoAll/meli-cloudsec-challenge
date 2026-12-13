package middleware

import "net/http"

// SecurityHeaders es un middleware que agrega headers de seguridad a las respuestas: la política CSP
// recibida, nosniff para que el navegador no adivine tipos de contenido y no-referrer para no filtrar
// la URL a otros sitios.
func (mw *Middleware) SecurityHeaders(contentSecurityPolicy string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Security-Policy", contentSecurityPolicy)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "no-referrer")
			next.ServeHTTP(w, r)
		})
	}
}
