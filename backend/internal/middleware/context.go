package middleware

import (
	"context"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/pkg/token"
)

// contextKey es un tipo propio para las llaves del contexto. Con un string ("userClaims"), otro
// paquete podría usar el mismo texto y pisar el valor.
type contextKey string

const (
	userClaimsKey contextKey = "userClaims"
	auditEntryKey contextKey = "auditEntry"
)

// ClaimsFromContext retorna los claims que AuthTokenMiddleware dejó en el contexto.
func ClaimsFromContext(ctx context.Context) (*token.Claims, bool) {
	userClaims, ok := ctx.Value(userClaimsKey).(*token.Claims)
	return userClaims, ok && userClaims != nil
}

// WithClaims agrega claims al contexto. Lo usan las pruebas de los controladores.
func WithClaims(ctx context.Context, userClaims *token.Claims) context.Context {
	return context.WithValue(ctx, userClaimsKey, userClaims)
}

// auditEntryFromContext retorna el registro de auditoría que AuditLog dejó en el contexto.
func auditEntryFromContext(ctx context.Context) (*auditEntry, bool) {
	entry, ok := ctx.Value(auditEntryKey).(*auditEntry)
	return entry, ok && entry != nil
}
