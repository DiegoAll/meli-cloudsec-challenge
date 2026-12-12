package token

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/config"
)

// TeamClaim es el claim propio con el equipo del usuario. Lo agrega una Action de Auth0 desde
// app_metadata, que solo puede modificar un administrador. Lleva espacio de nombres (una URL)
// para no chocar con claims estándar.
const TeamClaim = "https://vuln-tracker/team"

// Tipo de token exigido por RFC 9068. Evita que un ID token (también firmado por Auth0) se use
// como access token.
const accessTokenType = "at+jwt"

// Tolerancia para diferencias de reloj entre Auth0 y la API al validar exp, nbf e iat.
const clockLeeway = 30 * time.Second

var (
	ErrMissingToken = errors.New("falta el header Authorization con un token Bearer")
	ErrInvalidToken = errors.New("token inválido")
)

// Claims son los claims del access token que usa la API (RFC 7519 y RFC 9068).
type Claims struct {
	ClientID    string   `json:"client_id"`   // Aplicación que pidió el token (RFC 9068)
	Scope       string   `json:"scope"`       // Permisos separados por espacio (RFC 9068)
	Permissions []string `json:"permissions"` // Permisos de RBAC de Auth0
	Team        string   `json:"https://vuln-tracker/team"`
	jwt.RegisteredClaims
}

// HasPermission indica si el token trae el permiso, en el claim permissions o en scope.
func (c *Claims) HasPermission(permission string) bool {
	return slices.Contains(c.Permissions, permission) || slices.Contains(strings.Fields(c.Scope), permission)
}

// TokenValidator valida access tokens. Los controladores y el middleware dependen de esta
// interfaz, así se reemplaza en las pruebas.
type TokenValidator interface {
	ExtractJWTToken(r *http.Request) (string, error)
	ValidateAccessToken(tokenString string) (*Claims, error)
}

// JWTValidator verifica tokens emitidos por Auth0. Solo tiene llaves públicas: no puede firmar.
type JWTValidator struct {
	parser  *jwt.Parser
	keyfunc jwt.Keyfunc
}

// NewJWTValidator recibe la función que entrega la llave pública según el kid del token. En
// producción viene del JWKS de Auth0 (keyfunc, con rotación automática); en las pruebas, de
// una llave generada en memoria.
func NewJWTValidator(cfg config.AuthConfig, keyfunc jwt.Keyfunc) *JWTValidator {
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256"}), // Evita "none" y la confusión con HS256
		jwt.WithIssuer(cfg.Issuer),
		jwt.WithAudience(cfg.Audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(clockLeeway),
	)
	return &JWTValidator{parser: parser, keyfunc: keyfunc}
}

// ExtractJWTToken toma el token del header "Authorization: Bearer <token>" (RFC 6750).
func (v *JWTValidator) ExtractJWTToken(r *http.Request) (string, error) {
	header := r.Header.Get("Authorization")
	scheme, tokenString, found := strings.Cut(header, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(tokenString) == "" {
		return "", ErrMissingToken
	}
	return strings.TrimSpace(tokenString), nil
}

// ValidateAccessToken verifica firma, algoritmo, tipo, emisor, audiencia y fechas del token.
// El detalle del rechazo va en el error para el log; al cliente solo se le dice que es inválido.
func (v *JWTValidator) ValidateAccessToken(tokenString string) (*Claims, error) {
	claims := &Claims{}
	token, err := v.parser.ParseWithClaims(tokenString, claims, v.keyfunc)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}

	if typ, _ := token.Header["typ"].(string); !strings.EqualFold(typ, accessTokenType) {
		return nil, fmt.Errorf("%w: tipo %q, se esperaba %q", ErrInvalidToken, typ, accessTokenType)
	}
	if claims.Subject == "" {
		return nil, fmt.Errorf("%w: falta el claim sub", ErrInvalidToken)
	}

	return claims, nil
}
