package token

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/config"
)

const (
	testIssuer   = "https://vuln-tracker.us.auth0.com/"
	testAudience = "https://vuln-tracker.api"
)

var testAuthConfig = config.AuthConfig{Issuer: testIssuer, Audience: testAudience}

func newTestKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("no se pudo generar la llave: %v", err)
	}
	return key
}

func validClaims() Claims {
	now := time.Now()
	return Claims{
		ClientID:    "cli",
		Permissions: []string{"read:vulnerabilities"},
		Team:        "cloudsec",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    testIssuer,
			Subject:   "auth0|123",
			Audience:  jwt.ClaimStrings{testAudience},
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(now),
			ID:        "jti-1",
		},
	}
}

// sign firma los claims con RS256 y el typ indicado, como lo haría Auth0.
func sign(t *testing.T, key *rsa.PrivateKey, claims Claims, typ string) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["typ"] = typ
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatalf("no se pudo firmar: %v", err)
	}
	return signed
}

func TestValidateAccessToken(t *testing.T) {
	key := newTestKey(t)
	otherKey := newTestKey(t)
	validator := NewJWTValidator(testAuthConfig, func(*jwt.Token) (any, error) { return &key.PublicKey, nil })

	expired := validClaims()
	expired.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Hour))
	noExp := validClaims()
	noExp.ExpiresAt = nil
	otherIssuer := validClaims()
	otherIssuer.Issuer = "https://otro.us.auth0.com/"
	otherAudience := validClaims()
	otherAudience.Audience = jwt.ClaimStrings{"https://otra.api"}
	noSubject := validClaims()
	noSubject.Subject = ""

	// HS256 firmado con la llave pública como secreto: la clásica confusión de algoritmo
	hsToken := jwt.NewWithClaims(jwt.SigningMethodHS256, validClaims())
	hsToken.Header["typ"] = "at+jwt"
	hsSigned, _ := hsToken.SignedString([]byte("llave-publica-como-secreto"))

	// alg none
	noneToken := jwt.NewWithClaims(jwt.SigningMethodNone, validClaims())
	noneToken.Header["typ"] = "at+jwt"
	noneSigned, _ := noneToken.SignedString(jwt.UnsafeAllowNoneSignatureType)

	tests := []struct {
		name    string
		token   string
		wantErr bool
	}{
		{name: "token válido", token: sign(t, key, validClaims(), "at+jwt")},
		{name: "ID token (typ JWT)", token: sign(t, key, validClaims(), "JWT"), wantErr: true},
		{name: "firmado con otra llave", token: sign(t, otherKey, validClaims(), "at+jwt"), wantErr: true},
		{name: "vencido", token: sign(t, key, expired, "at+jwt"), wantErr: true},
		{name: "sin exp", token: sign(t, key, noExp, "at+jwt"), wantErr: true},
		{name: "otro emisor", token: sign(t, key, otherIssuer, "at+jwt"), wantErr: true},
		{name: "otra audiencia", token: sign(t, key, otherAudience, "at+jwt"), wantErr: true},
		{name: "sin sub", token: sign(t, key, noSubject, "at+jwt"), wantErr: true},
		{name: "algoritmo HS256", token: hsSigned, wantErr: true},
		{name: "algoritmo none", token: noneSigned, wantErr: true},
		{name: "texto cualquiera", token: "no.es.un-token", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims, err := validator.ValidateAccessToken(tt.token)
			if tt.wantErr {
				if !errors.Is(err, ErrInvalidToken) {
					t.Fatalf("error = %v; se esperaba ErrInvalidToken", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("error inesperado: %v", err)
			}
			if claims.Subject != "auth0|123" || claims.Team != "cloudsec" || claims.ClientID != "cli" {
				t.Errorf("claims inesperados: %+v", claims)
			}
		})
	}
}

func TestExtractJWTToken(t *testing.T) {
	validator := NewJWTValidator(testAuthConfig, nil)

	tests := []struct {
		name    string
		header  string
		want    string
		wantErr bool
	}{
		{name: "Bearer correcto", header: "Bearer abc.def.ghi", want: "abc.def.ghi"},
		{name: "esquema en minúsculas", header: "bearer abc.def.ghi", want: "abc.def.ghi"},
		{name: "sin header", header: "", wantErr: true},
		{name: "otro esquema", header: "Basic dXNlcjpwYXNz", wantErr: true},
		{name: "Bearer sin token", header: "Bearer ", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			if tt.header != "" {
				r.Header.Set("Authorization", tt.header)
			}
			got, err := validator.ExtractJWTToken(r)
			if tt.wantErr != (err != nil) || got != tt.want {
				t.Errorf("token = %q, error = %v", got, err)
			}
		})
	}
}

func TestHasPermission(t *testing.T) {
	claims := &Claims{Permissions: []string{"read:vulnerabilities"}, Scope: "write:remediations"}
	if !claims.HasPermission("read:vulnerabilities") || !claims.HasPermission("write:remediations") {
		t.Error("debía encontrar los permisos en permissions y en scope")
	}
	if claims.HasPermission("admin") {
		t.Error("no debía tener el permiso admin")
	}
}
