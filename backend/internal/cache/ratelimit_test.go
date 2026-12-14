package cache

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/config"
	"github.com/valkey-io/valkey-go/valkeylimiter"
)

// fakeLimiterClient reemplaza a valkeylimiter.RateLimiterClient, que es una interfaz.
type fakeLimiterClient struct {
	valkeylimiter.RateLimiterClient // Los métodos que no se usan quedan sin implementar
	result                          valkeylimiter.Result
	err                             error
	identifier                      string
	hasDeadline                     bool
	closed                          bool
}

func (f *fakeLimiterClient) Allow(ctx context.Context, identifier string, _ ...valkeylimiter.RateLimitOption) (valkeylimiter.Result, error) {
	f.identifier = identifier
	_, f.hasDeadline = ctx.Deadline()
	return f.result, f.err
}

func (f *fakeLimiterClient) Close() {
	f.closed = true
}

func TestRateLimiterAllow(t *testing.T) {
	tests := []struct {
		name     string
		result   valkeylimiter.Result
		err      error
		wantWait time.Duration
		wantErr  bool
	}{
		{name: "turno disponible", result: valkeylimiter.Result{Allowed: true, RetryAfter: -1}},
		{name: "cupo agotado", result: valkeylimiter.Result{RetryAfter: 2 * time.Second}, wantWait: 2 * time.Second},
		{name: "cupo agotado sin espera", result: valkeylimiter.Result{RetryAfter: 0}, wantWait: minRetryAfter},
		{name: "Valkey no responde", err: errors.New("conexión rechazada"), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeLimiterClient{result: tt.result, err: tt.err}
			limiter := newValkeyRateLimiter(fake, "nvd")

			wait, err := limiter.Allow(context.Background())
			if tt.wantErr != (err != nil) {
				t.Fatalf("error = %v; se esperaba error: %v", err, tt.wantErr)
			}
			if wait != tt.wantWait {
				t.Errorf("espera = %v; se esperaba %v", wait, tt.wantWait)
			}
			if fake.identifier != "nvd" || !fake.hasDeadline {
				t.Errorf("identificador = %q, con plazo = %v", fake.identifier, fake.hasDeadline)
			}
		})
	}
}

func TestRateLimiterClose(t *testing.T) {
	fake := &fakeLimiterClient{}
	newValkeyRateLimiter(fake, "nvd").Close()
	if !fake.closed {
		t.Error("Close no cerró el cliente del limitador")
	}
}

func TestNewValkeyRateLimiterSinServidor(t *testing.T) {
	_, err := NewValkeyRateLimiter(config.CacheConfig{Addr: "127.0.0.1:1", Password: "clave"}, "nvd", 40, 30*time.Second, 5)
	if err == nil {
		t.Fatal("se esperaba un error de conexión y no hubo")
	}
}
