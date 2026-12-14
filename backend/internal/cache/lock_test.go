package cache

import (
	"testing"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/config"
	"github.com/valkey-io/valkey-go/valkeylock"
)

// valkeylock.Locker debe cumplir la interfaz Locker; si cambia su firma, esto no compila.
var _ Locker = (valkeylock.Locker)(nil)

func TestNewValkeyLockerSinServidor(t *testing.T) {
	_, err := NewValkeyLocker(config.CacheConfig{Addr: "127.0.0.1:1", Password: "clave"})
	if err == nil {
		t.Fatal("se esperaba un error de conexión y no hubo")
	}
}
