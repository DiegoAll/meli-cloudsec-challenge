package cache

import (
	"context"
	"fmt"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/config"
	"github.com/valkey-io/valkey-go"
	"github.com/valkey-io/valkey-go/valkeylock"
)

// Locker es un candado distribuido entre réplicas. WithContext espera hasta obtener el candado
// (o hasta que se cancele ctx); la función retornada lo libera. El contexto retornado se cancela
// solo si el candado se pierde, por ejemplo si Valkey se cae.
// valkeylock.Locker ya cumple esta interfaz, así que no hace falta código propio para el candado.
type Locker interface {
	WithContext(ctx context.Context, name string) (context.Context, context.CancelFunc, error)
}

// NewValkeyLocker crea el candado con valkeylock. Usa su propia conexión porque necesita
// client tracking para enterarse, sin sondear, de cuándo se libera el candado.
func NewValkeyLocker(cfg config.CacheConfig) (valkeylock.Locker, error) {
	locker, err := valkeylock.NewLocker(valkeylock.LockerOption{
		ClientOption: valkey.ClientOption{
			InitAddress: []string{cfg.Addr},
			Password:    cfg.Password,
		},
		KeyPrefix: "vuln-tracker:lock",
		// Un solo nodo de Valkey: basta con una llave (con varios nodos se usaría mayoría)
		KeyMajority: 1,
		// NOLOOP evita notificaciones de las propias escrituras; requiere Valkey 7.0.5 o superior
		NoLoopTracking: true,
	})
	if err != nil {
		return nil, fmt.Errorf("[cache] no se pudo crear el candado en %s: %w", cfg.Addr, err)
	}
	return locker, nil
}
