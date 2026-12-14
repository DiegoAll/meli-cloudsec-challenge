package cache

import (
	"context"
	"fmt"
	"time"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/config"
	"github.com/valkey-io/valkey-go"
	"github.com/valkey-io/valkey-go/valkeylimiter"
)

// Espera mínima cuando el limitador niega el turno sin indicar cuánto esperar.
const minRetryAfter = 50 * time.Millisecond

// ValkeyRateLimiter es un limitador de peticiones compartido entre réplicas, implementado con
// valkeylimiter (algoritmo GCRA ejecutado de forma atómica dentro de Valkey).
type ValkeyRateLimiter struct {
	limiter valkeylimiter.RateLimiterClient
	name    string
	timeout time.Duration
}

// NewValkeyRateLimiter crea un limitador con nombre propio (por ejemplo, "nvd") que deja pasar
// limit peticiones por window, con una ráfaga inicial de burst.
func NewValkeyRateLimiter(cfg config.CacheConfig, name string, limit int, window time.Duration, burst int) (*ValkeyRateLimiter, error) {
	limiter, err := valkeylimiter.NewRateLimiter(valkeylimiter.RateLimiterOption{
		ClientOption: valkey.ClientOption{
			InitAddress:  []string{cfg.Addr},
			Password:     cfg.Password,
			DisableCache: true,
		},
		KeyPrefix: "vuln-tracker:ratelimit",
		Limit:     limit,
		Window:    window,
		Burst:     burst,
		// GCRA reparte el cupo a ritmo constante; la ventana fija permitiría el doble de
		// peticiones en el cambio de ventana y NVD cuenta con ventana móvil
		Algorithm: valkeylimiter.AlgorithmGCRA,
	})
	if err != nil {
		return nil, fmt.Errorf("[cache] no se pudo crear el limitador %q en %s: %w", name, cfg.Addr, err)
	}
	return newValkeyRateLimiter(limiter, name), nil
}

func newValkeyRateLimiter(limiter valkeylimiter.RateLimiterClient, name string) *ValkeyRateLimiter {
	return &ValkeyRateLimiter{limiter: limiter, name: name, timeout: operationTimeout}
}

// Allow cumple nvd.RateLimiter: consume un turno o retorna cuánto esperar.
func (l *ValkeyRateLimiter) Allow(ctx context.Context) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, l.timeout)
	defer cancel()

	result, err := l.limiter.Allow(ctx, l.name)
	if err != nil {
		return 0, fmt.Errorf("[cache] error en el limitador %q: %w", l.name, err)
	}
	if result.Allowed {
		return 0, nil
	}
	if result.RetryAfter < minRetryAfter {
		return minRetryAfter, nil
	}
	return result.RetryAfter, nil
}

func (l *ValkeyRateLimiter) Close() {
	l.limiter.Close()
}
