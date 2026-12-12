package nvd

import (
	"context"
	"fmt"
	"time"
)

// RateLimiter reparte el cupo de peticiones a NVD entre todas las réplicas de la API.
// Allow consume un turno si hay disponible y retorna 0; si no, retorna cuánto esperar.
type RateLimiter interface {
	Allow(ctx context.Context) (time.Duration, error)
}

// RatePolicy es el cupo que se le pide al limitador: Limit peticiones por Window, con una
// ráfaga inicial de Burst.
type RatePolicy struct {
	Limit  int
	Window time.Duration
	Burst  int
}

// RatePolicyFor retorna el cupo según haya o no API key. NVD permite 50 peticiones por cada
// 30 s con API key y 5 sin ella, contadas en una ventana móvil.
//
// El limitador usa GCRA: deja pasar una ráfaga de Burst y luego reparte el resto a ritmo
// constante, así que en cualquier ventana de 30 s pasan como máximo Burst + el ritmo de esa ventana.
//   - Con API key: ráfaga de 5 (las consultas paralelas del resumen) + 40 por 30 s = 45, por
//     debajo de los 50 de NVD.
//   - Sin API key: ráfaga de 5 + 1 cada 60 s. En 30 s nunca pasan más de 5.
func RatePolicyFor(apiKey string) RatePolicy {
	if apiKey != "" {
		return RatePolicy{Limit: 40, Window: 30 * time.Second, Burst: 5}
	}
	return RatePolicy{Limit: 1, Window: 60 * time.Second, Burst: 5}
}

// noLimit se usa cuando no se inyecta un limitador (por ejemplo, en pruebas).
type noLimit struct{}

func (noLimit) Allow(ctx context.Context) (time.Duration, error) {
	return 0, nil
}

// waitForSlot espera un turno del limitador antes de llamar a NVD. Si el limitador falla (Valkey
// caído) se deja pasar la petición: NVD tiene su propio límite y responde 429, que el cliente
// ya reintenta respetando Retry-After. Así una caída de Valkey no deja a la API sin NVD.
func (c *NVDClient) waitForSlot(ctx context.Context) error {
	for {
		wait, err := c.limiter.Allow(ctx)
		if err != nil {
			c.logger.Warn("Limitador de NVD no disponible, se continúa sin él", "error", err)
			return nil
		}
		if wait <= 0 {
			return nil
		}

		c.logger.Info("Cupo de NVD agotado, esperando turno", "espera", wait.String())
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: cupo de peticiones agotado: %v", ErrNVDUnavailable, ctx.Err())
		case <-time.After(wait):
		}
	}
}
