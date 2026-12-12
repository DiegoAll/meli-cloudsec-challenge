package nvd

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// fakeLimiter responde con la secuencia de esperas indicada; err simula Valkey caído.
type fakeLimiter struct {
	waits []time.Duration
	err   error
	calls atomic.Int32
}

func (f *fakeLimiter) Allow(ctx context.Context) (time.Duration, error) {
	n := int(f.calls.Add(1)) - 1
	if f.err != nil {
		return 0, f.err
	}
	if n < len(f.waits) {
		return f.waits[n], nil
	}
	return 0, nil
}

func countHandler(hits *atomic.Int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte(`{"totalResults": 7}`))
	}
}

func TestLimitadorEsperaTurno(t *testing.T) {
	var hits atomic.Int32
	client := newTestClient(t, "", countHandler(&hits))
	limiter := &fakeLimiter{waits: []time.Duration{20 * time.Millisecond, 20 * time.Millisecond}}
	client.limiter = limiter

	start := time.Now()
	total, err := client.CountTotal(context.Background())
	if err != nil || total != 7 {
		t.Fatalf("total = %d, error = %v", total, err)
	}
	// Dos esperas y luego el turno: tres consultas al limitador y una sola petición a NVD
	if limiter.calls.Load() != 3 || hits.Load() != 1 {
		t.Errorf("limitador = %d llamadas, NVD = %d peticiones", limiter.calls.Load(), hits.Load())
	}
	if time.Since(start) < 40*time.Millisecond {
		t.Error("no se respetó la espera del limitador")
	}
}

func TestLimitadorCaido(t *testing.T) {
	var hits atomic.Int32
	client := newTestClient(t, "", countHandler(&hits))
	client.limiter = &fakeLimiter{err: errors.New("conexión rechazada")}

	// Sin limitador la petición pasa igual
	if _, err := client.CountTotal(context.Background()); err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if hits.Load() != 1 {
		t.Errorf("NVD recibió %d peticiones; se esperaba 1", hits.Load())
	}
}

func TestLimitadorCanceladoPorContexto(t *testing.T) {
	var hits atomic.Int32
	client := newTestClient(t, "", countHandler(&hits))
	client.limiter = &fakeLimiter{waits: []time.Duration{time.Minute}}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	_, err := client.CountTotal(ctx)
	if !errors.Is(err, ErrNVDUnavailable) {
		t.Errorf("error = %v; se esperaba ErrNVDUnavailable", err)
	}
	if hits.Load() != 0 {
		t.Errorf("NVD recibió %d peticiones; no debía recibir ninguna", hits.Load())
	}
}

func TestRatePolicyFor(t *testing.T) {
	// En cualquier ventana de 30 s: ráfaga + ritmo de esa ventana, por debajo del límite de NVD
	maxIn30s := func(p RatePolicy) float64 {
		return float64(p.Burst) + float64(p.Limit)*(30*time.Second).Seconds()/p.Window.Seconds()
	}

	if got := maxIn30s(RatePolicyFor("clave")); got > 50 {
		t.Errorf("con API key pasan hasta %.1f peticiones en 30 s; NVD permite 50", got)
	}
	if got := RatePolicyFor(""); got.Burst > 5 || got.Window < 30*time.Second {
		t.Errorf("sin API key la política %+v puede superar las 5 peticiones en 30 s de NVD", got)
	}
}
