package cache

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/config"
	"github.com/valkey-io/valkey-go"
)

// ErrCacheMiss indica que la llave no existe o ya expiró. No es una falla: el servicio debe
// calcular el valor y guardarlo.
var ErrCacheMiss = errors.New("la llave no está en la caché")

// Cache guarda valores serializados con tiempo de expiración. El servicio solo conoce esta
// interfaz, así que en las pruebas se reemplaza por una implementación en memoria.
type Cache interface {
	Get(ctx context.Context, key string) ([]byte, error)
	Set(ctx context.Context, key string, value []byte, ttl time.Duration) error
}

type ValkeyCache struct {
	client valkey.Client
}

// NewValkeyClient crea el cliente de Valkey. valkey-go abre la conexión al crearlo, así que si
// Valkey no responde la API no arranca (Kubernetes la reinicia hasta que la caché esté lista).
func NewValkeyClient(cfg config.CacheConfig) (valkey.Client, error) {
	client, err := valkey.NewClient(valkey.ClientOption{
		InitAddress: []string{cfg.Addr},
		Password:    cfg.Password,
		// La caché del lado del cliente (client-side caching) no aporta para un solo valor
		// que ya se guarda en Valkey; se desactiva para que el comportamiento sea predecible.
		DisableCache: true,
	})
	if err != nil {
		return nil, fmt.Errorf("[cache] no se pudo conectar con Valkey en %s: %w", cfg.Addr, err)
	}
	return client, nil
}

func NewValkeyCache(client valkey.Client) *ValkeyCache {
	return &ValkeyCache{client: client}
}

func (c *ValkeyCache) Get(ctx context.Context, key string) ([]byte, error) {
	value, err := c.client.Do(ctx, c.client.B().Get().Key(key).Build()).AsBytes()
	if valkey.IsValkeyNil(err) {
		return nil, ErrCacheMiss
	}
	if err != nil {
		return nil, fmt.Errorf("[cache] error al leer la llave %q: %w", key, err)
	}
	return value, nil
}

func (c *ValkeyCache) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	cmd := c.client.B().Set().Key(key).Value(valkey.BinaryString(value)).Ex(ttl).Build()
	if err := c.client.Do(ctx, cmd).Error(); err != nil {
		return fmt.Errorf("[cache] error al guardar la llave %q: %w", key, err)
	}
	return nil
}

// Name y Check implementan controllers.HealthChecker para el readiness probe.
func (c *ValkeyCache) Name() string {
	return "valkey"
}

func (c *ValkeyCache) Check(ctx context.Context) error {
	return c.client.Do(ctx, c.client.B().Ping().Build()).Error()
}
