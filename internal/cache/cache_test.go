package cache

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/config"
	"github.com/valkey-io/valkey-go"
	"github.com/valkey-io/valkey-go/mock"
	"go.uber.org/mock/gomock"
)

func TestGet(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name      string
		reply     valkey.ValkeyResult
		wantValue string
		wantMiss  bool
		wantErr   bool
	}{
		{name: "llave encontrada", reply: mock.Result(mock.ValkeyBlobString(`{"total":10}`)), wantValue: `{"total":10}`},
		{name: "llave inexistente", reply: mock.Result(mock.ValkeyNil()), wantMiss: true, wantErr: true},
		{name: "Valkey no responde", reply: mock.ErrorResult(errors.New("conexión rechazada")), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			client := mock.NewClient(ctrl)
			cache := NewValkeyCache(client)

			client.EXPECT().Do(gomock.Any(), mock.Match("GET", "resumen")).Return(tt.reply)

			value, err := cache.Get(ctx, "resumen")
			if tt.wantErr != (err != nil) {
				t.Fatalf("error = %v; se esperaba error: %v", err, tt.wantErr)
			}
			if errors.Is(err, ErrCacheMiss) != tt.wantMiss {
				t.Fatalf("ErrCacheMiss = %v; se esperaba %v", errors.Is(err, ErrCacheMiss), tt.wantMiss)
			}
			if string(value) != tt.wantValue {
				t.Errorf("valor = %q; se esperaba %q", value, tt.wantValue)
			}
		})
	}
}

func TestSet(t *testing.T) {
	ctx := context.Background()
	ctrl := gomock.NewController(t)
	client := mock.NewClient(ctrl)
	cache := NewValkeyCache(client)

	// El TTL se envía en segundos con EX
	client.EXPECT().Do(gomock.Any(), mock.Match("SET", "resumen", `{"total":10}`, "EX", "3600")).Return(mock.Result(mock.ValkeyString("OK")))
	if err := cache.Set(ctx, "resumen", []byte(`{"total":10}`), time.Hour); err != nil {
		t.Fatalf("error inesperado: %v", err)
	}

	client.EXPECT().Do(gomock.Any(), mock.Match("SET", "resumen", "x", "EX", "60")).Return(mock.ErrorResult(errors.New("sin memoria")))
	if err := cache.Set(ctx, "resumen", []byte("x"), time.Minute); err == nil {
		t.Fatal("se esperaba un error y no hubo")
	}
}

func TestCheck(t *testing.T) {
	ctx := context.Background()
	ctrl := gomock.NewController(t)
	client := mock.NewClient(ctrl)
	cache := NewValkeyCache(client)

	if cache.Name() != "valkey" {
		t.Errorf("Name() = %q; se esperaba valkey", cache.Name())
	}

	client.EXPECT().Do(ctx, mock.Match("PING")).Return(mock.Result(mock.ValkeyString("PONG")))
	if err := cache.Check(ctx); err != nil {
		t.Fatalf("error inesperado: %v", err)
	}

	client.EXPECT().Do(ctx, mock.Match("PING")).Return(mock.ErrorResult(errors.New("conexión rechazada")))
	if err := cache.Check(ctx); err == nil {
		t.Fatal("se esperaba un error y no hubo")
	}
}

func TestNewValkeyClientSinServidor(t *testing.T) {
	// Puerto sin ningún servicio: el cliente debe fallar al crearse y no al primer uso
	_, err := NewValkeyClient(config.CacheConfig{Addr: "127.0.0.1:1", Password: "clave"})
	if err == nil {
		t.Fatal("se esperaba un error de conexión y no hubo")
	}
}

func TestGetRespetaElTimeout(t *testing.T) {
	ctrl := gomock.NewController(t)
	client := mock.NewClient(ctrl)
	cache := NewValkeyCache(client)

	// Cada operación debe llevar un plazo propio aunque el contexto de la petición no tenga
	client.EXPECT().Do(gomock.Any(), mock.Match("GET", "resumen")).DoAndReturn(
		func(ctx context.Context, _ any) valkey.ValkeyResult {
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > operationTimeout {
				t.Errorf("la operación no tiene un plazo de %v", operationTimeout)
			}
			return mock.Result(mock.ValkeyNil())
		})

	if _, err := cache.Get(context.Background(), "resumen"); !errors.Is(err, ErrCacheMiss) {
		t.Errorf("error = %v; se esperaba ErrCacheMiss", err)
	}
}
