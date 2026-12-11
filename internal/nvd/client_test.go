package nvd

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/config"
)

var testLogger = slog.New(slog.NewTextHandler(io.Discard, nil))

// newTestClient crea un cliente que apunta a un servidor de prueba en lugar de NVD.
func newTestClient(t *testing.T, apiKey string, handler http.HandlerFunc) *NVDClient {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	return NewNVDClient(config.NVDConfig{BaseURL: server.URL, APIKey: apiKey, Timeout: 5}, testLogger)
}

func TestCountBySeverity(t *testing.T) {
	client := newTestClient(t, "clave-de-prueba", func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("cvssV3Severity"); got != "CRITICAL" {
			t.Errorf("cvssV3Severity = %q, se esperaba CRITICAL", got)
		}
		if got := r.URL.Query().Get("resultsPerPage"); got != "1" {
			t.Errorf("resultsPerPage = %q, se esperaba 1", got)
		}
		if got := r.Header.Get("apiKey"); got != "clave-de-prueba" {
			t.Errorf("header apiKey = %q", got)
		}
		w.Write([]byte(`{"resultsPerPage":1,"startIndex":0,"totalResults":28941,"vulnerabilities":[]}`))
	})

	total, err := client.CountBySeverity(context.Background(), "CRITICAL")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if total != 28941 {
		t.Errorf("total = %d, se esperaba 28941", total)
	}
}

func TestCountTotalSinAPIKey(t *testing.T) {
	client := newTestClient(t, "", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := r.Header["Apikey"]; ok {
			t.Error("no se debe enviar el header apiKey si no hay key")
		}
		if r.URL.Query().Has("cvssV3Severity") {
			t.Error("el total no debe filtrar por severidad")
		}
		w.Write([]byte(`{"totalResults":339512}`))
	})

	total, err := client.CountTotal(context.Background())
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if total != 339512 {
		t.Errorf("total = %d, se esperaba 339512", total)
	}
}

func TestCountBySeveridadInvalida(t *testing.T) {
	llamado := false
	client := newTestClient(t, "", func(w http.ResponseWriter, r *http.Request) { llamado = true })

	_, err := client.CountBySeverity(context.Background(), "critical&apiKey=x")
	if !errors.Is(err, ErrInvalidSeverity) {
		t.Errorf("error = %v, se esperaba ErrInvalidSeverity", err)
	}
	if llamado {
		t.Error("no se debe llamar a NVD con una severidad inválida")
	}
}

func TestErroresDeNVD(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{name: "status 503", handler: func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }},
		{name: "status 403", handler: func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) }},
		{name: "JSON inválido", handler: func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"totalResults":`)) }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := newTestClient(t, "", tt.handler)

			_, err := client.CountTotal(context.Background())
			if !errors.Is(err, ErrNVDUnavailable) {
				t.Errorf("error = %v, se esperaba ErrNVDUnavailable", err)
			}
		})
	}
}
