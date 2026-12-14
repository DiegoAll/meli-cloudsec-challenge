package nvd

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/config"
)

var testLogger = slog.New(slog.NewTextHandler(io.Discard, nil))

// newTestClient crea un cliente que apunta a un servidor de prueba en lugar de NVD.
func newTestClient(t *testing.T, apiKey string, handler http.HandlerFunc) *NVDClient {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	client := NewNVDClient(config.NVDConfig{BaseURL: server.URL, APIKey: apiKey, Timeout: 5}, nil, testLogger)
	client.baseDelay = time.Millisecond // Esperas cortas para que las pruebas no tarden
	client.maxRetryWait = 5 * time.Millisecond
	return client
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

func TestReintentos(t *testing.T) {
	tests := []struct {
		name       string
		statuses   []int // Respuesta de cada intento; el último se repite
		retryAfter string
		wantCalls  int32
		wantErr    bool
	}{
		{name: "503 y luego éxito", statuses: []int{503, 200}, wantCalls: 2},
		{name: "429 con Retry-After y luego éxito", statuses: []int{429, 200}, retryAfter: "1", wantCalls: 2},
		{name: "503 en todos los intentos", statuses: []int{503}, wantCalls: maxAttempts, wantErr: true},
		{name: "403 no se reintenta", statuses: []int{403}, wantCalls: 1, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls int32
			client := newTestClient(t, "", func(w http.ResponseWriter, r *http.Request) {
				n := atomic.AddInt32(&calls, 1)
				status := tt.statuses[len(tt.statuses)-1]
				if int(n) <= len(tt.statuses) {
					status = tt.statuses[n-1]
				}
				if status != http.StatusOK {
					if tt.retryAfter != "" {
						w.Header().Set("Retry-After", tt.retryAfter)
					}
					w.WriteHeader(status)
					return
				}
				w.Write([]byte(`{"totalResults":10}`))
			})

			_, err := client.CountTotal(context.Background())
			if tt.wantErr != (err != nil) {
				t.Fatalf("error = %v, se esperaba error: %v", err, tt.wantErr)
			}
			if got := atomic.LoadInt32(&calls); got != tt.wantCalls {
				t.Errorf("llamadas = %d, se esperaban %d", got, tt.wantCalls)
			}
		})
	}
}

func TestReintentoCanceladoPorContexto(t *testing.T) {
	client := newTestClient(t, "", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	client.baseDelay = time.Second // La espera es más larga que el contexto
	client.maxRetryWait = time.Second

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := client.CountTotal(ctx)
	if !errors.Is(err, ErrNVDUnavailable) {
		t.Errorf("error = %v, se esperaba ErrNVDUnavailable", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Error("la cancelación del contexto debe cortar la espera del reintento")
	}
}

func TestParseRetryAfter(t *testing.T) {
	future := time.Now().Add(10 * time.Second).UTC().Format(http.TimeFormat)

	tests := []struct {
		value   string
		wantMin time.Duration
		wantMax time.Duration
	}{
		{value: "", wantMin: 0, wantMax: 0},
		{value: "2", wantMin: 2 * time.Second, wantMax: 2 * time.Second},
		{value: "-1", wantMin: 0, wantMax: 0},
		{value: "abc", wantMin: 0, wantMax: 0},
		{value: future, wantMin: 8 * time.Second, wantMax: 10 * time.Second},
	}

	for _, tt := range tests {
		got := parseRetryAfter(tt.value)
		if got < tt.wantMin || got > tt.wantMax {
			t.Errorf("parseRetryAfter(%q) = %v, se esperaba entre %v y %v", tt.value, got, tt.wantMin, tt.wantMax)
		}
	}
}

func TestGetCVE(t *testing.T) {
	tests := []struct {
		name         string
		body         string
		wantSeverity string
		wantErr      error
	}{
		{
			name:         "v3.1 de NVD (Primary)",
			body:         `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2024-3094","metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseSeverity":"HIGH"}},{"type":"Primary","cvssData":{"baseSeverity":"CRITICAL"}}]}}}]}`,
			wantSeverity: "CRITICAL",
		},
		{
			name:         "solo v3.1 de otra fuente (Secondary)",
			body:         `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2024-3094","metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseSeverity":"HIGH"}}]}}}]}`,
			wantSeverity: "HIGH",
		},
		{
			name:         "solo v3.0",
			body:         `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2024-3094","metrics":{"cvssMetricV30":[{"type":"Primary","cvssData":{"baseSeverity":"MEDIUM"}}]}}}]}`,
			wantSeverity: "MEDIUM",
		},
		{
			name:         "sin métricas v3",
			body:         `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2024-3094","metrics":{}}}]}`,
			wantSeverity: SeverityUnknown,
		},
		{
			name:    "no existe en NVD",
			body:    `{"totalResults":0,"vulnerabilities":[]}`,
			wantErr: ErrCVENotFound,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := newTestClient(t, "", func(w http.ResponseWriter, r *http.Request) {
				if got := r.URL.Query().Get("cveId"); got != "CVE-2024-3094" {
					t.Errorf("cveId = %q, se esperaba CVE-2024-3094", got)
				}
				w.Write([]byte(tt.body))
			})

			info, err := client.GetCVE(context.Background(), "cve-2024-3094 ") // Se normaliza a mayúsculas y sin espacios
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("error = %v, se esperaba %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("error inesperado: %v", err)
			}
			if info.Severity != tt.wantSeverity || info.ID != "CVE-2024-3094" {
				t.Errorf("info = %+v, se esperaba severidad %s", info, tt.wantSeverity)
			}
		})
	}
}

func TestGetCVEIdentificadorInvalido(t *testing.T) {
	invalidos := []string{
		"",
		"CVE-2024-123",                  // menos de 4 dígitos
		"CVE-24-3094",                   // año incompleto
		"2024-3094",                     // sin prefijo
		"CVE-2024-3094&apiKey=x",        // intento de inyectar parámetros
		"CVE-2024-3094/../../otra-ruta", // intento de cambiar la ruta
		"https://evil.example.com",      // intento de SSRF
	}

	llamado := false
	client := newTestClient(t, "", func(w http.ResponseWriter, r *http.Request) { llamado = true })

	for _, id := range invalidos {
		if _, err := client.GetCVE(context.Background(), id); !errors.Is(err, ErrInvalidCVEID) {
			t.Errorf("GetCVE(%q): error = %v, se esperaba ErrInvalidCVEID", id, err)
		}
	}
	if llamado {
		t.Error("no se debe llamar a NVD con un identificador inválido")
	}
}
