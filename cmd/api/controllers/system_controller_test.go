package controllers

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
)

// testLogger descarta la salida para no ensuciar el resultado de las pruebas.
var testLogger = slog.New(slog.NewTextHandler(io.Discard, nil))

type fakeChecker struct {
	name string
	err  error
}

func (f fakeChecker) Name() string                    { return f.name }
func (f fakeChecker) Check(ctx context.Context) error { return f.err }

func TestLiveness(t *testing.T) {
	sc := NewSystemController(testLogger)
	w := httptest.NewRecorder()

	sc.Liveness(w, httptest.NewRequest(http.MethodGet, "/health/live", nil))

	if w.Code != http.StatusOK {
		t.Errorf("status = %d, se esperaba 200", w.Code)
	}
}

func TestReadiness(t *testing.T) {
	tests := []struct {
		name       string
		checkers   []HealthChecker
		wantStatus int
	}{
		{name: "sin dependencias", wantStatus: http.StatusOK},
		{name: "dependencias disponibles", checkers: []HealthChecker{fakeChecker{name: "postgres"}, fakeChecker{name: "valkey"}}, wantStatus: http.StatusOK},
		{name: "una dependencia caída", checkers: []HealthChecker{fakeChecker{name: "postgres"}, fakeChecker{name: "valkey", err: errors.New("connection refused")}}, wantStatus: http.StatusServiceUnavailable},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sc := NewSystemController(testLogger, tt.checkers...)
			w := httptest.NewRecorder()

			sc.Readiness(w, httptest.NewRequest(http.MethodGet, "/health/ready", nil))

			if w.Code != tt.wantStatus {
				t.Errorf("status = %d, se esperaba %d", w.Code, tt.wantStatus)
			}
		})
	}
}
