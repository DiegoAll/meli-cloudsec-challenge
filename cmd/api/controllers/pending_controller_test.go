package controllers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/nvd"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/pkg/utils"
	"github.com/DiegoAll/meli-cloudsec-challenge/models"
	"github.com/DiegoAll/meli-cloudsec-challenge/services"
)

// fakePendingService reemplaza al servicio real y guarda el equipo recibido.
type fakePendingService struct {
	pending *models.PendingSummary
	err     error
	team    string
}

func (f *fakePendingService) GetPendingSummary(ctx context.Context, team string) (*models.PendingSummary, error) {
	f.team = team
	return f.pending, f.err
}

func TestGetPendingController(t *testing.T) {
	tests := []struct {
		name        string
		url         string
		service     *fakePendingService
		wantStatus  int
		wantMessage string
		wantTeam    string
	}{
		{name: "toda la organización", url: "/api/v1/vulnerabilities/pending", service: &fakePendingService{pending: &models.PendingSummary{Total: 997}}, wantStatus: http.StatusOK, wantMessage: "Resumen de vulnerabilidades pendientes por severidad"},
		{name: "por equipo", url: "/api/v1/vulnerabilities/pending?team=cloudsec", service: &fakePendingService{pending: &models.PendingSummary{Total: 999}}, wantStatus: http.StatusOK, wantMessage: "Resumen de vulnerabilidades pendientes por severidad", wantTeam: "cloudsec"},
		{name: "equipo no permitido", url: "/api/v1/vulnerabilities/pending?team=pepito", service: &fakePendingService{err: services.ErrTeamNotAllowed}, wantStatus: http.StatusBadRequest, wantMessage: "el equipo no está permitido", wantTeam: "pepito"},
		{name: "NVD no disponible", url: "/api/v1/vulnerabilities/pending", service: &fakePendingService{err: nvd.ErrNVDUnavailable}, wantStatus: http.StatusServiceUnavailable, wantMessage: "error interno del servidor"},
		{name: "error inesperado", url: "/api/v1/vulnerabilities/pending", service: &fakePendingService{err: errors.New("detalle interno")}, wantStatus: http.StatusInternalServerError, wantMessage: "error interno del servidor"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pc := NewPendingController(tt.service, testLogger)
			w := httptest.NewRecorder()

			pc.GetPending(w, httptest.NewRequest(http.MethodGet, tt.url, nil))

			if w.Code != tt.wantStatus {
				t.Errorf("status = %d; se esperaba %d", w.Code, tt.wantStatus)
			}
			var response utils.JSONResponse
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatalf("respuesta no es JSON: %v", err)
			}
			if response.Message != tt.wantMessage {
				t.Errorf("mensaje = %q; se esperaba %q", response.Message, tt.wantMessage)
			}
			if tt.service.team != tt.wantTeam {
				t.Errorf("equipo recibido = %q; se esperaba %q", tt.service.team, tt.wantTeam)
			}
		})
	}
}
