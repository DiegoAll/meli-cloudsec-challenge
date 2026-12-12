package controllers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/nvd"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/pkg/utils"
	"github.com/DiegoAll/meli-cloudsec-challenge/models"
	"github.com/DiegoAll/meli-cloudsec-challenge/services"
)

// fakeRemediationService reemplaza al servicio real en las pruebas del controlador.
type fakeRemediationService struct {
	finding *models.Finding
	created bool
	err     error
	called  bool
}

func (f *fakeRemediationService) RegisterRemediation(ctx context.Context, payload models.RemediationPayload) (*models.Finding, bool, error) {
	f.called = true
	return f.finding, f.created, f.err
}

func TestRegisterRemediationController(t *testing.T) {
	finding := &models.Finding{ID: "id-1", CVEID: "CVE-2024-3094", Team: "cloudsec", Severity: "CRITICAL", Status: models.FindingStatusRemediated}
	validBody := `{"cve_id": "CVE-2024-3094", "team": "cloudsec"}`

	tests := []struct {
		name        string
		body        string
		service     *fakeRemediationService
		wantStatus  int
		wantMessage string
		wantCalled  bool
	}{
		{name: "creada", body: validBody, service: &fakeRemediationService{finding: finding, created: true}, wantStatus: http.StatusCreated, wantMessage: "Vulnerabilidad remediada registrada", wantCalled: true},
		{name: "ya registrada", body: validBody, service: &fakeRemediationService{finding: finding}, wantStatus: http.StatusOK, wantMessage: "La vulnerabilidad ya estaba registrada como remediada", wantCalled: true},
		{name: "JSON inválido", body: `{"cve_id":`, service: &fakeRemediationService{}, wantStatus: http.StatusBadRequest, wantMessage: "formato JSON inválido"},
		{name: "campo no permitido", body: `{"cve_id": "CVE-2024-3094", "team": "cloudsec", "status": "OPEN"}`, service: &fakeRemediationService{}, wantStatus: http.StatusBadRequest, wantMessage: "campo no permitido"},
		{name: "faltan campos", body: `{"cve_id": "CVE-2024-3094"}`, service: &fakeRemediationService{}, wantStatus: http.StatusBadRequest, wantMessage: "los campos cve_id y team son obligatorios"},
		{name: "equipo no permitido", body: validBody, service: &fakeRemediationService{err: services.ErrTeamNotAllowed}, wantStatus: http.StatusBadRequest, wantMessage: "el equipo no está permitido", wantCalled: true},
		{name: "formato de CVE inválido", body: validBody, service: &fakeRemediationService{err: nvd.ErrInvalidCVEID}, wantStatus: http.StatusBadRequest, wantMessage: "formato válido", wantCalled: true},
		{name: "no existe en NVD", body: validBody, service: &fakeRemediationService{err: nvd.ErrCVENotFound}, wantStatus: http.StatusNotFound, wantMessage: "el CVE no existe en NIST NVD", wantCalled: true},
		{name: "NVD no disponible", body: validBody, service: &fakeRemediationService{err: nvd.ErrNVDUnavailable}, wantStatus: http.StatusServiceUnavailable, wantMessage: "error interno del servidor", wantCalled: true},
		{name: "error inesperado", body: validBody, service: &fakeRemediationService{err: errors.New("detalle interno")}, wantStatus: http.StatusInternalServerError, wantMessage: "error interno del servidor", wantCalled: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rc := NewRemediationController(tt.service, testLogger)
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/api/v1/vulnerabilities/remediated", strings.NewReader(tt.body))

			rc.RegisterRemediation(w, r)

			if w.Code != tt.wantStatus {
				t.Errorf("status = %d; se esperaba %d", w.Code, tt.wantStatus)
			}
			var response utils.JSONResponse
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatalf("respuesta no es JSON: %v", err)
			}
			if !strings.Contains(response.Message, tt.wantMessage) {
				t.Errorf("mensaje = %q; se esperaba que contuviera %q", response.Message, tt.wantMessage)
			}
			if tt.service.called != tt.wantCalled {
				t.Errorf("servicio llamado = %v; se esperaba %v", tt.service.called, tt.wantCalled)
			}
		})
	}
}
