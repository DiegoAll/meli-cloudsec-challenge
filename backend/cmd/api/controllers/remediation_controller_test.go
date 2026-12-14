package controllers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/middleware"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/nvd"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/pkg/token"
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
	// Equipo y persona con los que el controlador llamó al servicio
	team         string
	remediatedBy string
	listing      fakeListResult
}

// Resultado y argumentos del listado (FR-006)
type fakeListResult struct {
	list   *models.RemediationList
	err    error
	called bool
	team   string
	limit  int
	offset int
}

func (f *fakeRemediationService) RegisterRemediation(ctx context.Context, team, remediatedBy string, payload models.RemediationPayload) (*models.Finding, bool, error) {
	f.called = true
	f.team = team
	f.remediatedBy = remediatedBy
	return f.finding, f.created, f.err
}

func (f *fakeRemediationService) ListRemediations(ctx context.Context, team string, limit, offset int) (*models.RemediationList, error) {
	f.listing.called = true
	f.listing.team, f.listing.limit, f.listing.offset = team, limit, offset
	return f.listing.list, f.listing.err
}

func TestRegisterRemediationController(t *testing.T) {
	finding := &models.Finding{ID: "id-1", CVEID: "CVE-2024-3094", Team: "cloudsec", Severity: "CRITICAL", Status: models.FindingStatusRemediated}
	validBody := `{"cve_id": "CVE-2024-3094"}`
	validClaims := &token.Claims{Team: "cloudsec"}
	validClaims.Subject = "google-oauth2|123456"
	noTeamClaims := &token.Claims{}
	noTeamClaims.Subject = "Z4wYeCAAICs9qIqNvY9Vm7OnTpcRIxGs@clients"

	tests := []struct {
		name        string
		body        string
		claims      *token.Claims // nil: la petición llega sin claims en el contexto
		service     *fakeRemediationService
		wantStatus  int
		wantMessage string
		wantCalled  bool
	}{
		{name: "creada", body: validBody, claims: validClaims, service: &fakeRemediationService{finding: finding, created: true}, wantStatus: http.StatusCreated, wantMessage: "Vulnerabilidad remediada registrada", wantCalled: true},
		{name: "ya registrada", body: validBody, claims: validClaims, service: &fakeRemediationService{finding: finding}, wantStatus: http.StatusOK, wantMessage: "La vulnerabilidad ya estaba registrada como remediada", wantCalled: true},
		{name: "sin claims en el contexto", body: validBody, service: &fakeRemediationService{}, wantStatus: http.StatusUnauthorized, wantMessage: "autenticación requerida"},
		{name: "token sin equipo", body: validBody, claims: noTeamClaims, service: &fakeRemediationService{}, wantStatus: http.StatusForbidden, wantMessage: "el token no tiene un equipo asignado"},
		{name: "equipo en el body", body: `{"cve_id": "CVE-2024-3094", "team": "websec"}`, claims: validClaims, service: &fakeRemediationService{}, wantStatus: http.StatusBadRequest, wantMessage: "campo no permitido"},
		{name: "JSON inválido", body: `{"cve_id":`, claims: validClaims, service: &fakeRemediationService{}, wantStatus: http.StatusBadRequest, wantMessage: "formato JSON inválido"},
		{name: "campo no permitido", body: `{"cve_id": "CVE-2024-3094", "status": "OPEN"}`, claims: validClaims, service: &fakeRemediationService{}, wantStatus: http.StatusBadRequest, wantMessage: "campo no permitido"},
		{name: "falta cve_id", body: `{}`, claims: validClaims, service: &fakeRemediationService{}, wantStatus: http.StatusBadRequest, wantMessage: "el campo cve_id es obligatorio"},
		{name: "equipo del token no permitido", body: validBody, claims: validClaims, service: &fakeRemediationService{err: services.ErrTeamNotAllowed}, wantStatus: http.StatusForbidden, wantMessage: "el equipo del token no está permitido", wantCalled: true},
		{name: "formato de CVE inválido", body: validBody, claims: validClaims, service: &fakeRemediationService{err: nvd.ErrInvalidCVEID}, wantStatus: http.StatusBadRequest, wantMessage: "formato válido", wantCalled: true},
		{name: "no existe en NVD", body: validBody, claims: validClaims, service: &fakeRemediationService{err: nvd.ErrCVENotFound}, wantStatus: http.StatusNotFound, wantMessage: "el CVE no existe en NIST NVD", wantCalled: true},
		{name: "NVD no disponible", body: validBody, claims: validClaims, service: &fakeRemediationService{err: nvd.ErrNVDUnavailable}, wantStatus: http.StatusServiceUnavailable, wantMessage: "error interno del servidor", wantCalled: true},
		{name: "error inesperado", body: validBody, claims: validClaims, service: &fakeRemediationService{err: errors.New("detalle interno")}, wantStatus: http.StatusInternalServerError, wantMessage: "error interno del servidor", wantCalled: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rc := NewRemediationController(tt.service, testLogger)
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/api/v1/vulnerabilities/remediated", strings.NewReader(tt.body))
			if tt.claims != nil {
				r = r.WithContext(middleware.WithClaims(r.Context(), tt.claims))
			}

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
			// El equipo y la persona que llegan al servicio son los del token
			if tt.service.called && (tt.service.team != tt.claims.Team || tt.service.remediatedBy != tt.claims.Subject) {
				t.Errorf("servicio llamado con equipo %q y persona %q; se esperaban los del token", tt.service.team, tt.service.remediatedBy)
			}
		})
	}
}

func TestListRemediationsController(t *testing.T) {
	list := &models.RemediationList{Items: []*models.Finding{{ID: "id-1", CVEID: "CVE-2021-44228", Team: "cloudsec"}}, Total: 1, Limit: 50}
	validClaims := &token.Claims{Team: "cloudsec"}
	validClaims.Subject = "google-oauth2|123456"
	noTeamClaims := &token.Claims{}

	tests := []struct {
		name        string
		query       string
		claims      *token.Claims
		listing     fakeListResult
		wantStatus  int
		wantMessage string
		wantCalled  bool
		wantLimit   int
		wantOffset  int
	}{
		{name: "valores por defecto", claims: validClaims, listing: fakeListResult{list: list}, wantStatus: http.StatusOK, wantMessage: "Vulnerabilidades remediadas por el equipo", wantCalled: true, wantLimit: 50},
		{name: "limit y offset", query: "?limit=10&offset=20", claims: validClaims, listing: fakeListResult{list: list}, wantStatus: http.StatusOK, wantMessage: "Vulnerabilidades remediadas por el equipo", wantCalled: true, wantLimit: 10, wantOffset: 20},
		{name: "sin claims en el contexto", wantStatus: http.StatusUnauthorized, wantMessage: "autenticación requerida"},
		{name: "token sin equipo", claims: noTeamClaims, wantStatus: http.StatusForbidden, wantMessage: "el token no tiene un equipo asignado"},
		{name: "limit no numérico", query: "?limit=todo", claims: validClaims, wantStatus: http.StatusBadRequest, wantMessage: "deben ser números enteros"},
		{name: "offset no numérico", query: "?offset=1e3", claims: validClaims, wantStatus: http.StatusBadRequest, wantMessage: "deben ser números enteros"},
		// net/url descarta un parámetro con punto y coma: llega vacío y se usa el valor por defecto
		{name: "offset con punto y coma", query: "?offset=1;DROP", claims: validClaims, listing: fakeListResult{list: list}, wantStatus: http.StatusOK, wantMessage: "Vulnerabilidades remediadas por el equipo", wantCalled: true, wantLimit: 50},
		{name: "fuera de rango", query: "?limit=500", claims: validClaims, listing: fakeListResult{err: services.ErrInvalidPagination}, wantStatus: http.StatusBadRequest, wantMessage: "limit debe estar entre 1 y 100", wantCalled: true, wantLimit: 500},
		{name: "equipo del token no permitido", claims: validClaims, listing: fakeListResult{err: services.ErrTeamNotAllowed}, wantStatus: http.StatusForbidden, wantMessage: "el equipo del token no está permitido", wantCalled: true, wantLimit: 50},
		{name: "error inesperado", claims: validClaims, listing: fakeListResult{err: errors.New("detalle interno")}, wantStatus: http.StatusInternalServerError, wantMessage: "error interno del servidor", wantCalled: true, wantLimit: 50},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service := &fakeRemediationService{listing: tt.listing}
			rc := NewRemediationController(service, testLogger)
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities/remediated"+tt.query, nil)
			if tt.claims != nil {
				r = r.WithContext(middleware.WithClaims(r.Context(), tt.claims))
			}

			rc.ListRemediations(w, r)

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
			if service.listing.called != tt.wantCalled {
				t.Fatalf("servicio llamado = %v; se esperaba %v", service.listing.called, tt.wantCalled)
			}
			// El equipo sale del token y la paginación de la query
			if tt.wantCalled && (service.listing.team != tt.claims.Team || service.listing.limit != tt.wantLimit || service.listing.offset != tt.wantOffset) {
				t.Errorf("servicio llamado con equipo %q, limit %d y offset %d", service.listing.team, service.listing.limit, service.listing.offset)
			}
		})
	}
}
