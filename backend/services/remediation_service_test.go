package services

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/nvd"
	"github.com/DiegoAll/meli-cloudsec-challenge/models"
)

var testTeams = []string{"cloudsec", "infrasec"}

// testSub es el sub del token de quien registra la remediación
const testSub = "google-oauth2|123456"

// fakeFindingsRepository es un repositorio en memoria; insertErr simula una falla al insertar.
type fakeFindingsRepository struct {
	findings   map[string]*models.Finding
	insertErr  error
	concurrent *models.Finding // Registro que "otra petición" guarda justo cuando el insert falla
	counts     map[string]int
	countErr   error
	countTeam  string // Equipo con el que se pidió el último conteo
	list       []*models.Finding
	listTotal  int
	listErr    error
	listCalled bool
	// Equipo y paginación con los que se pidió el último listado
	listTeam   string
	listLimit  int
	listOffset int
}

func newFakeFindingsRepository() *fakeFindingsRepository {
	return &fakeFindingsRepository{findings: map[string]*models.Finding{}}
}

func (f *fakeFindingsRepository) GetFindingByTeamAndCVE(ctx context.Context, team, cveID string) (*models.Finding, error) {
	finding, ok := f.findings[team+"/"+cveID]
	if !ok {
		return nil, sql.ErrNoRows
	}
	return finding, nil
}

func (f *fakeFindingsRepository) InsertFinding(ctx context.Context, finding *models.Finding) error {
	if f.insertErr != nil {
		if f.concurrent != nil {
			f.findings[f.concurrent.Team+"/"+f.concurrent.CVEID] = f.concurrent
		}
		return f.insertErr
	}
	finding.ID = "id-" + finding.CVEID
	f.findings[finding.Team+"/"+finding.CVEID] = finding
	return nil
}

func (f *fakeFindingsRepository) MarkFindingAsRemediated(ctx context.Context, finding *models.Finding) error {
	finding.Status = models.FindingStatusRemediated
	return nil
}

func (f *fakeFindingsRepository) CountRemediatedBySeverity(ctx context.Context, team string) (map[string]int, error) {
	f.countTeam = team
	return f.counts, f.countErr
}

func (f *fakeFindingsRepository) ListRemediatedByTeam(ctx context.Context, team string, limit, offset int) ([]*models.Finding, int, error) {
	f.listCalled = true
	f.listTeam, f.listLimit, f.listOffset = team, limit, offset
	return f.list, f.listTotal, f.listErr
}

// fakeCVEClient simula la consulta de un CVE en NVD y cuenta cuántas veces se llamó.
type fakeCVEClient struct {
	fakeNVDClient
	severities map[string]string
	err        error
	calls      int
}

func (f *fakeCVEClient) GetCVE(ctx context.Context, cveID string) (*nvd.CVEInfo, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	severity, ok := f.severities[cveID]
	if !ok {
		return nil, nvd.ErrCVENotFound
	}
	return &nvd.CVEInfo{ID: cveID, Severity: severity}, nil
}

func newTestRemediationService(repo *fakeFindingsRepository, client *fakeCVEClient) *DefaultRemediationService {
	return NewDefaultRemediationService(repo, client, testTeams, testLogger)
}

func TestRegisterRemediationCrea(t *testing.T) {
	repo := newFakeFindingsRepository()
	client := &fakeCVEClient{severities: map[string]string{"CVE-2024-3094": "CRITICAL"}}
	service := newTestRemediationService(repo, client)

	// El identificador se normaliza a mayúsculas antes de consultar
	finding, created, err := service.RegisterRemediation(context.Background(), "cloudsec", testSub, models.RemediationPayload{CVEID: "cve-2024-3094"})
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if !created || finding.Severity != "CRITICAL" || finding.Status != models.FindingStatusRemediated || finding.RemediatedAt == nil {
		t.Errorf("registro inesperado: creado %v, %+v", created, finding)
	}
	if finding.Team != "cloudsec" || finding.CreatedBy == nil || *finding.CreatedBy != testSub || finding.RemediatedBy == nil || *finding.RemediatedBy != testSub {
		t.Errorf("el equipo y la persona debían salir del token: %+v", finding)
	}
}

func TestRegisterRemediationYaRemediada(t *testing.T) {
	repo := newFakeFindingsRepository()
	repo.findings["cloudsec/CVE-2024-3094"] = &models.Finding{CVEID: "CVE-2024-3094", Team: "cloudsec", Status: models.FindingStatusRemediated}
	client := &fakeCVEClient{}
	service := newTestRemediationService(repo, client)

	_, created, err := service.RegisterRemediation(context.Background(), "cloudsec", testSub, models.RemediationPayload{CVEID: "CVE-2024-3094"})
	if err != nil || created {
		t.Fatalf("creado %v, error %v; se esperaba el registro existente sin error", created, err)
	}
	if client.calls != 0 {
		t.Errorf("NVD se consultó %d veces; no debía consultarse", client.calls)
	}
}

func TestRegisterRemediationCierraHallazgoAbierto(t *testing.T) {
	repo := newFakeFindingsRepository()
	repo.findings["infrasec/CVE-2021-44228"] = &models.Finding{CVEID: "CVE-2021-44228", Team: "infrasec", Status: models.FindingStatusOpen}
	client := &fakeCVEClient{}
	service := newTestRemediationService(repo, client)

	finding, created, err := service.RegisterRemediation(context.Background(), "infrasec", testSub, models.RemediationPayload{CVEID: "CVE-2021-44228"})
	if err != nil || created {
		t.Fatalf("creado %v, error %v", created, err)
	}
	if finding.Status != models.FindingStatusRemediated || client.calls != 0 {
		t.Errorf("el hallazgo debía quedar remediado sin consultar NVD: estado %s, consultas %d", finding.Status, client.calls)
	}
	if finding.RemediatedBy == nil || *finding.RemediatedBy != testSub {
		t.Errorf("remediated_by debía salir del token: %v", finding.RemediatedBy)
	}
}

func TestRegisterRemediationErrores(t *testing.T) {
	longNotes := strings.Repeat("a", 1001)

	tests := []struct {
		name    string
		team    string
		payload models.RemediationPayload
		nvdErr  error
		wantErr error
	}{
		{name: "equipo no permitido", team: "pepito", payload: models.RemediationPayload{CVEID: "CVE-2024-3094"}, wantErr: ErrTeamNotAllowed},
		{name: "formato inválido", team: "cloudsec", payload: models.RemediationPayload{CVEID: "hola-mundo"}, wantErr: nvd.ErrInvalidCVEID},
		{name: "notas demasiado largas", team: "cloudsec", payload: models.RemediationPayload{CVEID: "CVE-2024-3094", Notes: &longNotes}, wantErr: ErrNotesTooLong},
		{name: "no existe en NVD", team: "cloudsec", payload: models.RemediationPayload{CVEID: "CVE-2099-99999"}, wantErr: nvd.ErrCVENotFound},
		{name: "NVD no disponible", team: "cloudsec", payload: models.RemediationPayload{CVEID: "CVE-2024-3094"}, nvdErr: nvd.ErrNVDUnavailable, wantErr: nvd.ErrNVDUnavailable},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := newFakeFindingsRepository()
			client := &fakeCVEClient{severities: map[string]string{"CVE-2024-3094": "CRITICAL"}, err: tt.nvdErr}
			service := newTestRemediationService(repo, client)

			_, _, err := service.RegisterRemediation(context.Background(), tt.team, testSub, tt.payload)
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("error = %v; se esperaba %v", err, tt.wantErr)
			}
			if len(repo.findings) != 0 {
				t.Errorf("no debía guardarse nada: %v", repo.findings)
			}
		})
	}
}

func TestRegisterRemediationInsercionConcurrente(t *testing.T) {
	client := &fakeCVEClient{severities: map[string]string{"CVE-2024-3094": "CRITICAL"}}

	t.Run("otra petición lo registró primero", func(t *testing.T) {
		repo := newFakeFindingsRepository()
		repo.insertErr = errors.New("violación de unicidad")
		repo.concurrent = &models.Finding{ID: "id-otro", CVEID: "CVE-2024-3094", Team: "cloudsec", Status: models.FindingStatusRemediated}
		service := newTestRemediationService(repo, client)

		finding, created, err := service.RegisterRemediation(context.Background(), "cloudsec", testSub, models.RemediationPayload{CVEID: "CVE-2024-3094"})
		if err != nil || created || finding.ID != "id-otro" {
			t.Errorf("se esperaba el registro de la otra petición: creado %v, error %v, %+v", created, err, finding)
		}
	})

	t.Run("falla de la base sin registro concurrente", func(t *testing.T) {
		repo := newFakeFindingsRepository()
		repo.insertErr = errors.New("conexión perdida")
		service := newTestRemediationService(repo, client)

		if _, _, err := service.RegisterRemediation(context.Background(), "cloudsec", testSub, models.RemediationPayload{CVEID: "CVE-2024-3094"}); err == nil {
			t.Error("el error del insert debía llegar al llamador")
		}
	})
}

func TestListRemediations(t *testing.T) {
	repo := newFakeFindingsRepository()
	repo.list = []*models.Finding{{ID: "id-1", CVEID: "CVE-2021-44228", Team: "cloudsec", Status: models.FindingStatusRemediated}}
	repo.listTotal = 7
	service := newTestRemediationService(repo, &fakeCVEClient{})

	list, err := service.ListRemediations(context.Background(), "cloudsec", 1, 6)
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if list.Total != 7 || list.Limit != 1 || list.Offset != 6 || len(list.Items) != 1 {
		t.Errorf("listado inesperado: %+v", list)
	}
	if repo.listTeam != "cloudsec" || repo.listLimit != 1 || repo.listOffset != 6 {
		t.Errorf("el repositorio recibió equipo %q, limit %d y offset %d", repo.listTeam, repo.listLimit, repo.listOffset)
	}
}

func TestListRemediationsErrores(t *testing.T) {
	tests := []struct {
		name     string
		team     string
		limit    int
		offset   int
		repoErr  error
		wantErr  error
		wantRepo bool // Si el repositorio debía consultarse
	}{
		{name: "equipo no permitido", team: "pepito", limit: 50, wantErr: ErrTeamNotAllowed},
		{name: "limit en cero", team: "cloudsec", limit: 0, wantErr: ErrInvalidPagination},
		{name: "limit mayor al máximo", team: "cloudsec", limit: MaxListLimit + 1, wantErr: ErrInvalidPagination},
		{name: "offset negativo", team: "cloudsec", limit: 50, offset: -1, wantErr: ErrInvalidPagination},
		{name: "falla de la base", team: "cloudsec", limit: 50, repoErr: sql.ErrConnDone, wantErr: sql.ErrConnDone, wantRepo: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := newFakeFindingsRepository()
			repo.listErr = tt.repoErr
			service := newTestRemediationService(repo, &fakeCVEClient{})

			_, err := service.ListRemediations(context.Background(), tt.team, tt.limit, tt.offset)
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("error = %v; se esperaba %v", err, tt.wantErr)
			}
			if repo.listCalled != tt.wantRepo {
				t.Errorf("repositorio consultado = %v; se esperaba %v", repo.listCalled, tt.wantRepo)
			}
		})
	}
}
