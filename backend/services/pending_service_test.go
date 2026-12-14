package services

import (
	"context"
	"errors"
	"testing"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/nvd"
	"github.com/DiegoAll/meli-cloudsec-challenge/models"
)

// fakeSummaryService devuelve un resumen fijo, como lo haría el servicio con caché.
type fakeSummaryService struct {
	summary *models.SeveritySummary
	err     error
}

func (f *fakeSummaryService) GetSummary(ctx context.Context) (*models.SeveritySummary, error) {
	return f.summary, f.err
}

func testSummary() *models.SeveritySummary {
	return &models.SeveritySummary{
		Total:       1000,
		BySeverity:  map[string]int{"CRITICAL": 100, "HIGH": 300, "MEDIUM": 400, "LOW": 50, "UNKNOWN": 150},
		CVSSVersion: "3.x",
		Source:      "NIST NVD",
		Stale:       true,
	}
}

func TestGetPendingSummary(t *testing.T) {
	repo := newFakeFindingsRepository()
	repo.counts = map[string]int{"CRITICAL": 2, "HIGH": 1}
	service := NewDefaultPendingService(&fakeSummaryService{summary: testSummary()}, repo, testTeams, testLogger)

	pending, err := service.GetPendingSummary(context.Background(), "")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}

	want := map[string]int{"CRITICAL": 98, "HIGH": 299, "MEDIUM": 400, "LOW": 50, "UNKNOWN": 150}
	for severity, count := range want {
		if pending.BySeverity[severity] != count {
			t.Errorf("%s = %d; se esperaba %d", severity, pending.BySeverity[severity], count)
		}
	}
	if pending.Total != 997 {
		t.Errorf("total = %d; se esperaba 997", pending.Total)
	}
	if pending.Remediated["CRITICAL"] != 2 || pending.Remediated["MEDIUM"] != 0 {
		t.Errorf("remediadas = %v; se esperaba CRITICAL 2 y MEDIUM 0", pending.Remediated)
	}
	// Los metadatos del resumen se conservan, incluida la marca de copia de respaldo
	if pending.Source != "NIST NVD" || !pending.Stale {
		t.Errorf("metadatos incompletos: %+v", pending)
	}
}

func TestGetPendingSummaryPorEquipo(t *testing.T) {
	repo := newFakeFindingsRepository()
	repo.counts = map[string]int{"CRITICAL": 1}
	service := NewDefaultPendingService(&fakeSummaryService{summary: testSummary()}, repo, testTeams, testLogger)

	pending, err := service.GetPendingSummary(context.Background(), "cloudsec")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if repo.countTeam != "cloudsec" || pending.Team != "cloudsec" || pending.BySeverity["CRITICAL"] != 99 {
		t.Errorf("se esperaba restar solo lo de cloudsec: equipo consultado %q, %+v", repo.countTeam, pending)
	}
}

func TestGetPendingSummaryNoNegativo(t *testing.T) {
	repo := newFakeFindingsRepository()
	repo.counts = map[string]int{"LOW": 60} // Más remediadas que las del resumen
	service := NewDefaultPendingService(&fakeSummaryService{summary: testSummary()}, repo, testTeams, testLogger)

	pending, err := service.GetPendingSummary(context.Background(), "")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if pending.BySeverity["LOW"] != 0 {
		t.Errorf("LOW = %d; se esperaba 0", pending.BySeverity["LOW"])
	}
}

func TestGetPendingSummaryErrores(t *testing.T) {
	tests := []struct {
		name       string
		team       string
		summaryErr error
		countErr   error
		wantErr    error
	}{
		{name: "equipo no permitido", team: "pepito", wantErr: ErrTeamNotAllowed},
		{name: "NVD no disponible", summaryErr: nvd.ErrNVDUnavailable, wantErr: nvd.ErrNVDUnavailable},
		{name: "falla de la base", countErr: errors.New("conexión perdida"), wantErr: nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := newFakeFindingsRepository()
			repo.countErr = tt.countErr
			service := NewDefaultPendingService(&fakeSummaryService{summary: testSummary(), err: tt.summaryErr}, repo, testTeams, testLogger)

			_, err := service.GetPendingSummary(context.Background(), tt.team)
			if err == nil {
				t.Fatal("se esperaba un error y no hubo")
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("error = %v; se esperaba %v", err, tt.wantErr)
			}
		})
	}
}
