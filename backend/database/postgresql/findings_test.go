package postgresql

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"github.com/DiegoAll/meli-cloudsec-challenge/models"
)

var testLogger = slog.New(slog.NewTextHandler(io.Discard, nil))

var findingColumns = []string{"id", "cve_id", "team", "severity", "status", "source", "notes", "created_by", "remediated_by", "remediated_at", "created_at", "updated_at"}

func strPtr(s string) *string { return &s }

// TestFindingsPostgresRepository es la suite de pruebas del repositorio con una base simulada.
func TestFindingsPostgresRepository(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatalf("no se pudo crear la base simulada: %v", err)
	}
	defer db.Close()

	repo := NewFindingsPostgresRepository(db, testLogger)
	ctx := context.Background()
	now := time.Now().UTC()

	t.Run("GetFindingByTeamAndCVE - encontrado", func(t *testing.T) {
		mock.ExpectQuery("SELECT (.+) FROM findings WHERE team = \\$1 AND cve_id = \\$2").
			WithArgs("cloudsec", "CVE-2024-3094").
			WillReturnRows(sqlmock.NewRows(findingColumns).
				AddRow("id-1", "CVE-2024-3094", "cloudsec", "CRITICAL", "OPEN", "imagen:1.0", nil, nil, nil, nil, now, now))

		finding, err := repo.GetFindingByTeamAndCVE(ctx, "cloudsec", "CVE-2024-3094")
		if err != nil {
			t.Fatalf("error inesperado: %v", err)
		}
		if finding.ID != "id-1" || finding.Status != "OPEN" || finding.Source == nil || *finding.Source != "imagen:1.0" {
			t.Errorf("hallazgo inesperado: %+v", finding)
		}
	})

	t.Run("GetFindingByTeamAndCVE - fechas en UTC", func(t *testing.T) {
		bogota := time.FixedZone("Bogotá", -5*60*60)
		local := time.Date(2026, 12, 12, 3, 17, 56, 0, bogota)
		mock.ExpectQuery("SELECT (.+) FROM findings").
			WithArgs("cloudsec", "CVE-2024-3094").
			WillReturnRows(sqlmock.NewRows(findingColumns).
				AddRow("id-1", "CVE-2024-3094", "cloudsec", "CRITICAL", "REMEDIATED", nil, nil, nil, nil, local, local, local))

		finding, err := repo.GetFindingByTeamAndCVE(ctx, "cloudsec", "CVE-2024-3094")
		if err != nil {
			t.Fatalf("error inesperado: %v", err)
		}
		if finding.CreatedAt.Location() != time.UTC || finding.RemediatedAt.Location() != time.UTC {
			t.Errorf("las fechas debían quedar en UTC: %v y %v", finding.CreatedAt, finding.RemediatedAt)
		}
		if !finding.CreatedAt.Equal(local) {
			t.Errorf("el instante cambió: %v en lugar de %v", finding.CreatedAt, local)
		}
	})

	t.Run("GetFindingByTeamAndCVE - no existe", func(t *testing.T) {
		mock.ExpectQuery("SELECT (.+) FROM findings").
			WithArgs("cloudsec", "CVE-2099-0001").
			WillReturnError(sql.ErrNoRows)

		_, err := repo.GetFindingByTeamAndCVE(ctx, "cloudsec", "CVE-2099-0001")
		if !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("error = %v; se esperaba sql.ErrNoRows", err)
		}
	})

	t.Run("InsertFinding - éxito", func(t *testing.T) {
		finding := &models.Finding{CVEID: "CVE-2024-3094", Team: "cloudsec", Severity: "CRITICAL", Status: "REMEDIATED", RemediatedAt: &now, Notes: strPtr("xz")}
		mock.ExpectQuery("INSERT INTO findings").
			WithArgs("CVE-2024-3094", "cloudsec", "CRITICAL", "REMEDIATED", sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(),
				sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg()).
			WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow("id-2"))

		if err := repo.InsertFinding(ctx, finding); err != nil {
			t.Fatalf("error inesperado: %v", err)
		}
		if finding.ID != "id-2" || finding.CreatedAt.IsZero() {
			t.Errorf("no se completaron el id y las fechas: %+v", finding)
		}
	})

	t.Run("InsertFinding - error de la base", func(t *testing.T) {
		mock.ExpectQuery("INSERT INTO findings").WillReturnError(errors.New("conexión perdida"))

		if err := repo.InsertFinding(ctx, &models.Finding{CVEID: "CVE-2024-3094", Team: "cloudsec"}); err == nil {
			t.Error("se esperaba un error y no hubo")
		}
	})

	t.Run("MarkFindingAsRemediated - éxito", func(t *testing.T) {
		finding := &models.Finding{ID: "id-1", Status: "OPEN"}
		mock.ExpectExec("UPDATE findings SET status = 'REMEDIATED'").
			WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), "id-1").
			WillReturnResult(sqlmock.NewResult(0, 1))

		if err := repo.MarkFindingAsRemediated(ctx, finding); err != nil {
			t.Fatalf("error inesperado: %v", err)
		}
		if finding.Status != "REMEDIATED" || finding.RemediatedAt == nil {
			t.Errorf("el modelo debía quedar como corregido: %+v", finding)
		}
	})

	t.Run("MarkFindingAsRemediated - ya no estaba abierto", func(t *testing.T) {
		mock.ExpectExec("UPDATE findings SET status = 'REMEDIATED'").
			WithArgs(sqlmock.AnyArg(), sqlmock.AnyArg(), sqlmock.AnyArg(), "id-1").
			WillReturnResult(sqlmock.NewResult(0, 0))

		err := repo.MarkFindingAsRemediated(ctx, &models.Finding{ID: "id-1"})
		if !errors.Is(err, ErrFindingNotOpen) {
			t.Errorf("error = %v; se esperaba ErrFindingNotOpen", err)
		}
	})

	t.Run("CountRemediatedBySeverity - toda la organización", func(t *testing.T) {
		mock.ExpectQuery("SELECT severity, COUNT\\(DISTINCT cve_id\\) FROM findings").
			WithArgs("").
			WillReturnRows(sqlmock.NewRows([]string{"severity", "count"}).AddRow("CRITICAL", 2).AddRow("HIGH", 1))

		counts, err := repo.CountRemediatedBySeverity(ctx, "")
		if err != nil {
			t.Fatalf("error inesperado: %v", err)
		}
		if counts["CRITICAL"] != 2 || counts["HIGH"] != 1 {
			t.Errorf("conteo = %v; se esperaba CRITICAL 2 y HIGH 1", counts)
		}
	})

	t.Run("CountRemediatedBySeverity - error de la base", func(t *testing.T) {
		mock.ExpectQuery("SELECT severity").WithArgs("irt").WillReturnError(errors.New("conexión perdida"))

		if _, err := repo.CountRemediatedBySeverity(ctx, "irt"); err == nil {
			t.Error("se esperaba un error y no hubo")
		}
	})

	t.Run("ListRemediatedByTeam - página con resultados", func(t *testing.T) {
		bogota := time.FixedZone("Bogotá", -5*60*60)
		local := time.Date(2026, 12, 13, 21, 0, 0, 0, bogota)
		mock.ExpectQuery("SELECT COUNT\\(\\*\\) FROM findings WHERE team = \\$1 AND status = 'REMEDIATED'").
			WithArgs("cloudsec").
			WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(3))
		mock.ExpectQuery("SELECT (.+) FROM findings WHERE team = \\$1 AND status = 'REMEDIATED'\\s+ORDER BY remediated_at DESC, id LIMIT \\$2 OFFSET \\$3").
			WithArgs("cloudsec", 2, 0).
			WillReturnRows(sqlmock.NewRows(findingColumns).
				AddRow("id-1", "CVE-2024-3094", "cloudsec", "CRITICAL", "REMEDIATED", nil, strPtr("xz"), nil, strPtr("google-oauth2|1"), local, local, local).
				AddRow("id-2", "CVE-2021-44228", "cloudsec", "CRITICAL", "REMEDIATED", nil, nil, nil, strPtr("google-oauth2|1"), local, local, local))

		findings, total, err := repo.ListRemediatedByTeam(ctx, "cloudsec", 2, 0)
		if err != nil {
			t.Fatalf("error inesperado: %v", err)
		}
		if total != 3 || len(findings) != 2 {
			t.Fatalf("total %d y %d registros; se esperaban 3 y 2", total, len(findings))
		}
		if findings[0].ID != "id-1" || findings[1].ID != "id-2" {
			t.Errorf("el orden de la base no se respetó: %s, %s", findings[0].ID, findings[1].ID)
		}
		if findings[0].RemediatedAt.Location() != time.UTC {
			t.Errorf("las fechas debían quedar en UTC: %v", findings[0].RemediatedAt)
		}
	})

	t.Run("ListRemediatedByTeam - equipo sin remediaciones", func(t *testing.T) {
		// Con total 0 no se ejecuta la segunda consulta
		mock.ExpectQuery("SELECT COUNT").
			WithArgs("irt").
			WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(0))

		findings, total, err := repo.ListRemediatedByTeam(ctx, "irt", 50, 0)
		if err != nil {
			t.Fatalf("error inesperado: %v", err)
		}
		if total != 0 || findings == nil || len(findings) != 0 {
			t.Errorf("se esperaba una lista vacía (no nil) y total 0: %v, %d", findings, total)
		}
	})

	t.Run("ListRemediatedByTeam - error al contar", func(t *testing.T) {
		mock.ExpectQuery("SELECT COUNT").WithArgs("cloudsec").WillReturnError(errors.New("conexión perdida"))

		if _, _, err := repo.ListRemediatedByTeam(ctx, "cloudsec", 50, 0); err == nil {
			t.Error("se esperaba un error y no hubo")
		}
	})

	t.Run("ListRemediatedByTeam - error al listar", func(t *testing.T) {
		mock.ExpectQuery("SELECT COUNT").WithArgs("cloudsec").WillReturnRows(sqlmock.NewRows([]string{"count"}).AddRow(1))
		mock.ExpectQuery("ORDER BY remediated_at DESC").WithArgs("cloudsec", 50, 0).WillReturnError(errors.New("conexión perdida"))

		if _, _, err := repo.ListRemediatedByTeam(ctx, "cloudsec", 50, 0); err == nil {
			t.Error("se esperaba un error y no hubo")
		}
	})

	if err := mock.ExpectationsWereMet(); err != nil {
		t.Errorf("quedaron consultas esperadas sin ejecutar: %v", err)
	}
}

func TestPostgresChecker(t *testing.T) {
	db, mock, err := sqlmock.New(sqlmock.MonitorPingsOption(true))
	if err != nil {
		t.Fatalf("no se pudo crear la base simulada: %v", err)
	}
	defer db.Close()

	checker := NewPostgresChecker(db)
	if checker.Name() != "postgres" {
		t.Errorf("Name() = %q; se esperaba postgres", checker.Name())
	}

	mock.ExpectPing()
	if err := checker.Check(context.Background()); err != nil {
		t.Errorf("error inesperado: %v", err)
	}
}
