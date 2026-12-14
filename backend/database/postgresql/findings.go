package postgresql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // Driver de PostgreSQL para database/sql

	"github.com/DiegoAll/meli-cloudsec-challenge/models"
)

// ErrFindingNotOpen indica que el hallazgo ya no estaba abierto al intentar marcarlo como corregido.
var ErrFindingNotOpen = errors.New("el hallazgo no está abierto")

// FindingsPostgresRepository implementa repository.FindingsRepository sobre PostgreSQL.
type FindingsPostgresRepository struct {
	db     *sql.DB
	logger *slog.Logger
}

func NewFindingsPostgresRepository(db *sql.DB, logger *slog.Logger) *FindingsPostgresRepository {
	return &FindingsPostgresRepository{
		db:     db,
		logger: logger,
	}
}

// GetFindingByTeamAndCVE busca el hallazgo de un equipo para un CVE. Retorna sql.ErrNoRows si no existe.
func (r *FindingsPostgresRepository) GetFindingByTeamAndCVE(ctx context.Context, team, cveID string) (*models.Finding, error) {
	query := `SELECT id::text, cve_id, team, severity, status, source, notes, created_by, remediated_by, remediated_at, created_at, updated_at
		FROM findings WHERE team = $1 AND cve_id = $2`

	finding := &models.Finding{}
	err := r.db.QueryRowContext(ctx, query, team, cveID).Scan(&finding.ID, &finding.CVEID, &finding.Team, &finding.Severity,
		&finding.Status, &finding.Source, &finding.Notes, &finding.CreatedBy, &finding.RemediatedBy, &finding.RemediatedAt,
		&finding.CreatedAt, &finding.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, sql.ErrNoRows
		}
		r.logger.Error("Error al buscar el hallazgo", "equipo", team, "cve", cveID, "error", err)
		return nil, fmt.Errorf("error al buscar el hallazgo: %w", err)
	}
	toUTC(finding)
	return finding, nil
}

// toUTC deja las fechas leídas de la base en UTC. El driver las devuelve en la zona horaria del
// proceso; así la API responde siempre en UTC, igual que cuando crea el registro.
func toUTC(finding *models.Finding) {
	finding.CreatedAt = finding.CreatedAt.UTC()
	finding.UpdatedAt = finding.UpdatedAt.UTC()
	if finding.RemediatedAt != nil {
		remediatedAt := finding.RemediatedAt.UTC()
		finding.RemediatedAt = &remediatedAt
	}
}

// InsertFinding inserta un hallazgo y completa en el modelo el id y las fechas generadas.
func (r *FindingsPostgresRepository) InsertFinding(ctx context.Context, finding *models.Finding) error {
	query := `INSERT INTO findings (cve_id, team, severity, status, source, notes, created_by, remediated_by, remediated_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id::text`

	now := time.Now().UTC()
	finding.CreatedAt = now
	finding.UpdatedAt = now

	err := r.db.QueryRowContext(ctx, query, finding.CVEID, finding.Team, finding.Severity, finding.Status, finding.Source,
		finding.Notes, finding.CreatedBy, finding.RemediatedBy, finding.RemediatedAt, finding.CreatedAt, finding.UpdatedAt).Scan(&finding.ID)
	if err != nil {
		r.logger.Error("Error al insertar el hallazgo", "equipo", finding.Team, "cve", finding.CVEID, "error", err)
		return fmt.Errorf("error al insertar el hallazgo: %w", err)
	}
	return nil
}

// MarkFindingAsRemediated pasa un hallazgo OPEN a REMEDIATED. La condición status = 'OPEN' evita sobrescribir
// uno que otra petición ya corrigió; en ese caso retorna ErrFindingNotOpen.
func (r *FindingsPostgresRepository) MarkFindingAsRemediated(ctx context.Context, finding *models.Finding) error {
	query := `UPDATE findings SET status = 'REMEDIATED', remediated_by = $1, remediated_at = $2, notes = COALESCE($3, notes), updated_at = $2
		WHERE id = $4 AND status = 'OPEN'`

	now := time.Now().UTC()
	result, err := r.db.ExecContext(ctx, query, finding.RemediatedBy, now, finding.Notes, finding.ID)
	if err != nil {
		r.logger.Error("Error al marcar el hallazgo como remediado", "id", finding.ID, "error", err)
		return fmt.Errorf("error al marcar el hallazgo como remediado: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("error al confirmar la actualización: %w", err)
	}
	if rows == 0 {
		return ErrFindingNotOpen
	}

	finding.Status = models.FindingStatusRemediated
	finding.RemediatedAt = &now
	finding.UpdatedAt = now
	return nil
}

// CountRemediatedBySeverity cuenta los CVE distintos remediados por severidad. Un CVE remediado por
// varios equipos cuenta una sola vez (supuesto S-4). Con team vacío cuenta todos los equipos.
func (r *FindingsPostgresRepository) CountRemediatedBySeverity(ctx context.Context, team string) (map[string]int, error) {
	query := `SELECT severity, COUNT(DISTINCT cve_id) FROM findings
		WHERE status = 'REMEDIATED' AND ($1 = '' OR team = $1) GROUP BY severity`

	rows, err := r.db.QueryContext(ctx, query, team)
	if err != nil {
		r.logger.Error("Error al contar las vulnerabilidades remediadas", "error", err)
		return nil, fmt.Errorf("error al contar las vulnerabilidades remediadas: %w", err)
	}
	defer rows.Close()

	counts := make(map[string]int)
	for rows.Next() {
		var severity string
		var count int
		if err := rows.Scan(&severity, &count); err != nil {
			return nil, fmt.Errorf("error al leer el conteo: %w", err)
		}
		counts[severity] = count
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error al recorrer el conteo: %w", err)
	}
	return counts, nil
}

// ListRemediatedByTeam lista los hallazgos remediados de un equipo, del más reciente al más antiguo, y
// retorna además cuántos tiene en total para paginar. El orden por id desempata las remediaciones con
// la misma fecha, así una página no repite ni salta registros.
func (r *FindingsPostgresRepository) ListRemediatedByTeam(ctx context.Context, team string, limit, offset int) ([]*models.Finding, int, error) {
	countQuery := `SELECT COUNT(*) FROM findings WHERE team = $1 AND status = 'REMEDIATED'`

	var total int
	if err := r.db.QueryRowContext(ctx, countQuery, team).Scan(&total); err != nil {
		r.logger.Error("Error al contar las remediaciones del equipo", "error", err)
		return nil, 0, fmt.Errorf("error al contar las remediaciones: %w", err)
	}
	if total == 0 {
		return []*models.Finding{}, 0, nil
	}

	query := `SELECT id::text, cve_id, team, severity, status, source, notes, created_by, remediated_by, remediated_at, created_at, updated_at
		FROM findings WHERE team = $1 AND status = 'REMEDIATED'
		ORDER BY remediated_at DESC, id LIMIT $2 OFFSET $3`

	rows, err := r.db.QueryContext(ctx, query, team, limit, offset)
	if err != nil {
		r.logger.Error("Error al listar las remediaciones del equipo", "error", err)
		return nil, 0, fmt.Errorf("error al listar las remediaciones: %w", err)
	}
	defer rows.Close()

	findings := []*models.Finding{}
	for rows.Next() {
		finding := &models.Finding{}
		if err := rows.Scan(&finding.ID, &finding.CVEID, &finding.Team, &finding.Severity, &finding.Status, &finding.Source,
			&finding.Notes, &finding.CreatedBy, &finding.RemediatedBy, &finding.RemediatedAt, &finding.CreatedAt, &finding.UpdatedAt); err != nil {
			return nil, 0, fmt.Errorf("error al leer la remediación: %w", err)
		}
		toUTC(finding)
		findings = append(findings, finding)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("error al recorrer las remediaciones: %w", err)
	}
	return findings, total, nil
}

// PostgresChecker implementa controllers.HealthChecker para el readiness probe.
type PostgresChecker struct {
	db *sql.DB
}

func NewPostgresChecker(db *sql.DB) *PostgresChecker {
	return &PostgresChecker{db: db}
}

func (c *PostgresChecker) Name() string {
	return "postgres"
}

func (c *PostgresChecker) Check(ctx context.Context) error {
	return c.db.PingContext(ctx)
}
