package repository

import (
	"context"

	"github.com/DiegoAll/meli-cloudsec-challenge/models"
)

// FindingsRepository define las operaciones sobre los hallazgos de vulnerabilidades.
// La implementación de PostgreSQL está en database/postgresql.
type FindingsRepository interface {
	GetFindingByTeamAndCVE(ctx context.Context, team, cveID string) (*models.Finding, error)
	InsertFinding(ctx context.Context, finding *models.Finding) error
	MarkFindingAsRemediated(ctx context.Context, finding *models.Finding) error
	CountRemediatedBySeverity(ctx context.Context, team string) (map[string]int, error)
	ListRemediatedByTeam(ctx context.Context, team string, limit, offset int) ([]*models.Finding, int, error)
}

// FindingsRepo guarda la implementación activa. Se asigna en main.go con SetFindingsRepository;
// los servicios la reciben además por constructor.
var FindingsRepo FindingsRepository

// SetFindingsRepository permite inyectar una implementación de FindingsRepository.
func SetFindingsRepository(repo FindingsRepository) {
	FindingsRepo = repo
}

// GetFindingByTeamAndCVE llama al método de la implementación activa.
func GetFindingByTeamAndCVE(ctx context.Context, team, cveID string) (*models.Finding, error) {
	return FindingsRepo.GetFindingByTeamAndCVE(ctx, team, cveID)
}

// InsertFinding llama al método de la implementación activa.
func InsertFinding(ctx context.Context, finding *models.Finding) error {
	return FindingsRepo.InsertFinding(ctx, finding)
}

// MarkFindingAsRemediated llama al método de la implementación activa.
func MarkFindingAsRemediated(ctx context.Context, finding *models.Finding) error {
	return FindingsRepo.MarkFindingAsRemediated(ctx, finding)
}

// CountRemediatedBySeverity llama al método de la implementación activa.
func CountRemediatedBySeverity(ctx context.Context, team string) (map[string]int, error) {
	return FindingsRepo.CountRemediatedBySeverity(ctx, team)
}

// ListRemediatedByTeam llama al método de la implementación activa.
func ListRemediatedByTeam(ctx context.Context, team string, limit, offset int) ([]*models.Finding, int, error) {
	return FindingsRepo.ListRemediatedByTeam(ctx, team, limit, offset)
}
