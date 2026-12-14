package services

import (
	"context"
	"fmt"
	"log/slog"
	"slices"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/repository"
	"github.com/DiegoAll/meli-cloudsec-challenge/models"
)

type PendingService interface {
	GetPendingSummary(ctx context.Context, team string) (*models.PendingSummary, error)
}

type DefaultPendingService struct {
	summaries    VulnerabilityService
	repo         repository.FindingsRepository
	allowedTeams []string
	logger       *slog.Logger
}

func NewDefaultPendingService(summaries VulnerabilityService, repo repository.FindingsRepository, allowedTeams []string, logger *slog.Logger) *DefaultPendingService {
	return &DefaultPendingService{
		summaries:    summaries,
		repo:         repo,
		allowedTeams: allowedTeams,
		logger:       logger,
	}
}

// GetPendingSummary retorna el resumen del endpoint 1 menos las vulnerabilidades remediadas
// (endpoint 3). Con team vacío resta las de toda la organización; con un equipo, solo las suyas.
// El resumen sale de la caché, así que este endpoint no hace consultas extra a NVD.
func (s *DefaultPendingService) GetPendingSummary(ctx context.Context, team string) (*models.PendingSummary, error) {
	if team != "" && !slices.Contains(s.allowedTeams, team) {
		return nil, fmt.Errorf("%w: %q", ErrTeamNotAllowed, team)
	}

	summary, err := s.summaries.GetSummary(ctx)
	if err != nil {
		return nil, err
	}

	remediated, err := s.repo.CountRemediatedBySeverity(ctx, team)
	if err != nil {
		return nil, err
	}

	pending := &models.PendingSummary{
		BySeverity:  make(map[string]int, len(summary.BySeverity)),
		Remediated:  make(map[string]int, len(summary.BySeverity)),
		Team:        team,
		CVSSVersion: summary.CVSSVersion,
		Source:      summary.Source,
		GeneratedAt: summary.GeneratedAt,
		Stale:       summary.Stale,
	}

	for severity, count := range summary.BySeverity {
		pending.Remediated[severity] = remediated[severity]

		remaining := count - remediated[severity]
		if remaining < 0 {
			// Un CVE remediado puede no estar aún en el resumen guardado en la caché
			s.logger.Warn("Hay más remediadas que vulnerabilidades en el resumen", "severidad", severity, "resumen", count, "remediadas", remediated[severity])
			remaining = 0
		}
		pending.BySeverity[severity] = remaining
		pending.Total += remaining
	}

	return pending, nil
}
