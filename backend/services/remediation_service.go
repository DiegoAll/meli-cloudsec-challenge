package services

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/nvd"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/repository"
	"github.com/DiegoAll/meli-cloudsec-challenge/models"
)

const maxNotesLength = 1000

// Paginación del listado de remediaciones (FR-006)
const (
	DefaultListLimit = 50
	MaxListLimit     = 100
)

var (
	ErrTeamNotAllowed    = errors.New("el equipo no está permitido")
	ErrNotesTooLong      = errors.New("las notas superan los 1000 caracteres")
	ErrInvalidPagination = errors.New("limit debe estar entre 1 y 100 y offset no puede ser negativo")
)

type RemediationService interface {
	RegisterRemediation(ctx context.Context, team, remediatedBy string, payload models.RemediationPayload) (*models.Finding, bool, error)
	ListRemediations(ctx context.Context, team string, limit, offset int) (*models.RemediationList, error)
}

type DefaultRemediationService struct {
	repo         repository.FindingsRepository
	nvdClient    nvd.Client
	allowedTeams []string
	logger       *slog.Logger
}

func NewDefaultRemediationService(repo repository.FindingsRepository, nvdClient nvd.Client, allowedTeams []string, logger *slog.Logger) *DefaultRemediationService {
	return &DefaultRemediationService{
		repo:         repo,
		nvdClient:    nvdClient,
		allowedTeams: allowedTeams,
		logger:       logger,
	}
}

// RegisterRemediation registra una vulnerabilidad remediada por un equipo (endpoint 2). El equipo y
// quien remedia (sub) vienen del access token. Retorna true si se creó el registro (201) y false si ya existía (200).
func (s *DefaultRemediationService) RegisterRemediation(ctx context.Context, team, remediatedBy string, payload models.RemediationPayload) (*models.Finding, bool, error) {
	if !slices.Contains(s.allowedTeams, team) {
		return nil, false, fmt.Errorf("%w: %q", ErrTeamNotAllowed, team)
	}
	if payload.Notes != nil && utf8.RuneCountInString(*payload.Notes) > maxNotesLength {
		return nil, false, ErrNotesTooLong
	}

	// El formato se valida antes de consultar la base o NVD
	cveID, err := nvd.ValidateCVEID(payload.CVEID)
	if err != nil {
		return nil, false, err
	}

	// Si el equipo ya tiene el hallazgo, no se gasta una consulta a NVD: ya se validó al crearlo
	existing, err := s.repo.GetFindingByTeamAndCVE(ctx, team, cveID)
	if err == nil {
		return s.remediateExisting(ctx, existing, remediatedBy, payload.Notes)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, false, err
	}

	// El CVE debe existir en NVD (requisito del endpoint 2); de ahí también sale la severidad
	cve, err := s.nvdClient.GetCVE(ctx, cveID)
	if err != nil {
		return nil, false, err
	}

	now := time.Now().UTC()
	finding := &models.Finding{
		CVEID:        cve.ID,
		Team:         team,
		Severity:     cve.Severity,
		Status:       models.FindingStatusRemediated,
		Notes:        payload.Notes,
		CreatedBy:    &remediatedBy,
		RemediatedBy: &remediatedBy,
		RemediatedAt: &now,
	}

	if err := s.repo.InsertFinding(ctx, finding); err != nil {
		// Otra petición pudo registrar el mismo CVE para el equipo entre la consulta y el insert
		if concurrent, getErr := s.repo.GetFindingByTeamAndCVE(ctx, team, cveID); getErr == nil {
			return concurrent, false, nil
		}
		return nil, false, err
	}

	s.logger.Info("Vulnerabilidad remediada registrada", "equipo", finding.Team, "cve", finding.CVEID, "severidad", finding.Severity, "remediado_por", remediatedBy)
	return finding, true, nil
}

// remediateExisting pasa a REMEDIATED un hallazgo abierto. Si ya estaba remediado no lo modifica.
func (s *DefaultRemediationService) remediateExisting(ctx context.Context, finding *models.Finding, remediatedBy string, notes *string) (*models.Finding, bool, error) {
	if finding.Status == models.FindingStatusRemediated {
		return finding, false, nil
	}

	finding.Notes = notes
	finding.RemediatedBy = &remediatedBy
	if err := s.repo.MarkFindingAsRemediated(ctx, finding); err != nil {
		return nil, false, err
	}

	s.logger.Info("Hallazgo abierto marcado como remediado", "equipo", finding.Team, "cve", finding.CVEID, "remediado_por", remediatedBy)
	return finding, false, nil
}

// ListRemediations lista las vulnerabilidades remediadas por un equipo (FR-006), de la más reciente a
// la más antigua. El equipo viene del access token: cada equipo solo ve sus propias remediaciones.
func (s *DefaultRemediationService) ListRemediations(ctx context.Context, team string, limit, offset int) (*models.RemediationList, error) {
	if !slices.Contains(s.allowedTeams, team) {
		return nil, fmt.Errorf("%w: %q", ErrTeamNotAllowed, team)
	}
	if limit < 1 || limit > MaxListLimit || offset < 0 {
		return nil, ErrInvalidPagination
	}

	findings, total, err := s.repo.ListRemediatedByTeam(ctx, team, limit, offset)
	if err != nil {
		return nil, err
	}

	return &models.RemediationList{
		Items:  findings,
		Total:  total,
		Limit:  limit,
		Offset: offset,
	}, nil
}
