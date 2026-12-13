package controllers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/middleware"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/nvd"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/pkg/utils"
	"github.com/DiegoAll/meli-cloudsec-challenge/models"
	"github.com/DiegoAll/meli-cloudsec-challenge/services"
)

// Tiempo máximo para registrar una remediación: incluye la consulta del CVE en NVD con reintentos.
const remediationTimeout = 25 * time.Second

type RemediationController struct {
	service services.RemediationService
	logger  *slog.Logger
}

func NewRemediationController(service services.RemediationService, logger *slog.Logger) *RemediationController {
	return &RemediationController{
		service: service,
		logger:  logger,
	}
}

// RegisterRemediation registra una vulnerabilidad remediada por un equipo (endpoint 2).
// Responde 201 si se creó y 200 si ya estaba registrada.
func (rc *RemediationController) RegisterRemediation(w http.ResponseWriter, r *http.Request) {
	// El equipo y la persona salen del token, nunca del body: así nadie registra remediaciones a
	// nombre de otro equipo (OWASP API1:2023, CWE-639) y queda quién lo hizo (no repudio).
	userClaims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		rc.writeError(w, errors.New("autenticación requerida"), http.StatusUnauthorized)
		return
	}
	if userClaims.Team == "" {
		rc.logger.Warn("Token sin equipo asignado", "sub", userClaims.Subject)
		rc.writeError(w, errors.New("el token no tiene un equipo asignado"), http.StatusForbidden)
		return
	}

	var payload models.RemediationPayload
	if err := utils.ReadJSON(w, r, &payload); err != nil {
		rc.writeError(w, err, http.StatusBadRequest)
		return
	}

	if payload.CVEID == "" {
		rc.writeError(w, errors.New("el campo cve_id es obligatorio"), http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), remediationTimeout)
	defer cancel()

	finding, created, err := rc.service.RegisterRemediation(ctx, userClaims.Team, userClaims.Subject, payload)
	if err != nil {
		rc.handleServiceError(w, err)
		return
	}

	status := http.StatusOK
	message := "La vulnerabilidad ya estaba registrada como remediada"
	if created {
		status = http.StatusCreated
		message = "Vulnerabilidad remediada registrada"
	}

	response := utils.JSONResponse{
		Error:   false,
		Message: message,
		Data:    finding,
	}
	if err := utils.WriteJSON(w, status, response); err != nil {
		rc.logger.Error("Error al escribir la respuesta", "error", err)
	}
}

// handleServiceError traduce los errores del servicio a códigos HTTP. Los mensajes de 4xx son
// fijos: no se devuelve el valor recibido para no reflejar la entrada del cliente.
func (rc *RemediationController) handleServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, services.ErrTeamNotAllowed):
		// El equipo viene del token: el cliente no puede corregirlo, por eso es 403 y no 400
		rc.logger.Warn("Equipo del token no permitido", "error", err)
		rc.writeError(w, errors.New("el equipo del token no está permitido"), http.StatusForbidden)
	case errors.Is(err, services.ErrNotesTooLong):
		rc.writeError(w, services.ErrNotesTooLong, http.StatusBadRequest)
	case errors.Is(err, nvd.ErrInvalidCVEID):
		rc.writeError(w, errors.New("el identificador del CVE no tiene un formato válido (CVE-AAAA-NNNN)"), http.StatusBadRequest)
	case errors.Is(err, nvd.ErrCVENotFound):
		rc.writeError(w, errors.New("el CVE no existe en NIST NVD"), http.StatusNotFound)
	case errors.Is(err, nvd.ErrNVDUnavailable):
		rc.logger.Error("NVD no disponible al registrar una remediación", "error", err)
		rc.writeError(w, err, http.StatusServiceUnavailable)
	default:
		rc.logger.Error("Error al registrar la remediación", "error", err)
		rc.writeError(w, err, http.StatusInternalServerError)
	}
}

func (rc *RemediationController) writeError(w http.ResponseWriter, err error, status int) {
	if writeErr := utils.ErrorJSON(w, err, status); writeErr != nil {
		rc.logger.Error("Error al escribir la respuesta", "error", writeErr)
	}
}
