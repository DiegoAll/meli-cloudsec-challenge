package controllers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/nvd"
	"github.com/DiegoAll/meli-cloudsec-challenge/internal/pkg/utils"
	"github.com/DiegoAll/meli-cloudsec-challenge/services"
)

type PendingController struct {
	service services.PendingService
	logger  *slog.Logger
}

func NewPendingController(service services.PendingService, logger *slog.Logger) *PendingController {
	return &PendingController{
		service: service,
		logger:  logger,
	}
}

// GetPending retorna el resumen por severidad sin las vulnerabilidades remediadas (endpoint 3).
// Con ?team= resta solo las remediadas por ese equipo.
func (pc *PendingController) GetPending(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), summaryTimeout)
	defer cancel()

	pending, err := pc.service.GetPendingSummary(ctx, r.URL.Query().Get("team"))
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, services.ErrTeamNotAllowed):
			status = http.StatusBadRequest
			err = errors.New("el equipo no está permitido")
		case errors.Is(err, nvd.ErrNVDUnavailable):
			status = http.StatusServiceUnavailable
		}
		if status >= http.StatusInternalServerError {
			pc.logger.Error("Error obteniendo el resumen de pendientes", "error", err)
		}
		if err := utils.ErrorJSON(w, err, status); err != nil {
			pc.logger.Error("Error al escribir la respuesta", "error", err)
		}
		return
	}

	response := utils.JSONResponse{
		Error:   false,
		Message: "Resumen de vulnerabilidades pendientes por severidad",
		Data:    pending,
	}
	if err := utils.WriteJSON(w, http.StatusOK, response); err != nil {
		pc.logger.Error("Error al escribir la respuesta", "error", err)
	}
}
