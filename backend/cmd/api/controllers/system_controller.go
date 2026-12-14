package controllers

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/pkg/utils"
)

// HealthChecker lo implementa cada dependencia que debe estar disponible para atender tráfico
// (PostgreSQL, Valkey). Así el controlador no conoce los detalles de cada una.
type HealthChecker interface {
	Name() string
	Check(ctx context.Context) error
}

type SystemController struct {
	logger   *slog.Logger
	checkers []HealthChecker
}

func NewSystemController(logger *slog.Logger, checkers ...HealthChecker) *SystemController {
	return &SystemController{
		logger:   logger,
		checkers: checkers,
	}
}

// Liveness indica que el proceso está vivo. Kubernetes reinicia el pod si deja de responder.
func (sc *SystemController) Liveness(w http.ResponseWriter, r *http.Request) {
	response := utils.JSONResponse{
		Error:   false,
		Message: "Servicio en ejecución",
		Data: map[string]string{
			"status": "ok",
		},
	}

	if err := utils.WriteJSON(w, http.StatusOK, response); err != nil {
		sc.logger.Error("Error al escribir la respuesta de liveness", "error", err)
	}
}

// Readiness indica si la API puede atender tráfico. Si una dependencia falla, Kubernetes deja de
// enviarle peticiones al pod hasta que se recupere.
func (sc *SystemController) Readiness(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	checks := make(map[string]string)
	ready := true

	for _, checker := range sc.checkers {
		if err := checker.Check(ctx); err != nil {
			checks[checker.Name()] = "no disponible" // El detalle del error no se expone en la respuesta
			ready = false
			continue
		}
		checks[checker.Name()] = "ok"
	}

	status := http.StatusOK
	response := utils.JSONResponse{
		Error:   false,
		Message: "Servicio listo",
		Data:    checks,
	}
	if !ready {
		status = http.StatusServiceUnavailable
		response.Error = true
		response.Message = "Servicio no está listo"
	}

	if err := utils.WriteJSON(w, status, response); err != nil {
		sc.logger.Error("Error al escribir la respuesta de readiness", "error", err)
	}
}
