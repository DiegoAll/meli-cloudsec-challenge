package controllers

import (
	"context"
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
	checkers []HealthChecker
}

func NewSystemController(checkers ...HealthChecker) *SystemController {
	return &SystemController{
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

	utils.WriteJSON(w, http.StatusOK, response)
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

	if !ready {
		utils.WriteJSON(w, http.StatusServiceUnavailable, utils.JSONResponse{
			Error:   true,
			Message: "Servicio no está listo",
			Data:    checks,
		})
		return
	}

	utils.WriteJSON(w, http.StatusOK, utils.JSONResponse{
		Error:   false,
		Message: "Servicio listo",
		Data:    checks,
	})
}
