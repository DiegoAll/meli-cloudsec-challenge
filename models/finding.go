package models

import "time"

// Estados de un hallazgo: OPEN (detectado, pendiente) y REMEDIATED (corregido o remediado; lo marca el endpoint 2).
const (
	FindingStatusOpen       = "OPEN"
	FindingStatusRemediated = "REMEDIATED"
)

// Finding representa una vulnerabilidad (CVE) de un equipo. Los campos opcionales son punteros
// porque en la base pueden ser nulos.
type Finding struct {
	ID           string     `json:"id"`
	CVEID        string     `json:"cve_id"`
	Team         string     `json:"team"`
	Severity     string     `json:"severity"`
	Status       string     `json:"status"`
	Source       *string    `json:"source,omitempty"`
	Notes        *string    `json:"notes,omitempty"`
	CreatedBy    *string    `json:"created_by,omitempty"`
	RemediatedBy *string    `json:"remediated_by,omitempty"`
	RemediatedAt *time.Time `json:"remediated_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// RemediationPayload es el body del endpoint 2. El equipo llega en el body mientras no exista
// autenticación; después saldrá del token (riesgo documentado en SECURITY.md).
type RemediationPayload struct {
	CVEID string  `json:"cve_id"`
	Team  string  `json:"team"`
	Notes *string `json:"notes,omitempty"`
}
