package nvd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/config"
)

// Severidades de CVSS v3 que acepta el filtro cvssV3Severity de NVD.
var Severities = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}

// Tamaño máximo de una respuesta de NVD (OWASP API10: consumo inseguro de APIs).
const maxResponseBytes = 5 << 20 // 5 MB

var (
	ErrNVDUnavailable  = errors.New("NVD no disponible")
	ErrInvalidSeverity = errors.New("severidad no válida")
)

// Client define las consultas que vuln-tracker hace a NVD.
// El servicio depende de esta interfaz y no de HTTP, así se puede reemplazar en las pruebas.
type Client interface {
	CountTotal(ctx context.Context) (int, error)
	CountBySeverity(ctx context.Context, severity string) (int, error)
}

type NVDClient struct {
	httpClient *http.Client
	baseURL    string
	apiKey     string
	logger     *slog.Logger
}

func NewNVDClient(cfg config.NVDConfig, logger *slog.Logger) *NVDClient {
	return &NVDClient{
		httpClient: &http.Client{Timeout: time.Duration(cfg.Timeout) * time.Second},
		baseURL:    cfg.BaseURL,
		apiKey:     cfg.APIKey,
		logger:     logger,
	}
}

// CountTotal devuelve el total de CVEs publicados en NVD.
func (c *NVDClient) CountTotal(ctx context.Context) (int, error) {
	params := url.Values{}
	params.Set("resultsPerPage", "1") // Solo interesa totalResults, no el detalle de cada CVE

	return c.count(ctx, params)
}

// CountBySeverity devuelve el total de CVEs con la severidad CVSS v3 indicada.
func (c *NVDClient) CountBySeverity(ctx context.Context, severity string) (int, error) {
	if !isValidSeverity(severity) {
		return 0, fmt.Errorf("%w: %q", ErrInvalidSeverity, severity)
	}

	params := url.Values{}
	params.Set("cvssV3Severity", severity)
	params.Set("resultsPerPage", "1")

	return c.count(ctx, params)
}

func (c *NVDClient) count(ctx context.Context, params url.Values) (int, error) {
	var response CVEResponse
	if err := c.get(ctx, params, &response); err != nil {
		return 0, err
	}
	return response.TotalResults, nil
}

// get hace la petición a NVD y decodifica la respuesta.
// La URL base viene de la configuración y los parámetros se codifican con url.Values (OWASP API7).
func (c *NVDClient) get(ctx context.Context, params url.Values, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"?"+params.Encode(), nil)
	if err != nil {
		return fmt.Errorf("error creando la petición a NVD: %w", err)
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "vuln-tracker")
	if c.apiKey != "" {
		req.Header.Set("apiKey", c.apiKey) // La key va en el header, nunca en la URL ni en los logs
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNVDUnavailable, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		c.logger.Warn("NVD respondió con error", "status", resp.StatusCode, "query", params.Encode())
		return fmt.Errorf("%w: status %d", ErrNVDUnavailable, resp.StatusCode)
	}

	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(out); err != nil {
		return fmt.Errorf("%w: respuesta inválida: %v", ErrNVDUnavailable, err)
	}

	return nil
}

func isValidSeverity(severity string) bool {
	for _, s := range Severities {
		if s == severity {
			return true
		}
	}
	return false
}
