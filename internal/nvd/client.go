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
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/DiegoAll/meli-cloudsec-challenge/internal/config"
)

// Severidades de CVSS v3 que acepta el filtro cvssV3Severity de NVD.
var Severities = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"}

// SeverityUnknown agrupa los CVEs sin métrica CVSS v3 (solo v2, solo v4 o sin métricas).
const SeverityUnknown = "UNKNOWN"

// Formato de un identificador CVE: CVE-AAAA-NNNN, con 4 a 19 dígitos en la parte final.
var cveIDPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

// Tamaño máximo de una respuesta de NVD (OWASP API10: consumo inseguro de APIs).
const maxResponseBytes = 5 << 20 // 5 MB

// Reintentos: NVD responde 503 con frecuencia y 429 cuando se supera el límite de peticiones.
const maxAttempts = 3

var (
	ErrNVDUnavailable  = errors.New("NVD no disponible")
	ErrInvalidSeverity = errors.New("severidad no válida")
	ErrInvalidCVEID    = errors.New("identificador de CVE no válido")
	ErrCVENotFound     = errors.New("el CVE no existe en NVD")

	errRetryable = errors.New("error transitorio")
)

// Client define las consultas que vuln-tracker hace a NVD.
// El servicio depende de esta interfaz y no de HTTP, así se puede reemplazar en las pruebas.
type Client interface {
	CountTotal(ctx context.Context) (int, error)
	CountBySeverity(ctx context.Context, severity string) (int, error)
	GetCVE(ctx context.Context, cveID string) (*CVEInfo, error)
}

// CVEInfo es lo que vuln-tracker necesita de un CVE: su identificador y su severidad CVSS v3.
type CVEInfo struct {
	ID       string
	Severity string
}

type NVDClient struct {
	httpClient   *http.Client
	baseURL      string
	apiKey       string
	limiter      RateLimiter
	logger       *slog.Logger
	baseDelay    time.Duration // Espera del primer reintento; se duplica en cada intento
	maxRetryWait time.Duration // Tope de espera, aunque NVD pida más con Retry-After
}

// NewNVDClient crea el cliente. Si limiter es nil, las peticiones no se limitan.
func NewNVDClient(cfg config.NVDConfig, limiter RateLimiter, logger *slog.Logger) *NVDClient {
	if limiter == nil {
		limiter = noLimit{}
	}

	return &NVDClient{
		httpClient:   &http.Client{Timeout: time.Duration(cfg.Timeout) * time.Second},
		baseURL:      cfg.BaseURL,
		apiKey:       cfg.APIKey,
		limiter:      limiter,
		logger:       logger,
		baseDelay:    1 * time.Second,
		maxRetryWait: 30 * time.Second,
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

// GetCVE busca un CVE por su identificador y devuelve su severidad CVSS v3.
// El identificador se valida antes de llamar a NVD (OWASP API7): nunca se envía texto arbitrario.
func (c *NVDClient) GetCVE(ctx context.Context, cveID string) (*CVEInfo, error) {
	id, err := ValidateCVEID(cveID)
	if err != nil {
		return nil, err
	}

	params := url.Values{}
	params.Set("cveId", id)

	var response CVEResponse
	if err := c.get(ctx, params, &response); err != nil {
		return nil, err
	}

	if response.TotalResults == 0 || len(response.Vulnerabilities) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrCVENotFound, id)
	}

	return &CVEInfo{
		ID:       response.Vulnerabilities[0].CVE.ID,
		Severity: severityOf(response.Vulnerabilities[0].CVE.Metrics),
	}, nil
}

// ValidateCVEID normaliza (mayúsculas, sin espacios) y valida el formato de un identificador CVE.
func ValidateCVEID(cveID string) (string, error) {
	id := strings.ToUpper(strings.TrimSpace(cveID))
	if !cveIDPattern.MatchString(id) {
		return "", fmt.Errorf("%w: %q", ErrInvalidCVEID, cveID)
	}
	return id, nil
}

// severityOf aplica la prioridad CVSS v3.1 → v3.0, prefiriendo la métrica de NVD (Primary).
// Sin métrica v3 el CVE queda como UNKNOWN, igual que en el conteo por severidad.
func severityOf(metrics Metrics) string {
	for _, list := range [][]CVSSMetric{metrics.CVSSMetricV31, metrics.CVSSMetricV30} {
		if severity := pickSeverity(list); severity != "" {
			return severity
		}
	}
	return SeverityUnknown
}

func pickSeverity(list []CVSSMetric) string {
	for _, m := range list {
		if m.Type == "Primary" && isValidSeverity(m.CVSSData.BaseSeverity) {
			return m.CVSSData.BaseSeverity
		}
	}
	for _, m := range list {
		if isValidSeverity(m.CVSSData.BaseSeverity) {
			return m.CVSSData.BaseSeverity
		}
	}
	return ""
}

func (c *NVDClient) count(ctx context.Context, params url.Values) (int, error) {
	var response CVEResponse
	if err := c.get(ctx, params, &response); err != nil {
		return 0, err
	}
	return response.TotalResults, nil
}

// get hace la petición a NVD con reintentos ante errores transitorios (429, 502, 503, 504 y errores de red).
// La espera crece de forma exponencial (1 s, 2 s...) y respeta Retry-After si NVD lo envía, con un tope.
func (c *NVDClient) get(ctx context.Context, params url.Values, out interface{}) error {
	var lastErr error

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		// Cada intento, también los reintentos, gasta un turno del cupo compartido
		if err := c.waitForSlot(ctx); err != nil {
			return err
		}

		retryAfter, err := c.do(ctx, params, out)
		if err == nil {
			return nil
		}
		lastErr = err

		if !errors.Is(err, errRetryable) || attempt == maxAttempts {
			break
		}

		wait := c.backoff(attempt, retryAfter)
		c.logger.Warn("Reintentando consulta a NVD", "intento", attempt, "espera", wait.String(), "error", err)

		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: %v", ErrNVDUnavailable, ctx.Err())
		case <-time.After(wait):
		}
	}

	return lastErr
}

// do hace una sola petición a NVD. Devuelve la espera que pide Retry-After, si viene.
// La URL base viene de la configuración y los parámetros se codifican con url.Values (OWASP API7).
func (c *NVDClient) do(ctx context.Context, params url.Values, out interface{}) (time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"?"+params.Encode(), nil)
	if err != nil {
		return 0, fmt.Errorf("error creando la petición a NVD: %w", err)
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "vuln-tracker")
	if c.apiKey != "" {
		req.Header.Set("apiKey", c.apiKey) // La key va en el header, nunca en la URL ni en los logs
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return 0, fmt.Errorf("%w: %v", ErrNVDUnavailable, ctx.Err()) // Cancelado por quien llama: no se reintenta
		}
		return 0, fmt.Errorf("%w: %w: %v", ErrNVDUnavailable, errRetryable, err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return parseRetryAfter(resp.Header.Get("Retry-After")), fmt.Errorf("%w: %w: status %d", ErrNVDUnavailable, errRetryable, resp.StatusCode)
	default:
		c.logger.Warn("NVD respondió con error", "status", resp.StatusCode, "query", params.Encode())
		return 0, fmt.Errorf("%w: status %d", ErrNVDUnavailable, resp.StatusCode)
	}

	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(out); err != nil {
		return 0, fmt.Errorf("%w: respuesta inválida: %v", ErrNVDUnavailable, err)
	}

	return 0, nil
}

// backoff calcula la espera antes del siguiente intento.
func (c *NVDClient) backoff(attempt int, retryAfter time.Duration) time.Duration {
	wait := c.baseDelay << (attempt - 1) // 1 s, 2 s, 4 s...
	if retryAfter > 0 {
		wait = retryAfter
	}
	if wait > c.maxRetryWait {
		wait = c.maxRetryWait
	}
	return wait
}

// parseRetryAfter interpreta el header Retry-After, que puede venir en segundos o como fecha HTTP.
func parseRetryAfter(value string) time.Duration {
	if value == "" {
		return 0
	}
	if seconds, err := strconv.Atoi(value); err == nil {
		if seconds > 0 {
			return time.Duration(seconds) * time.Second
		}
		return 0
	}
	if date, err := http.ParseTime(value); err == nil {
		if wait := time.Until(date); wait > 0 {
			return wait
		}
	}
	return 0
}

func isValidSeverity(severity string) bool {
	for _, s := range Severities {
		if s == severity {
			return true
		}
	}
	return false
}
