package nvd

// CVEResponse es la respuesta de la API de CVEs 2.0 de NVD.
// Solo se mapean los campos que usa vuln-tracker.
type CVEResponse struct {
	ResultsPerPage  int                 `json:"resultsPerPage"`
	StartIndex      int                 `json:"startIndex"`
	TotalResults    int                 `json:"totalResults"`
	Vulnerabilities []VulnerabilityItem `json:"vulnerabilities"`
}

type VulnerabilityItem struct {
	CVE CVE `json:"cve"`
}

type CVE struct {
	ID      string  `json:"id"`
	Metrics Metrics `json:"metrics"`
}

type Metrics struct {
	CVSSMetricV31 []CVSSMetric `json:"cvssMetricV31"`
	CVSSMetricV30 []CVSSMetric `json:"cvssMetricV30"`
}

type CVSSMetric struct {
	Type     string   `json:"type"` // Primary (NVD) o Secondary (otra fuente)
	CVSSData CVSSData `json:"cvssData"`
}

type CVSSData struct {
	BaseSeverity string `json:"baseSeverity"`
}
