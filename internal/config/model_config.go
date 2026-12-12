package config

type Config struct {
	ServerConfig ServerConfig `json:"server_config"`
	NVDConfig    NVDConfig    `json:"nvd_config"`
	CacheConfig  CacheConfig  `json:"cache_config"`
	DBConfig     DBConfig     `json:"db_config"`
	TeamsConfig  TeamsConfig  `json:"teams_config"`
	AuthConfig   AuthConfig   `json:"auth_config"`
}

type ServerConfig struct {
	Port int `json:"port"`
}

type NVDConfig struct {
	BaseURL string `json:"base_url"`
	APIKey  string `json:"-"`       // Nunca se serializa, para que no aparezca en logs ni respuestas
	Timeout int    `json:"timeout"` // Segundos
}

type CacheConfig struct {
	Addr       string `json:"addr"`
	Password   string `json:"-"`           // Nunca se serializa
	SummaryTTL int    `json:"summary_ttl"` // Segundos
}

type DBConfig struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"-"` // Nunca se serializa
	Name     string `json:"name"`
	SSLMode  string `json:"ssl_mode"`
}

// TeamsConfig es la lista de equipos que pueden registrar vulnerabilidades corregidas.
type TeamsConfig struct {
	Allowed []string `json:"allowed"`
}

// AuthConfig identifica al proveedor de identidad (Auth0) que emite los access tokens.
// La API solo verifica tokens: no tiene ningún secreto de firma.
type AuthConfig struct {
	Issuer   string `json:"issuer"`   // Debe coincidir exactamente con el claim iss (en Auth0 termina en "/")
	Audience string `json:"audience"` // Identifier de la API en Auth0; el claim aud debe incluirlo
}
