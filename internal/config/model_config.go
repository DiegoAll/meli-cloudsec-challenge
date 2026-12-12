package config

type Config struct {
	ServerConfig ServerConfig `json:"server_config"`
	NVDConfig    NVDConfig    `json:"nvd_config"`
	CacheConfig  CacheConfig  `json:"cache_config"`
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
