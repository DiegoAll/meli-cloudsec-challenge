package config

import (
	"fmt"
	"net/url"
	"os"
	"strconv"
)

var (
	appConfig Config
)

// LoadConfig carga la configuración desde variables de entorno.
// En local las inyecta docker compose desde el .env; en el clúster, el Deployment.
func LoadConfig() (*Config, error) {
	var config Config

	portStr := os.Getenv("API_PORT")
	if portStr == "" {
		portStr = "8080" // Valor por defecto si la variable no está seteada
	}

	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("[config] API_PORT no es un número: %q", portStr)
	}
	config.ServerConfig.Port = port

	// NVD: la URL base es configurable; la API key es opcional (sin ella NVD aplica un límite más bajo)
	config.NVDConfig.BaseURL = os.Getenv("NVD_BASE_URL")
	if config.NVDConfig.BaseURL == "" {
		config.NVDConfig.BaseURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	}
	config.NVDConfig.APIKey = os.Getenv("NVD_API_KEY")

	timeoutStr := os.Getenv("NVD_TIMEOUT")
	if timeoutStr == "" {
		timeoutStr = "10"
	}
	timeout, err := strconv.Atoi(timeoutStr)
	if err != nil {
		return nil, fmt.Errorf("[config] NVD_TIMEOUT no es un número: %q", timeoutStr)
	}
	config.NVDConfig.Timeout = timeout

	// Valkey: caché compartida, candado y limitador de peticiones hacia NVD
	config.CacheConfig.Addr = os.Getenv("VALKEY_ADDR")
	if config.CacheConfig.Addr == "" {
		config.CacheConfig.Addr = "localhost:6379"
	}
	config.CacheConfig.Password = os.Getenv("VALKEY_PASSWORD")

	ttlStr := os.Getenv("SUMMARY_CACHE_TTL")
	if ttlStr == "" {
		ttlStr = "3600" // Una hora: los conteos de NVD cambian lento
	}
	ttl, err := strconv.Atoi(ttlStr)
	if err != nil {
		return nil, fmt.Errorf("[config] SUMMARY_CACHE_TTL no es un número: %q", ttlStr)
	}
	config.CacheConfig.SummaryTTL = ttl

	if err := config.validate(); err != nil {
		return nil, err
	}

	appConfig = config // Asigna la configuración cargada a la variable global
	return &appConfig, nil
}

// validate revisa que los valores cargados sean válidos antes de arrancar la API.
func (c *Config) validate() error {
	if c.ServerConfig.Port < 1 || c.ServerConfig.Port > 65535 {
		return fmt.Errorf("[config] API_PORT fuera de rango: %d", c.ServerConfig.Port)
	}

	// La URL de NVD debe ser HTTPS para no enviar la API key en texto plano
	nvdURL, err := url.Parse(c.NVDConfig.BaseURL)
	if err != nil || nvdURL.Scheme != "https" || nvdURL.Host == "" {
		return fmt.Errorf("[config] NVD_BASE_URL debe ser una URL https válida: %q", c.NVDConfig.BaseURL)
	}

	if c.NVDConfig.Timeout < 1 || c.NVDConfig.Timeout > 60 {
		return fmt.Errorf("[config] NVD_TIMEOUT debe estar entre 1 y 60 segundos: %d", c.NVDConfig.Timeout)
	}

	// Valkey siempre exige autenticación (requirepass), también en local
	if c.CacheConfig.Password == "" {
		return fmt.Errorf("[config] VALKEY_PASSWORD es obligatoria")
	}

	if c.CacheConfig.SummaryTTL < 60 || c.CacheConfig.SummaryTTL > 86400 {
		return fmt.Errorf("[config] SUMMARY_CACHE_TTL debe estar entre 60 y 86400 segundos: %d", c.CacheConfig.SummaryTTL)
	}

	return nil
}

// Funciones getter de la configuración
func GetServerConfig() ServerConfig {
	return appConfig.ServerConfig
}

func GetNVDConfig() NVDConfig {
	return appConfig.NVDConfig
}

func GetCacheConfig() CacheConfig {
	return appConfig.CacheConfig
}
