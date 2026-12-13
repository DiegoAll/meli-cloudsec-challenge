package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	appConfig Config
)

// Equipos de seguridad que pueden registrar vulnerabilidades corregidas, si ALLOWED_TEAMS no se define.
const defaultAllowedTeams = "websec,obsec,infrasec,datasec,cryptosec,irt,cloudsec,evaluacion"

var teamPattern = regexp.MustCompile(`^[a-z0-9-]{2,32}$`)

// Modos de TLS de PostgreSQL que se aceptan; "prefer" y "allow" se excluyen porque pueden
// terminar conectando sin TLS sin avisar.
var validSSLModes = []string{"disable", "require", "verify-ca", "verify-full"}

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

	dbConfig, err := LoadDBConfig()
	if err != nil {
		return nil, err
	}
	config.DBConfig = *dbConfig

	teamsStr := os.Getenv("ALLOWED_TEAMS")
	if teamsStr == "" {
		teamsStr = defaultAllowedTeams
	}
	config.TeamsConfig.Allowed = strings.Split(teamsStr, ",")

	// Autenticación obligatoria: no hay forma de apagarla con una variable (seguro por defecto)
	config.AuthConfig.Issuer = os.Getenv("AUTH_ISSUER")
	config.AuthConfig.Audience = os.Getenv("AUTH_AUDIENCE")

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

	if c.AuthConfig.Issuer == "" || c.AuthConfig.Audience == "" {
		return fmt.Errorf("[config] AUTH_ISSUER y AUTH_AUDIENCE son obligatorias")
	}
	issuer, err := url.Parse(c.AuthConfig.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" {
		return fmt.Errorf("[config] AUTH_ISSUER debe ser una URL https con host: %q", c.AuthConfig.Issuer)
	}
	if !strings.HasSuffix(c.AuthConfig.Issuer, "/") {
		// El claim iss de Auth0 termina en "/" y se compara exacto: sin ella se rechazarían todos los tokens
		return fmt.Errorf("[config] AUTH_ISSUER debe terminar en \"/\": %q", c.AuthConfig.Issuer)
	}

	seen := make(map[string]bool, len(c.TeamsConfig.Allowed))
	for _, team := range c.TeamsConfig.Allowed {
		if !teamPattern.MatchString(team) {
			return fmt.Errorf("[config] ALLOWED_TEAMS tiene un equipo inválido: %q", team)
		}
		if seen[team] {
			return fmt.Errorf("[config] ALLOWED_TEAMS tiene un equipo repetido: %q", team)
		}
		seen[team] = true
	}

	return nil
}

// LoadDBConfig carga y valida solo la configuración de PostgreSQL. La usa LoadConfig y también
// cmd/migrate, que no necesita Valkey ni NVD.
func LoadDBConfig() (*DBConfig, error) {
	var db DBConfig

	db.Host = os.Getenv("DB_HOST")
	if db.Host == "" {
		db.Host = "localhost"
	}

	portStr := os.Getenv("DB_PORT")
	if portStr == "" {
		portStr = "5432"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("[config] DB_PORT no es un número: %q", portStr)
	}
	db.Port = port
	db.User = os.Getenv("DB_USER")
	db.Password = os.Getenv("DB_PASSWORD")
	db.Name = os.Getenv("DB_NAME")

	// Seguro por defecto: si no se configura, la conexión exige TLS
	db.SSLMode = os.Getenv("DB_SSLMODE")
	if db.SSLMode == "" {
		db.SSLMode = "require"
	}

	if db.Port < 1 || db.Port > 65535 {
		return nil, fmt.Errorf("[config] DB_PORT fuera de rango: %d", db.Port)
	}
	if db.User == "" || db.Password == "" || db.Name == "" {
		return nil, fmt.Errorf("[config] DB_USER, DB_PASSWORD y DB_NAME son obligatorias")
	}
	if !slices.Contains(validSSLModes, db.SSLMode) {
		return nil, fmt.Errorf("[config] DB_SSLMODE debe ser uno de %v: %q", validSSLModes, db.SSLMode)
	}

	return &db, nil
}

// DSN arma la cadena de conexión a PostgreSQL. Usuario y contraseña se escapan con url.UserPassword.
// Contiene la contraseña: nunca se registra en logs ni en errores.
func (c DBConfig) DSN() string {
	dsn := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(c.User, c.Password),
		Host:     net.JoinHostPort(c.Host, strconv.Itoa(c.Port)),
		Path:     "/" + c.Name,
		RawQuery: url.Values{"sslmode": []string{c.SSLMode}}.Encode(),
	}
	return dsn.String()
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

func GetDBConfig() DBConfig {
	return appConfig.DBConfig
}

func GetTeamsConfig() TeamsConfig {
	return appConfig.TeamsConfig
}

func GetAuthConfig() AuthConfig {
	return appConfig.AuthConfig
}
