package config

import "testing"

// setRequiredEnv define las variables obligatorias para que LoadConfig no falle por ellas.
func setRequiredEnv(t *testing.T) {
	t.Helper()
	t.Setenv("VALKEY_PASSWORD", "clave-de-prueba")
	t.Setenv("DB_USER", "vulntracker")
	t.Setenv("DB_PASSWORD", "clave-de-prueba")
	t.Setenv("DB_NAME", "vulntracker")
	t.Setenv("AUTH_ISSUER", "https://vuln-tracker.us.auth0.com/")
	t.Setenv("AUTH_AUDIENCE", "https://vuln-tracker.api")
}

func TestLoadConfig(t *testing.T) {
	tests := []struct {
		name     string
		port     string
		wantPort int
		wantErr  bool
	}{
		{name: "sin variable usa el puerto por defecto", port: "", wantPort: 8080},
		{name: "puerto válido", port: "9090", wantPort: 9090},
		{name: "puerto no numérico", port: "abc", wantErr: true},
		{name: "puerto fuera de rango", port: "70000", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setRequiredEnv(t)
			t.Setenv("API_PORT", tt.port)

			config, err := LoadConfig()
			if tt.wantErr {
				if err == nil {
					t.Fatal("se esperaba un error y no hubo")
				}
				return
			}
			if err != nil {
				t.Fatalf("error inesperado: %v", err)
			}
			if config.ServerConfig.Port != tt.wantPort {
				t.Errorf("puerto = %d, se esperaba %d", config.ServerConfig.Port, tt.wantPort)
			}
		})
	}
}

func TestLoadNVDConfig(t *testing.T) {
	tests := []struct {
		name        string
		baseURL     string
		timeout     string
		wantBaseURL string
		wantTimeout int
		wantErr     bool
	}{
		{name: "valores por defecto", wantBaseURL: "https://services.nvd.nist.gov/rest/json/cves/2.0", wantTimeout: 10},
		{name: "URL y timeout propios", baseURL: "https://nvd.example.com/cves", timeout: "5", wantBaseURL: "https://nvd.example.com/cves", wantTimeout: 5},
		{name: "URL http no permitida", baseURL: "http://services.nvd.nist.gov/rest/json/cves/2.0", wantErr: true},
		{name: "URL sin host", baseURL: "https://", wantErr: true},
		{name: "timeout no numérico", timeout: "diez", wantErr: true},
		{name: "timeout fuera de rango", timeout: "120", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setRequiredEnv(t)
			t.Setenv("API_PORT", "")
			t.Setenv("NVD_BASE_URL", tt.baseURL)
			t.Setenv("NVD_TIMEOUT", tt.timeout)
			t.Setenv("NVD_API_KEY", "clave-de-prueba")

			config, err := LoadConfig()
			if tt.wantErr {
				if err == nil {
					t.Fatal("se esperaba un error y no hubo")
				}
				return
			}
			if err != nil {
				t.Fatalf("error inesperado: %v", err)
			}
			if config.NVDConfig.BaseURL != tt.wantBaseURL || config.NVDConfig.Timeout != tt.wantTimeout {
				t.Errorf("NVDConfig = %+v, se esperaba base %q y timeout %d", config.NVDConfig, tt.wantBaseURL, tt.wantTimeout)
			}
			if config.NVDConfig.APIKey != "clave-de-prueba" {
				t.Errorf("no se cargó NVD_API_KEY")
			}
		})
	}
}

func TestLoadCacheConfig(t *testing.T) {
	tests := []struct {
		name     string
		addr     string
		password string
		ttl      string
		wantAddr string
		wantTTL  int
		wantErr  bool
	}{
		{name: "valores por defecto", password: "clave", wantAddr: "localhost:6379", wantTTL: 3600},
		{name: "valores propios", addr: "cache:6379", password: "clave", ttl: "600", wantAddr: "cache:6379", wantTTL: 600},
		{name: "sin contraseña", password: "", wantErr: true},
		{name: "TTL no numérico", password: "clave", ttl: "una-hora", wantErr: true},
		{name: "TTL demasiado corto", password: "clave", ttl: "10", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setRequiredEnv(t)
			t.Setenv("VALKEY_ADDR", tt.addr)
			t.Setenv("VALKEY_PASSWORD", tt.password)
			t.Setenv("SUMMARY_CACHE_TTL", tt.ttl)

			config, err := LoadConfig()
			if tt.wantErr {
				if err == nil {
					t.Fatal("se esperaba un error y no hubo")
				}
				return
			}
			if err != nil {
				t.Fatalf("error inesperado: %v", err)
			}
			if config.CacheConfig.Addr != tt.wantAddr || config.CacheConfig.SummaryTTL != tt.wantTTL {
				t.Errorf("CacheConfig = addr %q, ttl %d; se esperaba %q y %d", config.CacheConfig.Addr, config.CacheConfig.SummaryTTL, tt.wantAddr, tt.wantTTL)
			}
		})
	}
}

func TestLoadDBConfig(t *testing.T) {
	tests := []struct {
		name        string
		env         map[string]string
		wantHost    string
		wantPort    int
		wantSSLMode string
		wantErr     bool
	}{
		{name: "valores por defecto", wantHost: "localhost", wantPort: 5432, wantSSLMode: "require"},
		{name: "valores propios", env: map[string]string{"DB_HOST": "db", "DB_PORT": "5433", "DB_SSLMODE": "disable"}, wantHost: "db", wantPort: 5433, wantSSLMode: "disable"},
		{name: "sin contraseña", env: map[string]string{"DB_PASSWORD": ""}, wantErr: true},
		{name: "sin base", env: map[string]string{"DB_NAME": ""}, wantErr: true},
		{name: "puerto no numérico", env: map[string]string{"DB_PORT": "cinco"}, wantErr: true},
		{name: "puerto fuera de rango", env: map[string]string{"DB_PORT": "70000"}, wantErr: true},
		{name: "sslmode prefer no permitido", env: map[string]string{"DB_SSLMODE": "prefer"}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setRequiredEnv(t)
			t.Setenv("DB_HOST", "")
			t.Setenv("DB_PORT", "")
			t.Setenv("DB_SSLMODE", "")
			for key, value := range tt.env {
				t.Setenv(key, value)
			}

			config, err := LoadConfig()
			if tt.wantErr {
				if err == nil {
					t.Fatal("se esperaba un error y no hubo")
				}
				return
			}
			if err != nil {
				t.Fatalf("error inesperado: %v", err)
			}
			db := config.DBConfig
			if db.Host != tt.wantHost || db.Port != tt.wantPort || db.SSLMode != tt.wantSSLMode {
				t.Errorf("DBConfig = %s:%d sslmode %s; se esperaba %s:%d sslmode %s", db.Host, db.Port, db.SSLMode, tt.wantHost, tt.wantPort, tt.wantSSLMode)
			}
		})
	}
}

func TestLoadTeamsConfig(t *testing.T) {
	tests := []struct {
		name      string
		teams     string
		wantCount int
		wantErr   bool
	}{
		{name: "equipos por defecto", wantCount: 8},
		{name: "lista propia", teams: "cloudsec,irt", wantCount: 2},
		{name: "con espacios", teams: "cloudsec, irt", wantErr: true},
		{name: "con mayúsculas", teams: "CloudSec", wantErr: true},
		{name: "repetido", teams: "irt,irt", wantErr: true},
		{name: "elemento vacío", teams: "irt,", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setRequiredEnv(t)
			t.Setenv("ALLOWED_TEAMS", tt.teams)

			config, err := LoadConfig()
			if tt.wantErr {
				if err == nil {
					t.Fatal("se esperaba un error y no hubo")
				}
				return
			}
			if err != nil {
				t.Fatalf("error inesperado: %v", err)
			}
			if len(config.TeamsConfig.Allowed) != tt.wantCount {
				t.Errorf("equipos = %v; se esperaban %d", config.TeamsConfig.Allowed, tt.wantCount)
			}
		})
	}
}

func TestDSN(t *testing.T) {
	db := DBConfig{Host: "db", Port: 5432, User: "vulntracker", Password: "p@ss:w/rd", Name: "vulntracker", SSLMode: "require"}

	// Los caracteres especiales de la contraseña se escapan para no romper la URL
	want := "postgres://vulntracker:p%40ss%3Aw%2Frd@db:5432/vulntracker?sslmode=require"
	if got := db.DSN(); got != want {
		t.Errorf("DSN() = %q; se esperaba %q", got, want)
	}
}

func TestLoadDBConfigSinElResto(t *testing.T) {
	// cmd/migrate no define VALKEY_PASSWORD: LoadDBConfig no debe exigirla
	t.Setenv("VALKEY_PASSWORD", "")
	t.Setenv("DB_USER", "migrador")
	t.Setenv("DB_PASSWORD", "clave")
	t.Setenv("DB_NAME", "vulntracker")

	db, err := LoadDBConfig()
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if db.User != "migrador" {
		t.Errorf("DB_USER = %q; se esperaba migrador", db.User)
	}
}

func TestLoadAuthConfig(t *testing.T) {
	tests := []struct {
		name     string
		issuer   string
		audience string
		wantErr  bool
	}{
		{name: "valores válidos", issuer: "https://vuln-tracker.us.auth0.com/", audience: "https://vuln-tracker.api"},
		{name: "sin issuer", issuer: "", audience: "https://vuln-tracker.api", wantErr: true},
		{name: "sin audience", issuer: "https://vuln-tracker.us.auth0.com/", audience: "", wantErr: true},
		{name: "issuer sin https", issuer: "http://vuln-tracker.us.auth0.com/", audience: "https://vuln-tracker.api", wantErr: true},
		{name: "issuer sin barra final", issuer: "https://vuln-tracker.us.auth0.com", audience: "https://vuln-tracker.api", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setRequiredEnv(t)
			t.Setenv("AUTH_ISSUER", tt.issuer)
			t.Setenv("AUTH_AUDIENCE", tt.audience)

			config, err := LoadConfig()
			if tt.wantErr {
				if err == nil {
					t.Fatal("se esperaba un error y no hubo")
				}
				return
			}
			if err != nil {
				t.Fatalf("error inesperado: %v", err)
			}
			if config.AuthConfig.Issuer != tt.issuer || config.AuthConfig.Audience != tt.audience {
				t.Errorf("AuthConfig = %+v", config.AuthConfig)
			}
		})
	}
}
