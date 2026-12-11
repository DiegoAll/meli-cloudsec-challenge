package config

import "testing"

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
