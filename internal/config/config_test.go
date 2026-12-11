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
