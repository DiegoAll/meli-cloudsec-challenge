package config

import (
	"fmt"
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
	return nil
}

// Funciones getter de la configuración
func GetServerConfig() ServerConfig {
	return appConfig.ServerConfig
}
