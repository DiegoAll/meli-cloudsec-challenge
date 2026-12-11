package config

type Config struct {
	ServerConfig ServerConfig `json:"server_config"`
}

type ServerConfig struct {
	Port int `json:"port"`
}
