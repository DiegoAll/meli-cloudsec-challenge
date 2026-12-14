package logger

import (
	"log/slog"
	"os"
	"strings"
)

// Init crea el logger de la aplicación.
// Por defecto escribe JSON (lo indexa Cloud Logging); con LOG_FORMAT=text escribe texto legible para desarrollo local.
// El nivel se define con LOG_LEVEL (debug, info, warn, error). Por defecto: info.
func Init() *slog.Logger {
	opts := &slog.HandlerOptions{Level: parseLevel(os.Getenv("LOG_LEVEL"))}

	var handler slog.Handler
	if strings.EqualFold(os.Getenv("LOG_FORMAT"), "text") {
		handler = slog.NewTextHandler(os.Stdout, opts)
	} else {
		handler = slog.NewJSONHandler(os.Stdout, opts)
	}

	return slog.New(handler)
}

// parseLevel convierte el valor de LOG_LEVEL en un nivel de slog.
func parseLevel(level string) slog.Level {
	switch strings.ToLower(level) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
