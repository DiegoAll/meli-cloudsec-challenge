package utils

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// JSONResponse es la estructura estándar de todas las respuestas de la API.
type JSONResponse struct {
	Error   bool        `json:"error"`
	Message string      `json:"message"`
	Data    interface{} `json:"data,omitempty"`
}

// ReadJSON lee el cuerpo de una solicitud HTTP y lo decodifica en la estructura de datos proporcionada.
func ReadJSON(w http.ResponseWriter, r *http.Request, data interface{}) error {
	maxBytes := 1048576 // 1 MB
	r.Body = http.MaxBytesReader(w, r.Body, int64(maxBytes))

	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields() // Rechaza campos que no existen en la estructura

	if err := dec.Decode(data); err != nil {
		return clientError(err)
	}

	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("el cuerpo debe tener un solo valor JSON")
	}

	return nil
}

// clientError traduce los errores de decodificación en mensajes claros para el cliente.
func clientError(err error) error {
	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	var maxBytesErr *http.MaxBytesError

	switch {
	case errors.Is(err, io.EOF):
		return errors.New("cuerpo de la solicitud vacío")
	case errors.As(err, &syntaxErr), errors.Is(err, io.ErrUnexpectedEOF):
		return errors.New("formato JSON inválido")
	case errors.As(err, &typeErr):
		return fmt.Errorf("tipo de dato inválido en el campo %q", typeErr.Field)
	case strings.HasPrefix(err.Error(), "json: unknown field "):
		return fmt.Errorf("campo no permitido: %s", strings.TrimPrefix(err.Error(), "json: unknown field "))
	case errors.As(err, &maxBytesErr):
		return errors.New("el cuerpo de la solicitud supera 1 MB")
	default:
		return errors.New("no se pudo leer el cuerpo de la solicitud")
	}
}

// WriteJSON escribe una respuesta JSON al cliente.
func WriteJSON(w http.ResponseWriter, status int, data interface{}, headers ...http.Header) error {
	out, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("error al serializar JSON: %w", err)
	}

	if len(headers) > 0 {
		for key, value := range headers[0] {
			w.Header()[key] = value
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if _, err := w.Write(out); err != nil {
		return fmt.Errorf("error al escribir la respuesta JSON: %w", err)
	}

	return nil
}

// ErrorJSON envía un error como respuesta JSON.
// Sin código explícito responde 500. En errores 5xx no se envía el detalle interno al cliente
// (rutas, SQL, respuestas de servicios externos): ese detalle se registra en el log desde el controlador.
func ErrorJSON(w http.ResponseWriter, err error, status ...int) error {
	statusCode := http.StatusInternalServerError

	if len(status) > 0 {
		statusCode = status[0]
	}

	message := err.Error()
	if statusCode >= http.StatusInternalServerError {
		message = "error interno del servidor"
	}

	payload := JSONResponse{
		Error:   true,
		Message: message,
	}

	return WriteJSON(w, statusCode, payload)
}
