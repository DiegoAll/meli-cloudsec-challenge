package utils

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type payload struct {
	CVEID string `json:"cve_id"`
}

func TestReadJSON(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantErr string
	}{
		{name: "cuerpo válido", body: `{"cve_id":"CVE-2024-3094"}`},
		{name: "cuerpo vacío", body: ``, wantErr: "cuerpo de la solicitud vacío"},
		{name: "JSON inválido", body: `{"cve_id":`, wantErr: "formato JSON inválido"},
		{name: "campo no permitido", body: `{"cve_id":"CVE-2024-3094","admin":true}`, wantErr: "campo no permitido"},
		{name: "tipo inválido", body: `{"cve_id":123}`, wantErr: "tipo de dato inválido"},
		{name: "más de un valor JSON", body: `{"cve_id":"a"}{"cve_id":"b"}`, wantErr: "un solo valor JSON"},
		{name: "cuerpo mayor a 1 MB", body: `{"cve_id":"` + strings.Repeat("a", 1048576) + `"}`, wantErr: "supera 1 MB"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tt.body))

			var p payload
			err := ReadJSON(w, r, &p)

			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("error inesperado: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %v, se esperaba que contuviera %q", err, tt.wantErr)
			}
		})
	}
}

func TestErrorJSON(t *testing.T) {
	tests := []struct {
		name        string
		err         error
		status      []int
		wantStatus  int
		wantMessage string
	}{
		{name: "error de cliente muestra el mensaje", err: errors.New("formato de CVE inválido"), status: []int{http.StatusBadRequest}, wantStatus: 400, wantMessage: "formato de CVE inválido"},
		{name: "sin código responde 500", err: errors.New("detalle interno"), wantStatus: 500, wantMessage: "error interno del servidor"},
		{name: "error 5xx oculta el detalle", err: errors.New("pq: connection refused"), status: []int{http.StatusBadGateway}, wantStatus: 502, wantMessage: "error interno del servidor"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			if err := ErrorJSON(w, tt.err, tt.status...); err != nil {
				t.Fatalf("error inesperado: %v", err)
			}

			if w.Code != tt.wantStatus {
				t.Errorf("status = %d, se esperaba %d", w.Code, tt.wantStatus)
			}

			var resp JSONResponse
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatalf("respuesta no es JSON: %v", err)
			}
			if !resp.Error || resp.Message != tt.wantMessage {
				t.Errorf("respuesta = %+v, se esperaba error=true y mensaje %q", resp, tt.wantMessage)
			}
		})
	}
}

func TestWriteJSONHeaders(t *testing.T) {
	w := httptest.NewRecorder()
	headers := http.Header{"X-Request-Id": []string{"abc123"}}

	if err := WriteJSON(w, http.StatusOK, JSONResponse{Message: "ok"}, headers); err != nil {
		t.Fatalf("error inesperado: %v", err)
	}

	if got := w.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := w.Header().Get("X-Request-Id"); got != "abc123" {
		t.Errorf("X-Request-Id = %q", got)
	}
}
