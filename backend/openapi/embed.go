// Package openapi contiene la especificación OpenAPI y Swagger UI, embebidos en el binario de la API
// para servir /docs sin archivos externos ni CDN.
//
// Los archivos de Swagger UI vienen de swagger-ui-dist 5.36.0 (licencia Apache-2.0), con la
// integridad verificada contra el registro de npm. index.html y swagger-initializer.js son propios.
package openapi

import (
	"embed"
	"io/fs"
)

//go:embed vuln-tracker.yaml
var Spec []byte

//go:embed swagger-ui
var swaggerUIFiles embed.FS

// SwaggerUI retorna los archivos de Swagger UI con la carpeta swagger-ui como raíz.
func SwaggerUI() fs.FS {
	files, err := fs.Sub(swaggerUIFiles, "swagger-ui")
	if err != nil {
		// Solo falla si la ruta es inválida, y es una constante verificada al compilar
		panic(err)
	}
	return files
}
