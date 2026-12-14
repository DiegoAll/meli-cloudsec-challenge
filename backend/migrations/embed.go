// Package migrations contiene las migraciones SQL de la base de datos, embebidas en el binario
// de cmd/migrate para que la imagen no dependa de archivos externos.
package migrations

import "embed"

//go:embed *.sql
var FS embed.FS
