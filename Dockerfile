# Build multietapa: se compila en una imagen con Go y se ejecuta en una imagen distroless
# sin shell ni gestor de paquetes. Ambas imágenes fijadas por digest (SECURITY.md §2).

# La etapa de build corre en la plataforma de quien compila y genera el binario para la plataforma destino
# (por defecto la del host; en el pipeline, linux/amd64 como los nodos de GKE).
FROM --platform=$BUILDPLATFORM golang:1.27.2-alpine@sha256:f92b6ef800e499660581efdabdf25d9d817a9d124eaf900924f0504e7e27e12d AS build

ARG TARGETOS
ARG TARGETARCH

WORKDIR /src

# Primero las dependencias, para aprovechar la caché de capas
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Binario estático, sin rutas locales ni símbolos de depuración
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/vuln-tracker ./cmd/api

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

COPY --from=build /out/vuln-tracker /vuln-tracker

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/vuln-tracker"]
