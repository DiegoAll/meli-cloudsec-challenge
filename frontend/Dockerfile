# Build multietapa: se compila el tablero con Node y se sirve con nginx de Chainguard (sin shell,
# usuario nonroot 65532). Ambas imágenes fijadas por digest (SECURITY.md §2).
FROM --platform=$BUILDPLATFORM node:24-alpine@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4 AS build

WORKDIR /src

# Primero las dependencias, para aprovechar la caché de capas. Sin scripts de instalación.
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts

COPY . .
RUN npm run build

FROM cgr.dev/chainguard/nginx@sha256:462eb4d9a3fd4953fefb31059a3d843b1f86f303130e6f31d32752e79bd635cd

COPY nginx.conf /etc/nginx/nginx.conf
COPY security-headers.conf /etc/nginx/security-headers.conf
COPY --from=build /src/dist /usr/share/nginx/html

USER 65532:65532
EXPOSE 8080
