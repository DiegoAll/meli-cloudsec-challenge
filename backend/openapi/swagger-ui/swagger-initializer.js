// Configuración de Swagger UI para vuln-tracker. Va en un archivo aparte, no inline, para cumplir la
// CSP script-src 'self'.
window.onload = function () {
  const ui = SwaggerUIBundle({
    url: "vuln-tracker.yaml", // Spec fijo, servido por la misma API
    dom_id: "#swagger-ui",
    deepLinking: true,
    presets: [SwaggerUIBundle.presets.apis],
    layout: "BaseLayout", // Sin la barra superior que permite cargar specs de otras URLs
    oauth2RedirectUrl: window.location.origin + "/docs/oauth2-redirect.html",
    persistAuthorization: false, // El token no se guarda en localStorage
  });

  ui.initOAuth({
    clientId: "5wc0Ie5hOPvZxEiQ2oYX9piJDUIM1kVn", // Público por diseño: app SPA de Auth0, sin secret
    usePkceWithAuthorizationCodeGrant: true,
    scopes: ["read:vulnerabilities", "write:remediations"],
    additionalQueryStringParams: {
      audience: "https://vuln-tracker.api", // Sin audience, Auth0 entrega un token opaco que la API rechaza
      connection: "google-oauth2", // Lleva directo al login de Google
    },
  });

  window.ui = ui;
};
