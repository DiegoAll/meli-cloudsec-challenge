// Configuración pública de Auth0. El client id de una SPA no es un secreto: la app usa PKCE y no
// tiene client secret. Los valores por defecto son los del tenant del reto.
export const AUTH0_DOMAIN = import.meta.env.VITE_AUTH0_DOMAIN ?? "vuln-tracker.us.auth0.com";
export const AUTH0_CLIENT_ID = import.meta.env.VITE_AUTH0_CLIENT_ID ?? "5wc0Ie5hOPvZxEiQ2oYX9piJDUIM1kVn";
export const AUTH0_AUDIENCE = import.meta.env.VITE_AUTH0_AUDIENCE ?? "https://vuln-tracker.api";

// Permisos que pide el tablero: leer los resúmenes y registrar remediaciones
export const AUTH0_SCOPE = "openid profile read:vulnerabilities write:remediations";

// Claim del access token con el equipo del usuario (lo agrega la Action de Auth0)
export const TEAM_CLAIM = "https://vuln-tracker/team";
