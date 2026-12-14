// Logo de VulnTracker: el mismo de la pantalla de login de Auth0 y de Swagger UI
export function Logo({ size = 38 }: { size?: number }) {
  return <img src="/logo.svg" width={size} height={size} alt="" aria-hidden="true" />;
}
