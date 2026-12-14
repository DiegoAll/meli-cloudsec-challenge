import { useAuth0 } from "@auth0/auth0-react";
import { Button, Card, Typography } from "antd";
import { Logo } from "../components/Logo";

export default function LoginPage() {
  const { loginWithRedirect } = useAuth0();

  return (
    <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", padding: 16 }}>
      <Card style={{ maxWidth: 420, width: "100%", textAlign: "center" }}>
        <Logo size={72} />
        <Typography.Title level={3} style={{ marginBottom: 4 }}>
          VulnTracker
        </Typography.Title>
        <Typography.Paragraph type="secondary">
          Vulnerabilidades de NIST NVD por severidad y el riesgo pendiente de tu equipo.
        </Typography.Paragraph>
        <Button
          type="primary"
          size="large"
          block
          onClick={() => loginWithRedirect({ authorizationParams: { connection: "google-oauth2" } })}
        >
          Iniciar sesión con Google
        </Button>
      </Card>
    </div>
  );
}
