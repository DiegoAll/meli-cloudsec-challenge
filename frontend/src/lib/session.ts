import { useAuth0 } from "@auth0/auth0-react";
import { useEffect, useState } from "react";
import { TEAM_CLAIM } from "./config";

// useTeam lee el equipo del access token. Solo se usa para mostrarlo: quien decide el equipo es la
// API, que valida la firma del token. Aquí basta con decodificar el payload.
export function useTeam(): string | undefined {
  const { getAccessTokenSilently } = useAuth0();
  const [team, setTeam] = useState<string>();

  useEffect(() => {
    getAccessTokenSilently()
      .then((token) => {
        const encoded = token?.split(".")[1];
        if (!encoded) return;
        const payload = JSON.parse(atob(encoded.replace(/-/g, "+").replace(/_/g, "/")));
        setTeam(payload[TEAM_CLAIM]);
      })
      .catch(() => setTeam(undefined));
  }, [getAccessTokenSilently]);

  return team;
}

// shortSub recorta el sub de Auth0 para mostrarlo: google-oauth2|110312345 pasa a google-oauth2|1103…
export function shortSub(sub?: string): string {
  if (!sub) return "—";
  const [provider, id] = sub.split("|");
  return id ? `${provider}|${id.slice(0, 4)}…` : sub;
}
