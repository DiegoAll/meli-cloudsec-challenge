import { useAuth0 } from "@auth0/auth0-react";
import { useCallback, useMemo } from "react";

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";

export const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];

// Envoltorio común de todas las respuestas de la API
interface Envelope<T> {
  error: boolean;
  message: string;
  data?: T;
}

export interface SeveritySummary {
  total: number;
  by_severity: Record<Severity, number>;
  cvss_version: string;
  source: string;
  generated_at: string;
  stale: boolean;
}

export interface PendingSummary extends SeveritySummary {
  remediated: Record<Severity, number>;
  team?: string;
}

export interface Finding {
  id: string;
  cve_id: string;
  team: string;
  severity: Severity;
  status: "OPEN" | "REMEDIATED";
  notes?: string;
  remediated_by?: string;
  remediated_at?: string;
  created_at: string;
}

export interface RemediationList {
  items: Finding[];
  total: number;
  limit: number;
  offset: number;
}

export interface RemediationResult {
  finding: Finding;
  created: boolean;
}

// Error con el código HTTP y el mensaje que entrega la API
export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

// useApi entrega las llamadas a la API con el access token de la sesión. El token vive en memoria
// (caché por defecto de Auth0), no en localStorage.
export function useApi() {
  const { getAccessTokenSilently } = useAuth0();

  const request = useCallback(
    async <T,>(path: string, init: RequestInit = {}): Promise<{ status: number; body: Envelope<T> }> => {
      const token = await getAccessTokenSilently();
      const response = await fetch(path, {
        ...init,
        headers: { ...init.headers, Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      });
      const body = (await response.json().catch(() => ({ error: true, message: "Respuesta inválida de la API" }))) as Envelope<T>;
      if (!response.ok || body.error) {
        throw new ApiError(response.status, body.message);
      }
      return { status: response.status, body };
    },
    [getAccessTokenSilently],
  );

  const getSummary = useCallback(
    async () => (await request<SeveritySummary>("/api/v1/vulnerabilities/summary")).body.data!,
    [request],
  );

  const getPending = useCallback(
    async (team: string) =>
      (await request<PendingSummary>(`/api/v1/vulnerabilities/pending?team=${encodeURIComponent(team)}`)).body.data!,
    [request],
  );

  const listRemediations = useCallback(
    async (limit: number, offset: number) =>
      (await request<RemediationList>(`/api/v1/vulnerabilities/remediated?limit=${limit}&offset=${offset}`)).body.data!,
    [request],
  );

  const registerRemediation = useCallback(
    async (cveId: string, notes?: string): Promise<RemediationResult> => {
      const payload = notes ? { cve_id: cveId, notes } : { cve_id: cveId };
      const { status, body } = await request<Finding>("/api/v1/vulnerabilities/remediated", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      return { finding: body.data!, created: status === 201 };
    },
    [request],
  );

  // Un objeto estable entre renders: las páginas lo usan como dependencia de useEffect y uno nuevo en
  // cada render volvería a disparar las peticiones sin fin.
  return useMemo(
    () => ({ getSummary, getPending, listRemediations, registerRemediation }),
    [getSummary, getPending, listRemediations, registerRemediation],
  );
}
