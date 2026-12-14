import { Alert, Col, Row, Tag, Typography } from "antd";
import { useCallback, useEffect, useState } from "react";
import { PendingRisk } from "../components/PendingRisk";
import { RemediationForm } from "../components/RemediationForm";
import { SeverityCards } from "../components/SeverityCards";
import { ApiError, useApi, type PendingSummary, type SeveritySummary } from "../lib/api";
import { useTeam } from "../lib/session";

const dateTime = new Intl.DateTimeFormat("es-CO", { dateStyle: "medium", timeStyle: "short" });

export default function SummaryPage() {
  const api = useApi();
  const team = useTeam();
  const [summary, setSummary] = useState<SeveritySummary>();
  const [pending, setPending] = useState<PendingSummary>();
  const [error, setError] = useState<string>();

  const loadPending = useCallback(() => {
    if (!team) return;
    api
      .getPending(team)
      .then(setPending)
      .catch((err) => setError(err instanceof ApiError ? err.message : "No se pudo cargar el riesgo pendiente"));
  }, [api, team]);

  useEffect(() => {
    api
      .getSummary()
      .then(setSummary)
      .catch((err) => setError(err instanceof ApiError ? err.message : "No se pudo cargar el resumen"));
  }, [api]);

  useEffect(loadPending, [loadPending]);

  return (
    <>
      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "flex-end", justifyContent: "space-between", gap: 12 }}>
        <div>
          <Typography.Title level={2} style={{ margin: 0, fontWeight: 700 }}>
            Resumen de vulnerabilidades
          </Typography.Title>
          {summary && (
            <Typography.Text type="secondary">
              Fuente {summary.source} · CVSS {summary.cvss_version} · actualizado el {dateTime.format(new Date(summary.generated_at))}
            </Typography.Text>
          )}
        </div>
        {summary && (
          <Tag color={summary.stale ? "warning" : "success"} style={{ borderRadius: 16, padding: "4px 12px" }}>
            {summary.stale ? "Copia guardada: NVD no respondió" : "Datos al día"}
          </Tag>
        )}
      </div>

      {error && <Alert type="error" showIcon message={error} closable onClose={() => setError(undefined)} />}

      <SeverityCards summary={summary} />

      <Row gutter={[24, 24]} align="stretch">
        <Col xs={24} lg={15}>
          <PendingRisk pending={pending} />
        </Col>
        <Col xs={24} lg={9}>
          <RemediationForm onRegistered={loadPending} />
        </Col>
      </Row>
    </>
  );
}
