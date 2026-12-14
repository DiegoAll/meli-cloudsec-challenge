import { Card, Skeleton } from "antd";
import { SEVERITIES, type PendingSummary } from "../lib/api";
import { SEVERITY_COLORS, SEVERITY_LABELS } from "../theme";

const number = new Intl.NumberFormat("es-CO");

// Riesgo pendiente del equipo (endpoint 3): el total por severidad menos lo que el equipo corrigió
export function PendingRisk({ pending }: { pending?: PendingSummary }) {
  const max = pending ? Math.max(...SEVERITIES.map((s) => pending.by_severity[s] ?? 0), 1) : 1;
  const corrected = pending ? SEVERITIES.reduce((sum, s) => sum + (pending.remediated[s] ?? 0), 0) : 0;

  return (
    <Card title="Riesgo pendiente del equipo" style={{ height: "100%" }}>
      {!pending ? (
        <Skeleton active />
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          <div className="risk-row" style={{ fontSize: 12, color: "#666666" }}>
            <span>Severidad</span>
            <span />
            <span style={{ textAlign: "right" }}>Pendientes</span>
            <span style={{ textAlign: "right" }}>Corregidas</span>
          </div>
          {SEVERITIES.map((severity) => {
            const value = pending.by_severity[severity] ?? 0;
            const fixed = pending.remediated[severity] ?? 0;
            return (
              <div key={severity} className="risk-row" style={{ fontSize: 14 }}>
                <span style={{ fontWeight: 700 }}>{SEVERITY_LABELS[severity]}</span>
                <div style={{ height: 10, background: "#F5F5F5", borderRadius: 5 }}>
                  <div
                    style={{
                      width: `${Math.max((value / max) * 100, 1)}%`,
                      height: "100%",
                      background: SEVERITY_COLORS[severity],
                      borderRadius: 5,
                    }}
                  />
                </div>
                <span style={{ textAlign: "right", fontWeight: 700 }}>{number.format(value)}</span>
                <span style={{ textAlign: "right", fontWeight: fixed ? 700 : 400, color: fixed ? "#00733A" : "#666666" }}>
                  {number.format(fixed)}
                </span>
              </div>
            );
          })}
          <div style={{ marginTop: 8, paddingTop: 20, borderTop: "1px solid #EDEDED", display: "flex", gap: 32, flexWrap: "wrap" }}>
            <div>
              <div style={{ fontSize: 13, color: "#666666" }}>Total pendiente</div>
              <div style={{ fontSize: 24, fontWeight: 800 }}>{number.format(pending.total)}</div>
            </div>
            <div>
              <div style={{ fontSize: 13, color: "#666666" }}>Corregidas por el equipo</div>
              <div style={{ fontSize: 24, fontWeight: 800, color: "#00733A" }}>{number.format(corrected)}</div>
            </div>
          </div>
        </div>
      )}
    </Card>
  );
}
