import { Card, Col, Row, Skeleton } from "antd";
import { SEVERITIES, type SeveritySummary } from "../lib/api";
import { SEVERITY_COLORS, SEVERITY_LABELS } from "../theme";

const number = new Intl.NumberFormat("es-CO");
const percent = new Intl.NumberFormat("es-CO", { style: "percent", minimumFractionDigits: 1, maximumFractionDigits: 1 });

function StatCard({ label, value, hint, color }: { label: string; value: number; hint: string; color?: string }) {
  return (
    <Card>
      <div style={{ fontSize: 13, color: "#666666", display: "flex", alignItems: "center", gap: 8 }}>
        {color && <span className="severity-dot" style={{ background: color }} />}
        {label}
      </div>
      <div style={{ fontSize: 30, fontWeight: 800, marginTop: 6 }}>{number.format(value)}</div>
      <div style={{ fontSize: 12, color: "#666666", marginTop: 4 }}>{hint}</div>
    </Card>
  );
}

// Tarjetas del endpoint 1: total de NVD y conteo por severidad
export function SeverityCards({ summary }: { summary?: SeveritySummary }) {
  if (!summary) {
    return <Skeleton active paragraph={{ rows: 2 }} />;
  }

  return (
    <Row gutter={[16, 16]}>
      <Col xs={12} md={8} xl={4}>
        <StatCard label="Total en NVD" value={summary.total} hint="CVE publicados" />
      </Col>
      {SEVERITIES.map((severity) => (
        <Col key={severity} xs={12} md={8} xl={4}>
          <StatCard
            label={SEVERITY_LABELS[severity]}
            value={summary.by_severity[severity] ?? 0}
            hint={`${percent.format((summary.by_severity[severity] ?? 0) / summary.total)} del total`}
            color={SEVERITY_COLORS[severity]}
          />
        </Col>
      ))}
    </Row>
  );
}
