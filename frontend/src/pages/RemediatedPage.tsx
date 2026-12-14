import { Alert, Card, Table, Tag, Typography } from "antd";
import type { ColumnsType } from "antd/es/table";
import { useEffect, useState } from "react";
import { ApiError, useApi, type Finding, type RemediationList } from "../lib/api";
import { shortSub } from "../lib/session";
import { SEVERITY_COLORS } from "../theme";

const PAGE_SIZE = 20;
const date = new Intl.DateTimeFormat("es-CO", { dateStyle: "medium", timeStyle: "short" });

const columns: ColumnsType<Finding> = [
  {
    title: "CVE",
    dataIndex: "cve_id",
    width: "18%",
    render: (cve: string) => (
      <a href={`https://nvd.nist.gov/vuln/detail/${cve}`} target="_blank" rel="noreferrer">
        <strong>{cve}</strong>
      </a>
    ),
  },
  {
    title: "Severidad",
    dataIndex: "severity",
    width: "14%",
    render: (severity: Finding["severity"]) => (
      <Tag color={SEVERITY_COLORS[severity]} style={{ fontWeight: 700 }}>
        {severity}
      </Tag>
    ),
  },
  { title: "Notas", dataIndex: "notes", width: "34%", render: (notes?: string) => notes || "—" },
  { title: "Registrada por", dataIndex: "remediated_by", width: "18%", render: (sub?: string) => shortSub(sub) },
  {
    title: "Fecha",
    dataIndex: "remediated_at",
    width: "16%",
    render: (value?: string) => <span style={{ whiteSpace: "nowrap" }}>{value ? date.format(new Date(value)) : "—"}</span>,
  },
];

// Vulnerabilidades corregidas por el equipo del token (FR-006), paginadas en la API
export default function RemediatedPage() {
  const api = useApi();
  const [page, setPage] = useState(1);
  const [data, setData] = useState<RemediationList>();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string>();

  useEffect(() => {
    setLoading(true);
    api
      .listRemediations(PAGE_SIZE, (page - 1) * PAGE_SIZE)
      .then(setData)
      .catch((err) => setError(err instanceof ApiError ? err.message : "No se pudieron cargar las corregidas"))
      .finally(() => setLoading(false));
  }, [api, page]);

  return (
    <>
      <Typography.Title level={2} style={{ margin: 0, fontWeight: 700 }}>
        Corregidas por el equipo
      </Typography.Title>
      {error && <Alert type="error" showIcon message={error} />}
      <Card>
        <Table
          rowKey="id"
          columns={columns}
          dataSource={data?.items}
          loading={loading}
          scroll={{ x: 640 }}
          locale={{ emptyText: "Tu equipo aún no registra vulnerabilidades corregidas" }}
          pagination={{
            current: page,
            pageSize: PAGE_SIZE,
            total: data?.total ?? 0,
            onChange: setPage,
            showSizeChanger: false,
            showTotal: (total) => `${total} ${total === 1 ? "vulnerabilidad" : "vulnerabilidades"}`,
          }}
        />
      </Card>
    </>
  );
}
