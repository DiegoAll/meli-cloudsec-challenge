import { Alert, Button, Card, Form, Input } from "antd";
import { useState } from "react";
import { ApiError, useApi, type RemediationResult } from "../lib/api";

const CVE_PATTERN = /^CVE-\d{4}-\d{4,19}$/i;

interface FormValues {
  cve_id: string;
  notes?: string;
}

// Registro de una vulnerabilidad corregida (endpoint 2). El equipo no se envía: la API lo toma del token.
export function RemediationForm({ onRegistered }: { onRegistered: () => void }) {
  const api = useApi();
  const [form] = Form.useForm<FormValues>();
  const [saving, setSaving] = useState(false);
  const [result, setResult] = useState<RemediationResult>();
  const [error, setError] = useState<string>();

  async function submit(values: FormValues) {
    setSaving(true);
    setError(undefined);
    setResult(undefined);
    try {
      const registered = await api.registerRemediation(values.cve_id.trim().toUpperCase(), values.notes?.trim() || undefined);
      setResult(registered);
      form.resetFields();
      onRegistered();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "No se pudo registrar la vulnerabilidad");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card title="Registrar vulnerabilidad corregida" style={{ height: "100%" }}>
      <p style={{ marginTop: 0, fontSize: 13, color: "#666666" }}>El CVE se valida contra NVD. El equipo sale de tu sesión.</p>
      <Form form={form} layout="vertical" onFinish={submit} requiredMark={false}>
        <Form.Item
          label="CVE"
          name="cve_id"
          rules={[
            { required: true, message: "Escribe el identificador del CVE" },
            { pattern: CVE_PATTERN, message: "Formato CVE-AAAA-NNNN" },
          ]}
        >
          <Input placeholder="CVE-2024-3094" autoComplete="off" />
        </Form.Item>
        <Form.Item label="Notas (opcional)" name="notes" rules={[{ max: 1000, message: "Máximo 1000 caracteres" }]}>
          <Input.TextArea rows={3} placeholder="Cómo se corrigió" />
        </Form.Item>
        <Button type="primary" htmlType="submit" block size="large" loading={saving}>
          Registrar
        </Button>
      </Form>
      {result && (
        <Alert
          style={{ marginTop: 16 }}
          type="success"
          showIcon
          message={
            <>
              <strong>{result.finding.cve_id}</strong>{" "}
              {result.created ? "registrado para tu equipo" : "ya estaba registrado para tu equipo"} · {result.finding.severity}
            </>
          }
        />
      )}
      {error && <Alert style={{ marginTop: 16 }} type="error" showIcon message={error} />}
    </Card>
  );
}
