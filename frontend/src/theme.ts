import type { ThemeConfig } from "antd";
import esES from "antd/locale/es_ES";
import type { Severity } from "./lib/api";

export const locale = esES;

// Paleta inspirada en los tableros de Mercado Libre: barra amarilla, acciones en azul y fondo gris claro
export const COLORS = {
  yellow: "#FFE600",
  blue: "#3483FA",
  blueDark: "#2968C8",
  ink: "#333333",
  muted: "#666666",
  bg: "#EDEDED",
  line: "#E6E6E6",
  green: "#00733A",
};

export const SEVERITY_COLORS: Record<Severity, string> = {
  CRITICAL: "#E0303B",
  HIGH: "#F27A1A",
  MEDIUM: "#C9A200",
  LOW: "#00A650",
  UNKNOWN: "#999999",
};

export const SEVERITY_LABELS: Record<Severity, string> = {
  CRITICAL: "Críticas",
  HIGH: "Altas",
  MEDIUM: "Medias",
  LOW: "Bajas",
  UNKNOWN: "Sin CVSS v3",
};

export const theme: ThemeConfig = {
  token: {
    colorPrimary: COLORS.blue,
    colorLink: COLORS.blue,
    colorText: COLORS.ink,
    colorTextSecondary: COLORS.muted,
    colorBgLayout: COLORS.bg,
    colorBorderSecondary: COLORS.line,
    colorSuccess: COLORS.green,
    borderRadius: 6,
    fontSize: 15,
    fontFamily: '"Nunito Sans", "Segoe UI", system-ui, -apple-system, Arial, sans-serif',
    controlHeight: 44,
  },
  components: {
    Card: { paddingLG: 24 },
    Button: { fontWeight: 700 },
    Table: { headerBg: "#FFFFFF", headerColor: COLORS.muted, cellPaddingBlock: 14 },
  },
};
