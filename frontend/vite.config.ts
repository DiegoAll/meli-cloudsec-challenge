import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// En desarrollo, /api se envía a la API local (docker compose, puerto 8088). Así el navegador habla
// con un solo origen y la API no necesita CORS; en GKE el Ingress hace lo mismo.
export default defineConfig({
  plugins: [react()],
  build: {
    // antd completo pesa cerca de 1 MB sin comprimir (310 kB con gzip)
    chunkSizeWarningLimit: 1024,
    rollupOptions: {
      output: {
        // antd por separado: cambia menos que el código del tablero y el navegador lo guarda en caché
        manualChunks: { antd: ["antd", "@ant-design/icons"], react: ["react", "react-dom", "react-router-dom"] },
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      "/api": "http://localhost:8088",
    },
  },
});
