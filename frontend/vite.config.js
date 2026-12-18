import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const frontendRoot = dirname(fileURLToPath(import.meta.url));
const projectRoot = resolve(frontendRoot, "..");
const httpsEnabled = process.env.NETSEC_FRONTEND_HTTPS === "true";

function readTlsFile(environmentVariable, defaultFilename) {
  const filePath = resolve(
    process.env[environmentVariable] ?? resolve(projectRoot, ".netsec", "certs", defaultFilename),
  );
  if (!existsSync(filePath)) {
    throw new Error(
      `HTTPS frontend certificate file not found: ${filePath}. Generate the localhost certificate in the NETSEC HTTPS Lab first.`,
    );
  }
  return readFileSync(filePath);
}

export default defineConfig({
  plugins: [react()],
  server: {
    host: "localhost",
    port: 5173,
    strictPort: true,
    https: httpsEnabled
      ? {
          cert: readTlsFile("NETSEC_TLS_CERT_FILE", "localhost-cert.pem"),
          key: readTlsFile("NETSEC_TLS_KEY_FILE", "localhost-key.pem"),
        }
      : undefined,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8000",
        changeOrigin: true,
      },
    },
  },
});
