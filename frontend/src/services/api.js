const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "";

async function request(path, options) {
  const response = await fetch(`${API_BASE_URL}/api/v1${path}`, options);
  if (!response.ok) {
    let message = `Backend returned HTTP ${response.status}`;
    try {
      const body = await response.json();
      if (typeof body.detail === "string") message = body.detail;
    } catch {
      // Keep the HTTP status message when the server does not return JSON.
    }
    throw new Error(message);
  }
  return response.status === 204 ? null : response.json();
}

export function fetchApiHealth() {
  return request("/health");
}

export function fetchTopologies() {
  return request("/topologies");
}

export function createTopology(topology) {
  return request("/topologies", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(topology),
  });
}

export function updateTopology(id, topology) {
  return request(`/topologies/${id}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(topology),
  });
}

export function deleteTopology(id) {
  return request(`/topologies/${id}`, { method: "DELETE" });
}

export function fetchTopology(id) {
  return request(`/topologies/${id}`);
}

export function transmitPacket(simulation) {
  return request("/simulations/transmit", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(simulation),
  });
}

export function fetchSimulation(id) {
  return request(`/simulations/${id}`);
}

export function fetchRetainedSimulations() {
  return request("/analysis/simulations");
}

export function analyzeSimulation(id, engine = "scapy", packetIndex = 0) {
  return request(
    `/analysis/simulations/${id}?engine=${encodeURIComponent(engine)}&packet_index=${packetIndex}`,
  );
}

export function fetchTLSStatus() {
  return request("/tls/status");
}

export function generateTLSCertificate() {
  return request("/tls/certificate/generate", { method: "POST" });
}

export function startTLSServer() {
  return request("/tls/start", { method: "POST" });
}

export function stopTLSServer() {
  return request("/tls/stop", { method: "POST" });
}

export function exchangeTLSMessage(message) {
  return request("/tls/exchange", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ message }),
  });
}

async function browserTLSRequest(port, path, options = {}) {
  const endpoint = `https://localhost:${port}${path}`;
  let response;
  try {
    response = await fetch(endpoint, { cache: "no-store", ...options });
  } catch {
    throw new Error(
      "The browser could not establish a verified HTTPS connection. Check that the listener is running, the localhost certificate is trusted by Windows/Chrome, and the NETSEC frontend origin is allowed.",
    );
  }

  if (!response.ok) {
    let message = `HTTPS server returned HTTP ${response.status}.`;
    try {
      const body = await response.json();
      if (typeof body.detail === "string") message = body.detail;
    } catch {
      // Keep the HTTP status message when the TLS server does not return JSON.
    }
    throw new Error(message);
  }
  return response.status === 204 ? null : response.json();
}

export function fetchBrowserTLSStatus(port = 8443) {
  return browserTLSRequest(port, "/status");
}

export function fetchBrowserTLSCertificateInfo(port = 8443) {
  return browserTLSRequest(port, "/certificate-info");
}

export function sendBrowserTLSMessage(message, port = 8443) {
  return browserTLSRequest(port, "/echo", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ message }),
  });
}
