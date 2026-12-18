import { useEffect, useState } from "react";

import {
  fetchBrowserTLSCertificateInfo,
  fetchBrowserTLSStatus,
  exchangeTLSMessage,
  fetchTLSStatus,
  generateTLSCertificate,
  sendBrowserTLSMessage,
  startTLSServer,
  stopTLSServer,
} from "../services/api.js";

export default function TLSLab() {
  const dashboardUrl = window.location.origin;
  const dashboardUsesHttps = window.location.protocol === "https:";
  const [server, setServer] = useState(null);
  const [message, setMessage] = useState("");
  const [exchange, setExchange] = useState(null);
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState({ kind: "info", text: "Checking HTTPS service…" });
  const [browserConnection, setBrowserConnection] = useState({
    state: "checking",
    text: "Checking browser HTTPS connection…",
  });
  const [browserTLSStatus, setBrowserTLSStatus] = useState(null);
  const [browserCertificate, setBrowserCertificate] = useState(null);
  const [browserMessage, setBrowserMessage] = useState("");
  const [browserHistory, setBrowserHistory] = useState([]);
  const [browserLoading, setBrowserLoading] = useState(false);

  const refreshBrowserConnection = async (port = server?.port ?? 8443) => {
    setBrowserConnection({ state: "checking", text: "Checking browser certificate and TLS…" });
    try {
      const status = await fetchBrowserTLSStatus(port);
      const certificate = await fetchBrowserTLSCertificateInfo(port);
      setBrowserTLSStatus(status);
      setBrowserCertificate(certificate);
      setBrowserConnection({ state: "connected", text: "Browser HTTPS connection verified." });
      return true;
    } catch (error) {
      setBrowserTLSStatus(null);
      setBrowserCertificate(null);
      setBrowserConnection({ state: "error", text: error.message });
      return false;
    }
  };

  const refreshStatus = async () => {
    const state = await fetchTLSStatus();
    setServer(state);
    if (state.running) {
      await refreshBrowserConnection(state.port);
    } else {
      setBrowserTLSStatus(null);
      setBrowserCertificate(null);
      setBrowserConnection({ state: "idle", text: "The HTTPS listener is stopped." });
    }
    return state;
  };

  useEffect(() => {
    let active = true;
    fetchTLSStatus()
      .then((state) => {
        if (!active) return;
        setServer(state);
        setNotice({
          kind: state.running ? "success" : "info",
          text: state.running
            ? `HTTPS listener is running on ${state.host}:${state.port}.`
            : "Local HTTPS listener is stopped.",
        });
        if (state.running) {
          void refreshBrowserConnection(state.port);
        } else {
          setBrowserConnection({ state: "idle", text: "The HTTPS listener is stopped." });
        }
      })
      .catch((error) => {
        if (active) {
          setNotice({ kind: "error", text: error.message });
          setBrowserConnection({ state: "error", text: "Could not read the HTTPS service status." });
        }
      });
    return () => {
      active = false;
    };
  }, []);

  const runAction = async (action, successMessage) => {
    setLoading(true);
    setExchange(null);
    try {
      const state = await action();
      if (state?.running !== undefined) setServer(state);
      else if (state?.configured) await refreshStatus();
      if (state?.running) {
        await refreshBrowserConnection(state.port);
      } else if (state?.running === false) {
        setBrowserTLSStatus(null);
        setBrowserCertificate(null);
        setBrowserConnection({ state: "idle", text: "The HTTPS listener is stopped." });
      }
      setNotice({ kind: "success", text: successMessage });
    } catch (error) {
      setNotice({ kind: "error", text: error.message });
    } finally {
      setLoading(false);
    }
  };

  const sendMessage = async (event) => {
    event.preventDefault();
    setLoading(true);
    setExchange(null);
    try {
      const result = await exchangeTLSMessage(message);
      setExchange(result);
      setNotice({
        kind: "success",
        text: `TLS ${result.handshake.tls_version} · ${result.handshake.cipher_name}`,
      });
    } catch (error) {
      setNotice({ kind: "error", text: error.message });
    } finally {
      setLoading(false);
    }
  };

  const sendBrowserMessage = async (event) => {
    event.preventDefault();
    const submittedMessage = browserMessage.trim();
    if (!submittedMessage) return;

    setBrowserLoading(true);
    setBrowserConnection({ state: "checking", text: "Sending message over browser HTTPS…" });
    try {
      const result = await sendBrowserTLSMessage(submittedMessage, server?.port ?? 8443);
      setBrowserHistory((current) => [
        ...current.slice(-9),
        {
          id: crypto.randomUUID(),
          sent: submittedMessage,
          response: result.response,
          receivedBytes: result.received_bytes,
          tls: result.tls,
        },
      ]);
      setBrowserTLSStatus((current) =>
        current ? { ...current, tls: result.tls } : current,
      );
      setBrowserConnection({
        state: "connected",
        text: `Verified HTTPS request completed with ${result.tls.version}.`,
      });
      setBrowserMessage("");
    } catch (error) {
      setBrowserConnection({ state: "error", text: error.message });
    } finally {
      setBrowserLoading(false);
    }
  };

  const clearBrowserMessages = () => {
    setBrowserMessage("");
    setBrowserHistory([]);
  };

  return (
    <section className="workspace tls-workspace" aria-label="Secure web server lab">
      <div className="workspace-heading">
        <div>
          <p className="eyebrow">PHASE 5 · PYTHON SSL + OPENSSL</p>
          <h2>HTTPS lab</h2>
          <p className="workspace-description">
            Run a local TLS server, inspect its certificate and handshake, and exchange an encrypted request.
          </p>
        </div>
        <div className={`storage-notice storage-notice--${notice.kind}`} role="status" aria-live="polite">
          <span className="status-dot" aria-hidden="true" />
          {notice.text}
        </div>
      </div>

      <div className="tls-grid">
        <section className="tls-control-panel">
          <div className="tls-service-heading">
            <div className={`tls-indicator${server?.running ? " is-running" : ""}`} aria-hidden="true">
              <span />
            </div>
            <div>
              <span className="module-number">LOOPBACK SERVICE</span>
              <h3>{server?.running ? "HTTPS server running" : "HTTPS server stopped"}</h3>
            </div>
          </div>

          <div className="tls-endpoint">
            <span>Bound address</span>
            <code>{server ? `${server.host}:${server.port}` : "127.0.0.1:8443"}</code>
          </div>
          <div className="tls-endpoint">
            <span>Development certificate</span>
            <code>{server?.certificate_configured ? "Configured · private key remains local" : "Not generated"}</code>
          </div>

          <div className="tls-actions">
            {!server?.certificate_configured && (
              <button
                type="button"
                className="button button--secondary"
                onClick={() =>
                  runAction(generateTLSCertificate, "OpenSSL created a localhost development certificate.")
                }
                disabled={loading}
              >
                Generate certificate
              </button>
            )}
            {server?.running ? (
              <button
                type="button"
                className="button button--danger"
                onClick={() => runAction(stopTLSServer, "HTTPS listener stopped.")}
                disabled={loading}
              >
                Stop HTTPS
              </button>
            ) : (
              <button
                type="button"
                className="button button--primary"
                onClick={() => runAction(startTLSServer, "HTTPS listener started on loopback.")}
                disabled={loading || !server?.certificate_configured}
              >
                Start HTTPS
              </button>
            )}
            <button
              type="button"
              className="button button--secondary"
              onClick={() =>
                refreshStatus()
                  .then((state) =>
                    setNotice({
                      kind: state.running ? "success" : "info",
                      text: state.running ? "HTTPS listener is running." : "HTTPS listener is stopped.",
                    }),
                  )
                  .catch((error) => setNotice({ kind: "error", text: error.message }))
              }
              disabled={loading}
            >
              Refresh
            </button>
          </div>

          {server?.running && (
            <form className="tls-message-form" onSubmit={sendMessage}>
              <label>
                Message to send over HTTPS
                <textarea
                  value={message}
                  onChange={(event) => setMessage(event.target.value)}
                  maxLength={2000}
                  placeholder="Enter a message for the local TLS echo server"
                  rows={4}
                  required
                />
              </label>
              <button
                type="submit"
                className="button button--primary"
                disabled={loading || !message.trim()}
              >
                {loading ? "Sending…" : "Send encrypted request"}
              </button>
            </form>
          )}

          <div className="tls-safety-note">
            The HTTPS server binds only to <code>127.0.0.1</code>. The self-signed certificate is trusted by
            NETSEC's Python client; Chrome requires the certificate to be explicitly trusted in your current-user
            Windows certificate store. Never disable browser certificate validation.
          </div>
        </section>

        <section className="tls-results" aria-live="polite">
          {!exchange ? (
            <div className="analysis-empty tls-placeholder">
              <span className="canvas-empty__icon" aria-hidden="true">⌑</span>
              <strong>Handshake and certificate details</strong>
              <span>
                Start the listener and send a message to establish a verified TLS connection and display
                certificate metadata.
              </span>
            </div>
          ) : (
            <>
              <div className="tls-result-heading">
                <div>
                  <span className="module-number">ENCRYPTED APPLICATION EXCHANGE</span>
                  <h3>{exchange.handshake.tls_version}</h3>
                </div>
                <span className="result-badge result-badge--delivered">Verified</span>
              </div>

              <div className="analysis-facts tls-facts">
                <div><span>HTTPS endpoint</span><strong>{exchange.endpoint}</strong></div>
                <div><span>Cipher suite</span><strong>{exchange.handshake.cipher_name}</strong></div>
                <div><span>Cipher protocol / strength</span><strong>{exchange.handshake.cipher_protocol} · {exchange.handshake.cipher_bits} bits</strong></div>
                <div><span>Certificate subject</span><strong>{exchange.handshake.certificate.subject}</strong></div>
                <div><span>Certificate issuer</span><strong>{exchange.handshake.certificate.issuer}</strong></div>
                <div><span>Valid dates</span><strong>{exchange.handshake.certificate.not_before} – {exchange.handshake.certificate.not_after}</strong></div>
                <div><span>Subject alternative names</span><strong>{exchange.handshake.certificate.subject_alt_names.join(", ")}</strong></div>
                <div><span>SHA-256 fingerprint</span><strong>{exchange.handshake.certificate.sha256_fingerprint}</strong></div>
              </div>

              <div className="tls-echo-result">
                <span>Server response · {exchange.received_bytes} application bytes</span>
                <pre>{exchange.echoed_message}</pre>
              </div>
            </>
          )}
        </section>
      </div>

      <section className="browser-https-panel" aria-label="Browser-Based HTTPS Communication">
        <div className="browser-https-heading">
          <div>
            <p className="eyebrow">DIRECT BROWSER CONNECTION</p>
            <h3>Browser-Based HTTPS Communication</h3>
            <p className="workspace-description">
              Send a real HTTPS request from this browser directly to the existing NETSEC TLS server.
            </p>
          </div>
          <div className={`browser-connection browser-connection--${browserConnection.state}`} role="status" aria-live="polite">
            <span className="status-dot" aria-hidden="true" />
            {browserConnection.text}
          </div>
        </div>

        <div className="browser-https-facts">
          <div><span>HTTPS endpoint</span><strong>https://localhost:{server?.port ?? 8443}/echo</strong></div>
          <div><span>Browser connection</span><strong>{browserTLSStatus ? "HTTPS verified" : "Not verified"}</strong></div>
          <div><span>Negotiated TLS</span><strong>{browserTLSStatus?.tls?.version ?? "Not connected"}</strong></div>
          <div><span>Cipher suite</span><strong>{browserTLSStatus?.tls?.cipher_name ?? "Not connected"}</strong></div>
          <div><span>Certificate subject</span><strong>{browserCertificate?.certificate?.subject ?? "Not verified by this browser"}</strong></div>
          <div><span>Certificate validity</span><strong>
            {browserCertificate?.certificate
              ? `${browserCertificate.certificate.not_before} – ${browserCertificate.certificate.not_after}`
              : "Unavailable"}
          </strong></div>
          <div className="browser-https-fingerprint">
            <span>Certificate SHA-256 fingerprint</span>
            <strong>{browserCertificate?.certificate?.sha256_fingerprint ?? "Unavailable"}</strong>
          </div>
        </div>

        <div className="transport-comparison">
          <h4>HTTP vs HTTPS · local development</h4>
          <div className="transport-comparison-grid">
            <section>
              <span>{dashboardUsesHttps ? "HTTPS" : "HTTP"} · NETSEC dashboard</span>
              <strong>{dashboardUrl}</strong>
              <p>
                {dashboardUsesHttps
                  ? "Browser-to-dashboard and browser-to-API requests use HTTPS; the development proxy forwards API calls over loopback."
                  : "This development session uses HTTP for browser-to-dashboard/API requests. Start the frontend with -Https to enable browser TLS."}
              </p>
            </section>
            <section>
              <span>HTTPS · secure message endpoint</span>
              <strong>https://localhost:{server?.port ?? 8443}/echo</strong>
              <p>
                {browserTLSStatus
                  ? `${browserTLSStatus.tls.version} · ${browserTLSStatus.tls.cipher_name} · browser verified`
                  : "Port 8443 · TLS encryption is used only after the browser verifies the certificate."}
              </p>
            </section>
          </div>
        </div>

        <form className="browser-https-form" onSubmit={sendBrowserMessage}>
          <label>
            Message to send securely
            <textarea
              value={browserMessage}
              onChange={(event) => setBrowserMessage(event.target.value)}
              maxLength={2000}
              placeholder="For example: Hello NETSEC"
              rows={3}
              required
              disabled={!server?.running || browserLoading}
            />
          </label>
          <div className="browser-https-actions">
            <button
              type="submit"
              className="button button--primary"
              disabled={!server?.running || browserLoading || !browserMessage.trim()}
            >
              {browserLoading ? "Sending securely…" : "Send Secure Message"}
            </button>
            <button
              type="button"
              className="button button--secondary"
              onClick={clearBrowserMessages}
              disabled={browserLoading}
            >
              Clear Message
            </button>
            <button
              type="button"
              className="button button--secondary"
              onClick={() => void refreshBrowserConnection(server?.port ?? 8443)}
              disabled={!server?.running || browserLoading}
            >
              Check Browser Connection
            </button>
          </div>
        </form>

        <div className="browser-https-responses" aria-live="polite">
          <h4>Server responses</h4>
          {browserHistory.length === 0 ? (
            <p className="browser-https-empty">Your secure request and server response will appear here.</p>
          ) : (
            <ol>
              {browserHistory.map((item) => (
                <li key={item.id}>
                  <div><span>Sent over HTTPS</span><p>{item.sent}</p></div>
                  <div><span>Server response · {item.receivedBytes} application bytes · {item.tls.version}</span><p>{item.response}</p></div>
                </li>
              ))}
            </ol>
          )}
        </div>

        <p className="browser-https-trust-note">
          Browser requests use HTTPS with normal certificate validation. For Windows Chrome, verify the displayed
          fingerprint, then from the project root run <code>certutil -user -addstore Root ".netsec\certs\localhost-cert.pem"</code>.
          This trusts the local development certificate for your Windows user; never bypass Chrome's warning or use
          <code>no-cors</code>.
        </p>
      </section>

      <p className="phase-scope">
        This local HTTPS demonstration is loopback-only. Use a CA-issued certificate and a production TLS server outside development.
      </p>
    </section>
  );
}
