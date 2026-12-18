import atexit
import http.client
import json
import secrets
import socket
import ssl
import threading
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, ValidationError

from app.core.settings import settings

TLS_HOST = "127.0.0.1"
MAX_REQUEST_BYTES = 16384
TLS_MINIMUM_VERSION = ssl.TLSVersion.TLSv1_2
BROWSER_ORIGINS = {
    settings.frontend_origin,
    settings.frontend_origin.replace("http://", "https://", 1),
    "http://127.0.0.1:5173",
    "https://localhost:5173",
    "https://127.0.0.1:5173",
}
BROWSER_ROUTES = {"/status", "/echo", "/certificate-info"}
ECHO_PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>NETSEC Secure Echo</title>
  <style>
    :root { color-scheme: dark; font-family: system-ui, sans-serif; background: #171512; color: #f3ead4; }
    body { margin: 0; padding: 2rem 1rem; }
    main { max-width: 42rem; margin: auto; padding: 1.5rem; border: 1px solid #735b2b; border-radius: 1rem; background: #211d16; }
    h1 { color: #e6bd67; }
    label, .endpoint { display: block; margin: 1rem 0 .5rem; }
    textarea { box-sizing: border-box; width: 100%; min-height: 7rem; padding: .8rem; border: 1px solid #735b2b; border-radius: .5rem; background: #13110e; color: inherit; font: inherit; }
    button { margin-top: .75rem; padding: .7rem 1rem; border: 0; border-radius: .5rem; background: #d3a94f; color: #171512; font: inherit; font-weight: 700; cursor: pointer; }
    button:disabled { cursor: wait; opacity: .7; }
    output, pre { display: block; white-space: pre-wrap; overflow-wrap: anywhere; }
    .result { margin-top: 1.5rem; padding: 1rem; border-radius: .5rem; background: #171512; }
    .muted { color: #c5b99f; }
  </style>
</head>
<body>
  <main>
    <h1>NETSEC Secure Echo</h1>
    <p class="muted">Enter a message below. The page sends it to this same HTTPS endpoint using POST.</p>
    <p class="endpoint">Endpoint: <code id="endpoint"></code></p>
    <form id="echo-form">
      <label for="message">Message</label>
      <textarea id="message" name="message" maxlength="2000" required placeholder="For example: Hello NETSEC"></textarea>
      <button id="send" type="submit">Send Secure Message</button>
    </form>
    <section class="result" aria-live="polite">
      <p id="status" class="muted">Ready to send over HTTPS.</p>
      <p><strong>Message sent</strong></p>
      <output id="sent-message"></output>
      <p><strong>Server response</strong></p>
      <output id="server-response">Your response will appear here.</output>
      <p id="tls-details" class="muted"></p>
    </section>
  </main>
  <script nonce="__CSP_NONCE__">
    const form = document.getElementById("echo-form");
    const button = document.getElementById("send");
    const status = document.getElementById("status");
    document.getElementById("endpoint").textContent = window.location.origin + "/echo";

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const message = document.getElementById("message").value.trim();
      if (!message) {
        status.textContent = "Enter a message before sending.";
        return;
      }

      button.disabled = true;
      status.textContent = "Sending message over HTTPS…";
      try {
        const response = await fetch("/echo", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ message }),
        });
        const result = await response.json();
        if (!response.ok) throw new Error(result.detail || "The HTTPS request failed.");

        document.getElementById("sent-message").textContent = result.message;
        document.getElementById("server-response").textContent = result.response;
        document.getElementById("tls-details").textContent =
          `${result.tls.version} · ${result.tls.cipher_name}`;
        status.textContent = "Secure response received.";
      } catch (error) {
        status.textContent = error.message || "Could not reach the HTTPS server.";
      } finally {
        button.disabled = false;
      }
    });
  </script>
</body>
</html>"""


class TLSConfigurationError(RuntimeError):
    pass


class TLSServiceError(RuntimeError):
    pass


class TLSMessage(BaseModel):
    message: str = Field(min_length=1, max_length=2000)


class TLSRequestHandler(BaseHTTPRequestHandler):
    server_version = "NETSEC-TLS/0.1"
    sys_version = ""

    def _send_json(self, status_code: int, body: dict[str, Any]) -> None:
        encoded = json.dumps(body, separators=(",", ":")).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self._add_cors_headers()
        self.end_headers()
        self.wfile.write(encoded)

    def _send_echo_page(self) -> None:
        nonce = secrets.token_urlsafe(18)
        encoded = ECHO_PAGE.replace("__CSP_NONCE__", nonce).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", (
            f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; "
            "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
        ))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(encoded)

    def _add_cors_headers(self) -> None:
        origin = self.headers.get("Origin")
        self.send_header("Vary", "Origin")
        if origin in BROWSER_ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)

    def _tls_connection_info(self) -> dict[str, Any]:
        if not isinstance(self.connection, ssl.SSLSocket):
            raise TLSServiceError("The request did not use a TLS connection.")
        cipher = self.connection.cipher()
        version = self.connection.version()
        if cipher is None or version is None:
            raise TLSServiceError("TLS connection details are unavailable.")
        return {
            "version": version,
            "cipher_name": cipher[0],
            "cipher_protocol": cipher[1],
            "cipher_bits": cipher[2],
        }

    def do_OPTIONS(self) -> None:
        path = self.path.partition("?")[0]
        origin = self.headers.get("Origin")
        if path not in BROWSER_ROUTES or origin not in BROWSER_ORIGINS:
            self._send_json(403, {"detail": "Browser origin or route is not allowed."})
            return

        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self._add_cors_headers()
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Max-Age", "300")
        self.end_headers()

    def do_GET(self) -> None:
        path = self.path.partition("?")[0]
        if path == "/health":
            self._send_json(200, {"status": "ok", "service": "NETSEC HTTPS demo"})
            return
        if path == "/echo":
            self._send_echo_page()
            return
        if path == "/status":
            try:
                tls_info = self._tls_connection_info()
            except TLSServiceError as error:
                self._send_json(503, {"detail": str(error)})
                return
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "NETSEC HTTPS demo",
                    "running": True,
                    "endpoint": f"https://localhost:{settings.tls_port}",
                    "certificate_status": "configured",
                    "tls": tls_info,
                },
            )
            return
        if path == "/certificate-info":
            try:
                certificate_info = tls_demo_server.certificate_info()
                certificate_info["connection"] = self._tls_connection_info()
            except TLSServiceError as error:
                self._send_json(503, {"detail": str(error)})
                return
            self._send_json(200, certificate_info)
            return
        self._send_json(404, {"detail": "Route not found."})

    def do_POST(self) -> None:
        if self.path.partition("?")[0] != "/echo":
            self._send_json(404, {"detail": "Route not found."})
            return

        content_length = self.headers.get("Content-Length")
        try:
            request_length = int(content_length or "")
        except ValueError:
            self._send_json(400, {"detail": "A valid Content-Length header is required."})
            return
        if request_length < 1 or request_length > MAX_REQUEST_BYTES:
            self._send_json(413, {"detail": "Request body must be between 1 and 16384 bytes."})
            return

        try:
            message = TLSMessage.model_validate_json(self.rfile.read(request_length))
        except (ValidationError, ValueError):
            self._send_json(400, {"detail": "Body must contain a non-empty message of at most 2000 characters."})
            return
        if not message.message.strip():
            self._send_json(400, {"detail": "Message must contain at least one non-whitespace character."})
            return

        response_message = message.message.rstrip()
        if not response_message.endswith(("!", ".", "?")):
            response_message += "!"
        try:
            tls_info = self._tls_connection_info()
        except TLSServiceError as error:
            self._send_json(503, {"detail": str(error)})
            return

        response = {
            "message": message.message,
            "response": response_message,
            "received_bytes": len(message.message.encode("utf-8")),
            "tls": tls_info,
        }
        self._send_json(200, response)


class LoopbackHTTPSServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _format_certificate_name(value: tuple) -> str:
    return ", ".join(
        f"{key}={item}"
        for relative_name in value
        for key, item in relative_name
    )


class TLSDemoServer:
    def __init__(self) -> None:
        self._server: LoopbackHTTPSServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.RLock()

    def status(self) -> dict[str, Any]:
        with self._lock:
            running = (
                self._server is not None
                and self._thread is not None
                and self._thread.is_alive()
            )
        return {
            "running": running,
            "host": TLS_HOST,
            "port": settings.tls_port,
            "certificate_configured": (
                settings.tls_cert_file.is_file() and settings.tls_key_file.is_file()
            ),
        }

    def start(self) -> dict[str, Any]:
        with self._lock:
            if self._server is not None and self._thread is not None and self._thread.is_alive():
                return self.status()

            if not settings.tls_cert_file.is_file() or not settings.tls_key_file.is_file():
                raise TLSConfigurationError(
                    "Generate the localhost development certificate before starting HTTPS."
                )
            if not 1024 <= settings.tls_port <= 65535:
                raise TLSConfigurationError("NETSEC_TLS_PORT must be between 1024 and 65535.")

            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = TLS_MINIMUM_VERSION
            context.load_cert_chain(
                certfile=str(settings.tls_cert_file),
                keyfile=str(settings.tls_key_file),
            )

            server = LoopbackHTTPSServer((TLS_HOST, settings.tls_port), TLSRequestHandler)
            try:
                server.socket = context.wrap_socket(server.socket, server_side=True)
            except OSError:
                server.server_close()
                raise

            thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.1},
                name="netsec-https-demo",
                daemon=True,
            )
            self._server = server
            self._thread = thread
            thread.start()
            return self.status()

    def stop(self) -> dict[str, Any]:
        with self._lock:
            server = self._server
            thread = self._thread
            if server is None or thread is None:
                return self.status()

            self._server = None
            self._thread = None

        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        if thread.is_alive():
            raise TLSServiceError("HTTPS server did not stop within the expected time.")
        return self.status()

    def exchange(self, message: str) -> dict[str, Any]:
        if not self.status()["running"]:
            raise TLSServiceError("Start the local HTTPS server before sending a request.")

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        connection: http.client.HTTPSConnection | None = None
        try:
            context.load_verify_locations(cafile=str(settings.tls_cert_file))
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED
            connection = http.client.HTTPSConnection(
                TLS_HOST,
                settings.tls_port,
                context=context,
                timeout=5,
            )
            connection.connect()
            tls_socket = connection.sock
            if tls_socket is None:
                raise TLSServiceError("TLS handshake did not establish a socket.")
            handshake = self._handshake_details(tls_socket)
            body = json.dumps({"message": message}, ensure_ascii=False).encode("utf-8")
            connection.request(
                "POST",
                "/echo",
                body=body,
                headers={"Content-Type": "application/json"},
            )
            response = connection.getresponse()
            response_data = json.loads(response.read())
            if response.status != 200:
                raise TLSServiceError(
                    f"HTTPS demo returned HTTP {response.status}: {response_data.get('detail', 'request failed')}"
                )
            return {
                "endpoint": f"https://localhost:{settings.tls_port}/echo",
                "echoed_message": response_data["message"],
                "received_bytes": response_data["received_bytes"],
                "handshake": handshake,
            }
        except TLSServiceError:
            raise
        except (OSError, ssl.SSLError, http.client.HTTPException, json.JSONDecodeError) as error:
            raise TLSServiceError(f"TLS exchange failed: {error}") from error
        finally:
            if connection is not None:
                connection.close()

    def certificate_info(self) -> dict[str, Any]:
        if not self.status()["running"]:
            raise TLSServiceError("Start the local HTTPS server before requesting certificate information.")

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = TLS_MINIMUM_VERSION
        context.load_verify_locations(cafile=str(settings.tls_cert_file))
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        try:
            with socket.create_connection((TLS_HOST, settings.tls_port), timeout=5) as raw_socket:
                with context.wrap_socket(raw_socket, server_hostname="localhost") as tls_socket:
                    handshake = self._handshake_details(tls_socket)
        except (OSError, ssl.SSLError) as error:
            raise TLSServiceError(f"Could not inspect the HTTPS server certificate: {error}") from error

        return {
            "endpoint": f"https://localhost:{settings.tls_port}",
            "certificate_status": "configured",
            "minimum_tls_version": "TLSv1.2",
            "certificate": handshake["certificate"],
        }

    def _handshake_details(self, tls_socket: ssl.SSLSocket) -> dict[str, Any]:
        peer_certificate = tls_socket.getpeercert()
        peer_certificate_der = tls_socket.getpeercert(binary_form=True)
        cipher = tls_socket.cipher()
        if not peer_certificate or not peer_certificate_der or cipher is None:
            raise TLSServiceError("The TLS peer certificate or cipher information is unavailable.")

        subject_alt_names = [
            f"{name_type}:{value}"
            for name_type, value in peer_certificate.get("subjectAltName", ())
        ]
        return {
            "tls_version": tls_socket.version(),
            "cipher_name": cipher[0],
            "cipher_protocol": cipher[1],
            "cipher_bits": cipher[2],
            "certificate": {
                "subject": _format_certificate_name(peer_certificate.get("subject", ())),
                "issuer": _format_certificate_name(peer_certificate.get("issuer", ())),
                "subject_alt_names": subject_alt_names,
                "not_before": peer_certificate.get("notBefore", ""),
                "not_after": peer_certificate.get("notAfter", ""),
                "serial_number": peer_certificate.get("serialNumber", ""),
                "sha256_fingerprint": sha256(peer_certificate_der).hexdigest().upper(),
            },
        }


tls_demo_server = TLSDemoServer()
atexit.register(tls_demo_server.stop)
