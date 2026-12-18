import http.client
import json
import shutil
import socket
import ssl

import pytest

from app.core.settings import settings
from app.tls.server import tls_demo_server


@pytest.mark.anyio
async def test_openssl_certificate_and_tls_echo_exchange(client, monkeypatch, tmp_path) -> None:
    openssl_path = shutil.which("openssl")
    if openssl_path is None:
        pytest.skip("OpenSSL is required for the TLS integration test.")

    certificate_path = tmp_path / "localhost-cert.pem"
    key_path = tmp_path / "localhost-key.pem"
    with socket.socket() as test_socket:
        test_socket.bind(("127.0.0.1", 0))
        tls_port = test_socket.getsockname()[1]

    monkeypatch.setattr(settings, "tls_cert_file", certificate_path)
    monkeypatch.setattr(settings, "tls_key_file", key_path)
    monkeypatch.setattr(settings, "tls_port", tls_port)
    monkeypatch.setenv("NETSEC_OPENSSL_PATH", openssl_path)
    try:
        generated = await client.post("/api/v1/tls/certificate/generate")
        assert generated.status_code == 200
        assert certificate_path.is_file()
        assert key_path.is_file()

        started = await client.post("/api/v1/tls/start")
        assert started.status_code == 200
        assert started.json()["running"] is True
        assert started.json()["host"] == "127.0.0.1"

        exchange = await client.post(
            "/api/v1/tls/exchange",
            json={"message": "TLS handshake 🌐"},
        )
        assert exchange.status_code == 200, exchange.text
        response = exchange.json()
        assert response["endpoint"] == f"https://localhost:{tls_port}/echo"
        assert response["echoed_message"] == "TLS handshake 🌐"
        assert response["received_bytes"] == len("TLS handshake 🌐".encode("utf-8"))
        assert response["handshake"]["tls_version"] in {"TLSv1.2", "TLSv1.3"}
        assert response["handshake"]["cipher_bits"] >= 128
        assert "DNS:localhost" in response["handshake"]["certificate"]["subject_alt_names"]
        assert len(response["handshake"]["certificate"]["sha256_fingerprint"]) == 64

        browser_context = ssl.create_default_context(cafile=str(certificate_path))
        browser_connection = http.client.HTTPSConnection(
            "localhost",
            tls_port,
            context=browser_context,
            timeout=5,
        )
        try:
            browser_connection.request("GET", "/echo")
            echo_page_response = browser_connection.getresponse()
            echo_page = echo_page_response.read().decode("utf-8")
            assert echo_page_response.status == 200
            assert echo_page_response.getheader("Content-Type").startswith("text/html")
            assert "NETSEC Secure Echo" in echo_page
            assert 'method: "POST"' in echo_page
            assert "Content-Security-Policy" in echo_page_response.headers

            browser_connection.request(
                "GET",
                "/status",
                headers={"Origin": "http://localhost:5173"},
            )
            status_response = browser_connection.getresponse()
            status = json.loads(status_response.read())
            assert status_response.status == 200
            assert status_response.getheader("Access-Control-Allow-Origin") == "http://localhost:5173"
            assert status["running"] is True
            assert status["tls"]["version"] in {"TLSv1.2", "TLSv1.3"}

            browser_connection.request(
                "GET",
                "/certificate-info",
                headers={"Origin": "http://localhost:5173"},
            )
            certificate_response = browser_connection.getresponse()
            certificate = json.loads(certificate_response.read())
            assert certificate_response.status == 200
            assert certificate["certificate_status"] == "configured"
            assert certificate["certificate"]["subject"] == "commonName=localhost"
            assert certificate["certificate"]["sha256_fingerprint"] == response["handshake"]["certificate"]["sha256_fingerprint"]

            browser_connection.request(
                "OPTIONS",
                "/echo",
                headers={
                    "Origin": "http://localhost:5173",
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "content-type",
                },
            )
            preflight_response = browser_connection.getresponse()
            preflight_response.read()
            assert preflight_response.status == 204
            assert preflight_response.getheader("Access-Control-Allow-Methods") == "GET, POST, OPTIONS"
            assert preflight_response.getheader("Access-Control-Allow-Headers") == "Content-Type"

            browser_connection.request(
                "OPTIONS",
                "/echo",
                headers={
                    "Origin": "https://localhost:5173",
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "content-type",
                },
            )
            secure_preflight_response = browser_connection.getresponse()
            secure_preflight_response.read()
            assert secure_preflight_response.status == 204
            assert secure_preflight_response.getheader("Access-Control-Allow-Origin") == "https://localhost:5173"

            browser_connection.request(
                "OPTIONS",
                "/echo",
                headers={
                    "Origin": "https://untrusted.example",
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "content-type",
                },
            )
            blocked_preflight = browser_connection.getresponse()
            blocked_preflight.read()
            assert blocked_preflight.status == 403
            assert blocked_preflight.getheader("Access-Control-Allow-Origin") is None

            browser_connection.request(
                "POST",
                "/echo",
                body=json.dumps({"message": "Hello NETSEC"}).encode("utf-8"),
                headers={
                    "Origin": "http://localhost:5173",
                    "Content-Type": "application/json",
                },
            )
            browser_echo_response = browser_connection.getresponse()
            browser_echo = json.loads(browser_echo_response.read())
            assert browser_echo_response.status == 200
            assert browser_echo_response.getheader("Access-Control-Allow-Origin") == "http://localhost:5173"
            assert browser_echo["message"] == "Hello NETSEC"
            assert browser_echo["response"] == "Hello NETSEC!"
            assert browser_echo["tls"]["version"] in {"TLSv1.2", "TLSv1.3"}

            browser_connection.request(
                "POST",
                "/echo",
                body=b'{"message":"   "}',
                headers={
                    "Origin": "http://localhost:5173",
                    "Content-Type": "application/json",
                },
            )
            invalid_response = browser_connection.getresponse()
            invalid_response.read()
            assert invalid_response.status == 400
        finally:
            browser_connection.close()

        stopped = await client.post("/api/v1/tls/stop")
        assert stopped.status_code == 200
        assert stopped.json()["running"] is False
    finally:
        tls_demo_server.stop()


@pytest.mark.anyio
async def test_tls_server_requires_certificate_before_start(client, monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(settings, "tls_cert_file", tmp_path / "missing-cert.pem")
    monkeypatch.setattr(settings, "tls_key_file", tmp_path / "missing-key.pem")

    response = await client.post("/api/v1/tls/start")

    assert response.status_code == 409
    assert "Generate the localhost development certificate" in response.json()["detail"]


@pytest.mark.anyio
async def test_tls_exchange_reports_stopped_server(client) -> None:
    tls_demo_server.stop()

    response = await client.post(
        "/api/v1/tls/exchange",
        json={"message": "Hello NETSEC"},
    )

    assert response.status_code == 503
    assert "Start the local HTTPS server" in response.json()["detail"]
