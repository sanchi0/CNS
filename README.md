# NETSEC – Integrated Network Simulation, Packet Analysis and Secure Web Server Platform

NETSEC is a local development platform for designing and simulating network topologies, analyzing packets produced by those simulations, and operating a loopback-only HTTPS demonstration server. Its topology lab supports Simple ICMP and Custom UDP/TCP PDUs over the saved virtual network. Packet-byte retention remains opt-in.

## Architecture

```text
Browser
  React UI ── React Flow topology editor
      │ HTTP/JSON
      ▼
  FastAPI REST API
      ├── Topology API ── SQLite (local default) / MySQL
      ├── Simulation service ── custom Python engine
      ├── Packet analysis service ── Scapy; optional PyShark/TShark
      ├── HTTPS service ── local Python ssl server + OpenSSL certificate
      └── Database persistence ── topology and simulation records
```

### Component responsibilities

- **Frontend (`frontend/`)**: React presentation and user interactions. React Flow renders visual device icons, supports drag- or click-to-connect and component deletion, and offers Simple and Custom PDU controls. It calls the backend over a versioned JSON API; it does not simulate or fabricate packets in the browser.
- **Backend (`backend/app/`)**: FastAPI API boundary, topology validation, simulation orchestration, and application services. Modules isolate topology, simulation, packet analysis, TLS, and persistence concerns.
- **Database persistence (`backend/app/db/`, `backend/app/models/`)**: SQLAlchemy-backed storage for topology definitions, simulation metadata, and forwarding traces. Local development defaults to `.netsec/netsec.db` (SQLite); set `NETSEC_DATABASE_URL` to use MySQL instead. Generated packet bytes are retained only when explicitly selected, and database credentials are not stored in source.
- **Network simulation engine (`backend/app/simulation/`)**: A custom Python engine models virtual PCs, routers, switches, servers, and firewalls; creates IPv4/UDP datagrams, TCP SYN/SYN-ACK/ACK segments, and ICMP Echo request/reply packets; and records forwarding decisions. The emitted packet bytes and events are the source for packet analysis—not hardcoded sample captures.
- **Packet analysis (`backend/app/packet_analysis/`)**: Scapy decodes retained simulator-generated IPv4/UDP datagrams, TCP handshake segments, and ICMP exchange packets and checks their lengths and checksums. PyShark can optionally invoke TShark to independently decode the selected packet. This phase does not capture physical interfaces or accept uploaded capture files.
- **HTTPS service (`backend/app/tls/`)**: A loopback-only Python TLS listener using `ssl` and an OpenSSL-generated localhost development certificate. A local Python TLS client verifies the certificate and exposes handshake/cipher/fingerprint details while exchanging an encrypted application message. Private keys remain local and are excluded from source control.
- **Database**: Stores topology definitions and simulation metadata. Local SQLite is initialized automatically for development; MySQL is supported through `NETSEC_DATABASE_URL`. Packet bytes are retained only when a user opts in.

### Proposed project structure

```text
NETSEC/
├── backend/
│   ├── app/
│   │   ├── api/v1/             # Versioned HTTP endpoints
│   │   ├── core/               # Settings and shared infrastructure
│   │   ├── db/                 # SQLAlchemy session and schema initialization
│   │   ├── models/             # Persistence models
│   │   ├── schemas/            # API request/response types
│   │   ├── services/           # Application use cases (planned)
│   │   ├── simulation/         # Custom IPv4/UDP/TCP/ICMP network engine
│   │   ├── packet_analysis/    # Simulator-generated packet analysis
│   │   └── tls/                # HTTPS lifecycle, certificates, and handshake metadata
│   └── tests/
├── frontend/
│   └── src/
│       ├── components/         # Shared interface components (planned)
│       ├── features/           # Topology, simulation, packet analysis, and HTTPS screens
│       └── services/           # Backend API clients
└── README.md
```

## Phased delivery

1. **Foundation**: React/Vite shell, FastAPI app, versioned health endpoint, and CORS limited to the local frontend origin.
2. **Topology editor and persistence**: React Flow device/link editing, IP configuration, validated topology CRUD API, and SQLite-by-default persistence with optional MySQL.
3. **Simulation engine (implemented)**: Generate IPv4/UDP datagrams, TCP handshakes, and ICMP Echo request/reply exchanges; forward them through topology devices; apply firewall policies; and save run traces. Packet-byte retention is opt-in.
4. **Packet analysis (implemented)**: Decode explicitly retained UDP, TCP, or ICMP packets with Scapy and optionally PyShark/TShark. No live capture is exposed.
5. **HTTPS demonstration service**: Local TLS endpoint, OpenSSL development certificate, handshake/certificate metadata, and encrypted request/response demonstration.
6. **Integration and hardening (implemented now)**: Cross-module end-to-end testing, loopback-only service binding, explicit CORS restrictions, security response headers, privacy-conscious packet retention, and Windows 11 run scripts.
7. **TCP handshake simulation (implemented now)**: Generate valid IPv4/TCP SYN, SYN-ACK, and ACK packets; forward each direction through the topology; retain all generated segments only after opt-in; analyze each retained segment; and verify the full TCP path in the topology→simulation→analysis→HTTPS integration test.
8. **Topology lab interactions (implemented)**: Use a desktop-style logical workspace with a large topology canvas, right-side device/link inspector, canvas controls, and a bottom device-and-cable palette. Add original inline device icons, click- or drag-and-drop devices onto the canvas, and create links by choosing a cable and clicking anywhere on two devices; free interfaces are assigned automatically. Direct port-to-port dragging is also supported. Used ports show a link indicator, and selected links expose endpoint interface names. Simple ICMP and Custom UDP/TCP PDUs can be dragged to a destination, with a visible packet marker replaying the simulator's per-device trace. The interface uses NETSEC's own styling and artwork.

Each phase will be reviewed before subsequent phases are implemented.

## Run on Windows 11

Prerequisites: Python 3.10+; Node.js 20.19+ (or 22.12+) with npm; and OpenSSL 3 on `PATH` or configured with `NETSEC_OPENSSL_PATH`. Local development uses SQLite and does not require MySQL. MySQL Server 8+ is optional. Scapy and PyShark are installed from the backend requirements. TShark remains optional and is needed only for the PyShark/TShark packet decoder. Docker is not required.

By default, the backend creates the ignored local database file `.netsec\netsec.db` and its tables automatically. To use MySQL instead, configure it as follows.

### Configure MySQL (optional)

Create a database and a dedicated local development user in MySQL:

```sql
CREATE DATABASE netsec CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'netsec'@'localhost' IDENTIFIED BY 'REPLACE_WITH_A_LOCAL_PASSWORD';
GRANT ALL PRIVILEGES ON netsec.* TO 'netsec'@'localhost';
```

In the PowerShell window you will use to run the backend, set the connection URL (URL-encode any reserved characters in the password):

```powershell
$env:NETSEC_DATABASE_URL = "mysql+pymysql://netsec:REPLACE_WITH_A_LOCAL_PASSWORD@127.0.0.1:3306/netsec"
```

For MySQL, initialize or update the NETSEC tables after installing dependencies and after adding a database model:

```powershell
Push-Location backend
..\.venv\Scripts\python.exe -m app.db.init_db
Pop-Location
```

### Start the backend

Set `NETSEC_DATABASE_URL` only when using MySQL; set optional OpenSSL variables in the backend PowerShell window, then run the backend launcher from the project root:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r backend\requirements.txt
.\scripts\run-netsec.ps1 -Component backend
```

The API is available at `http://127.0.0.1:8000`; interactive API documentation is at `http://127.0.0.1:8000/docs`. Check `http://127.0.0.1:8000/api/v1/health` for backend status. Topology endpoints use the local SQLite database by default, or MySQL when `NETSEC_DATABASE_URL` is configured.

### Start the frontend

In a second PowerShell window, from the project root:

```powershell
.\scripts\run-netsec.ps1 -Component frontend
```

The launch script uses the existing virtual environment and installed npm dependencies; it does not install packages. To start the frontend manually instead:

```powershell
cd frontend
npm install
npm run dev -- --host localhost --port 5173
```

Open the URL printed by Vite (normally `http://localhost:5173`). The page checks the backend health endpoint and reports whether it is reachable.

To serve the whole dashboard over HTTPS in local development:

1. Generate the localhost certificate in **HTTPS Lab** if it does not already exist. For Chrome, trust the certificate using the Windows instructions in [Browser-to-server HTTPS](#browser-to-server-https).
2. Stop the regular frontend process with `Ctrl+C`.
3. From the project root, start the HTTPS frontend:

   ```powershell
   .\scripts\run-netsec.ps1 -Component frontend -Https
   ```

4. Open `https://localhost:5173`. The Vite development server uses the same local certificate and proxies browser API requests to FastAPI on loopback. The separate HTTPS echo service continues to run on port 8443.

The `-Https` switch is local-development only and requires the generated certificate and private key under `.netsec\certs\`. Omit the switch to return to the default HTTP frontend.

If PowerShell blocks virtual-environment activation, use `.\.venv\Scripts\python.exe` instead of activating the environment, for example:

```powershell
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --reload
```

### Test the backend

From the project root, with the backend dependencies installed:

```powershell
python -m pytest
```

The automated tests use a temporary SQLite database; the application defaults to a persistent local SQLite database and supports MySQL via `NETSEC_DATABASE_URL`. The integration test exercises topology creation, UDP transmission and analysis, all three retained TCP handshake segments, certificate generation, and a real local TLS exchange.

### Phase 3 simulation behavior

Open the **Simulator** tab after saving a topology with at least two PCs or servers that have unique IPv4 addresses. Select UDP, TCP, or ICMP, configure the applicable payload and ports, and transmit. In the topology lab, add devices from the bottom **Network devices** tray. Choose a cable under **Connections**, click anywhere on the first device, then click anywhere on the second device. NETSEC assigns their next free interfaces automatically; alternatively, drag directly from a free output port to a free input port. Hover over a port to see its interface name and availability; click a saved cable to inspect its endpoints and interface names. Cable type is saved and displayed, but cable media compatibility, electrical behavior, and Cisco IOS/hardware emulation are not modeled.

The topology lab also offers a **Simple PDU** (ICMP Echo request/reply) and a **Custom PDU** (UDP datagram or TCP handshake); select source and destination devices on the canvas. Choose **Realtime** to animate automatically, or **Simulation** to inspect the packet event list and advance with **Capture / Forward**, move back, auto-play, pause, or reset. PDUs run only against a saved, unchanged topology. The engine builds packet bytes, finds forwarding paths, applies router TTL decrement and firewall policy, and returns a per-device trace. Switches forward at layer 2. Firewalls default to **Deny all**; change a firewall to **Allow all** in the topology editor to pass traffic.

The engine models one topology graph. UDP carries a user-entered payload; TCP simulates only the three control segments needed for connection establishment and does not create a real socket or carry application data; ICMP simulates an Echo request and reply over the forward and reverse paths. Routing tables, subnet masks, VLANs, NAT, TCP data transfer/retransmission, link performance, and traffic on physical interfaces are not modeled. The generated packets are shown in the simulator and topology lab. The **Retain generated packet bytes** option is off by default; run metadata and traces are saved to the database for every simulation, but packet bytes (including any UDP or ICMP payload) are saved only after opting in.

### Phase 4 packet analysis

Open **Packet analysis** to select a retained simulator run and inspect decoded IPv4/UDP fields, TCP handshake segments, or ICMP Echo request/reply packets, including checksums, payload preview, and raw bytes. For TCP, select SYN, SYN-ACK, or ACK; for ICMP, select the request or reply to inspect an individual packet. Scapy is the default decoder. To use PyShark/TShark, install Wireshark with TShark and optionally set its executable path in the backend PowerShell session:

```powershell
$env:NETSEC_TSHARK_PATH = "C:\Program Files\Wireshark\tshark.exe"
```

Analysis is restricted to packets generated by NETSEC and retained by explicit opt-in. The analyzer does not listen on network interfaces, sniff other devices, or accept user-supplied capture files. Real-interface capture remains out of scope.

### Phase 5 HTTPS demonstration

Start the backend and frontend as described above, then open **HTTPS lab**:

1. Select **Generate certificate**. NETSEC invokes OpenSSL to create a one-year self-signed certificate for `localhost` and `127.0.0.1`. The certificate and unencrypted development private key are written under `.netsec\certs\`, which is ignored by Git.
2. Select **Start HTTPS**. The Python `ssl` server binds only to `127.0.0.1:8443` by default; change the port with `NETSEC_TLS_PORT` if needed.
3. Enter a message and select **Send encrypted request**. The backend's Python TLS client explicitly trusts the generated certificate, verifies its hostname, performs a real TLS handshake, and sends an HTTPS request to the local echo server. The UI displays the negotiated TLS version, cipher, certificate subject/SANs/dates/fingerprint, and the echoed response.
4. Select **Stop HTTPS** when finished.

If OpenSSL is not on `PATH`, set its executable in the same backend PowerShell session, for example:

```powershell
$env:NETSEC_OPENSSL_PATH = "C:\Program Files\OpenSSL-Win64\bin\openssl.exe"
```

If certificate generation reports a missing OpenSSL configuration, set `NETSEC_OPENSSL_CONFIG` to the corresponding `openssl.cnf`. By default, the self-signed certificate is trusted only by the demo client. To enable Chrome testing, follow the explicit Windows certificate trust steps in [Browser-to-server HTTPS](#browser-to-server-https). This local development server is not intended for deployment or untrusted-network access. Use a CA-issued certificate and a production TLS server outside the demo.

### Browser-to-server HTTPS

The **Browser-Based HTTPS Communication** panel sends requests directly from the browser to the same TLS server on `https://localhost:8443`; it does not create another server or proxy the message through the regular API. The browser uses:

- `GET https://localhost:8443/status` for listener and negotiated TLS details.
- `GET https://localhost:8443/certificate-info` for public certificate metadata.
- `POST https://localhost:8443/echo` with `Content-Type: application/json` and `{"message":"Hello NETSEC"}`. The response preserves the original `message` field for the Python demo client and also contains a processed `response` field.

Opening `https://localhost:8443/echo` directly displays a small secure-message form. Submitting the form sends the same `POST /echo` request and displays both the submitted message and server response; a plain GET does not echo a message.

For browser testing on Windows, first inspect the certificate fingerprint in the existing HTTPS Lab, then explicitly trust the project-generated certificate for the current Windows user. From the project root, run:

```powershell
certutil -user -addstore Root ".netsec\certs\localhost-cert.pem"
```

This adds the self-signed localhost certificate to the current user's Trusted Root Certification Authorities store so Chrome can validate it. It does not import or expose the private key. Do not ignore certificate warnings or disable TLS validation. To remove the development trust later, open `certmgr.msc`, locate the NETSEC `localhost` certificate under **Trusted Root Certification Authorities > Certificates**, and remove that certificate.

The HTTPS server adds CORS permission only for the configured NETSEC frontend origin and the documented localhost frontend origins; it remains bound to loopback. The dashboard defaults to HTTP for development, or can be served over HTTPS with the frontend `-Https` switch above. In either mode, the browser communication panel sends its message requests directly to the HTTPS echo service. This local setup is not a production deployment configuration.

## Security and deployment scope

The application is intended for local development and binds its documented API, frontend, and HTTPS demo to loopback addresses. CORS restrictions are not authentication. The app does not yet include user accounts, authorization, production secret management, or a hardened deployment configuration; do not expose it to untrusted networks.
#   C N S  
 #   C N S  
 