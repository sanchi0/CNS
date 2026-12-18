import { useEffect, useMemo, useState } from "react";

import { fetchTopologies, fetchTopology, transmitPacket } from "../services/api.js";

const isEndpoint = (node) =>
  ["pc", "server"].includes(node.data.deviceType) && Boolean(node.data.ipAddress);

function deviceOption(node) {
  return `${node.data.label} · ${node.data.ipAddress}`;
}

function formatEndpoint(packet, side) {
  const address = packet[`${side}_ip`];
  const port = packet[`${side}_port`];
  return port ? `${address}:${port}` : address;
}

export default function Simulator() {
  const [topologies, setTopologies] = useState([]);
  const [topology, setTopology] = useState(null);
  const [sourceId, setSourceId] = useState("");
  const [destinationId, setDestinationId] = useState("");
  const [protocol, setProtocol] = useState("UDP");
  const [sourcePort, setSourcePort] = useState(49152);
  const [destinationPort, setDestinationPort] = useState(9000);
  const [payload, setPayload] = useState("");
  const [retainPacket, setRetainPacket] = useState(false);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState({ kind: "info", text: "Loading saved topologies…" });

  const endpoints = useMemo(
    () => topology?.nodes.filter(isEndpoint) ?? [],
    [topology],
  );
  const destinations = endpoints.filter((node) => node.id !== sourceId);

  useEffect(() => {
    let active = true;
    fetchTopologies()
      .then(async (saved) => {
        if (!active) return;
        setTopologies(saved);
        if (saved.length > 0) {
          const firstTopology = await fetchTopology(saved[0].id);
          if (active) setTopology(firstTopology);
        } else {
          setNotice({ kind: "info", text: "Create and save a topology before simulating traffic." });
        }
      })
      .catch((error) => {
        if (active) setNotice({ kind: "error", text: error.message });
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!endpoints.some((node) => node.id === sourceId)) {
      setSourceId(endpoints[0]?.id ?? "");
    }
    if (!destinations.some((node) => node.id === destinationId)) {
      setDestinationId(destinations[0]?.id ?? "");
    }
  }, [endpoints, destinations, sourceId, destinationId]);

  const selectTopology = async (id) => {
    if (!id) return;
    setLoading(true);
    setResult(null);
    try {
      setTopology(await fetchTopology(id));
      setNotice({ kind: "info", text: "Topology loaded. Configure a datagram and simulate it." });
    } catch (error) {
      setNotice({ kind: "error", text: error.message });
    } finally {
      setLoading(false);
    }
  };

  const sendDatagram = async (event) => {
    event.preventDefault();
    if (!topology) return;
    setLoading(true);
    setResult(null);
    try {
      const simulation = await transmitPacket({
        topology_id: topology.id,
        source_device_id: sourceId,
        destination_device_id: destinationId,
        protocol,
        source_port: Number(sourcePort),
        destination_port: Number(destinationPort),
        payload: protocol === "TCP" ? "" : payload,
        retain_packet: retainPacket,
      });
      setResult(simulation);
      setNotice({ kind: simulation.status === "delivered" ? "success" : "warning", text: simulation.message });
    } catch (error) {
      setNotice({ kind: "error", text: error.message });
    } finally {
      setLoading(false);
    }
  };

  return (
    <section className="workspace simulator-workspace" aria-label="Network packet simulator">
      <div className="workspace-heading">
        <div>
          <p className="eyebrow">PHASE 3 + 7 · CUSTOM PYTHON ENGINE</p>
          <h2>Packet simulator</h2>
          <p className="workspace-description">
            Simulate UDP, TCP handshakes, or ICMP echo exchanges across your saved topology.
          </p>
        </div>
        <div className={`storage-notice storage-notice--${notice.kind}`} role="status" aria-live="polite">
          <span className="status-dot" aria-hidden="true" />
          {notice.text}
        </div>
      </div>

      <div className="simulator-layout">
        <form className="simulator-form" onSubmit={sendDatagram}>
          <label>
            Packet protocol
            <select
              value={protocol}
              onChange={(event) => {
                setProtocol(event.target.value);
                setResult(null);
              }}
              disabled={loading}
            >
              <option value="UDP">UDP datagram</option>
              <option value="TCP">TCP three-way handshake</option>
              <option value="ICMP">ICMP echo request / reply</option>
            </select>
          </label>

          <label>
            Network topology
            <select
              value={topology?.id ?? ""}
              onChange={(event) => selectTopology(event.target.value)}
              disabled={loading || topologies.length === 0}
              required
            >
              <option value="" disabled>Select a saved topology</option>
              {topologies.map((item) => (
                <option key={item.id} value={item.id}>{item.name}</option>
              ))}
            </select>
          </label>

          <div className="simulator-endpoints">
            <label>
              Source endpoint
              <select
                value={sourceId}
                onChange={(event) => setSourceId(event.target.value)}
                disabled={!endpoints.length || loading}
                required
              >
                {endpoints.map((node) => (
                  <option key={node.id} value={node.id}>{deviceOption(node)}</option>
                ))}
              </select>
            </label>
            <span className="endpoint-arrow" aria-hidden="true">→</span>
            <label>
              Destination endpoint
              <select
                value={destinationId}
                onChange={(event) => setDestinationId(event.target.value)}
                disabled={!destinations.length || loading}
                required
              >
                {destinations.map((node) => (
                  <option key={node.id} value={node.id}>{deviceOption(node)}</option>
                ))}
              </select>
            </label>
          </div>

          {topology && endpoints.length < 2 && (
            <p className="form-message form-message--warning">
              This topology needs two or more PCs/servers with IPv4 addresses.
            </p>
          )}

          {protocol !== "ICMP" && (
            <div className="simulator-ports">
              <label>
                Source {protocol} port
                <input
                  type="number"
                  min="1"
                  max="65535"
                  value={sourcePort}
                  onChange={(event) => setSourcePort(event.target.value)}
                  required
                />
              </label>
              <label>
                Destination {protocol} port
                <input
                  type="number"
                  min="1"
                  max="65535"
                  value={destinationPort}
                  onChange={(event) => setDestinationPort(event.target.value)}
                  required
                />
              </label>
            </div>
          )}

          {(protocol === "UDP" || protocol === "ICMP") && (
            <label>
              {protocol === "UDP" ? "Datagram payload" : "Optional ICMP echo payload"}
              <textarea
                value={payload}
                onChange={(event) => setPayload(event.target.value)}
                maxLength={1200}
                placeholder={protocol === "UDP" ? "Enter the message bytes to transmit (UTF-8, max 1200 bytes)" : "Optional echo data (UTF-8, max 1200 bytes)"}
                required={protocol === "UDP"}
                rows={4}
              />
              <span className="field-hint">
                {protocol === "UDP"
                  ? "The simulation builds IPv4 and UDP headers around this text."
                  : "The simulator returns an ICMP Echo Reply over the reverse path."}
              </span>
            </label>
          )}

          <label className="retention-option">
            <input
              type="checkbox"
              checked={retainPacket}
              onChange={(event) => setRetainPacket(event.target.checked)}
            />
            <span>
              <strong>Retain generated packet bytes</strong>
              <small>
                {protocol === "TCP"
                  ? "Opt in to save all three handshake segments for packet analysis. Off by default."
                  : protocol === "ICMP"
                    ? "Opt in to save both echo packets for analysis. Off by default."
                    : "Opt in to save the datagram for later packet analysis. Off by default."}
              </small>
            </span>
          </label>

          <button
            type="submit"
            className="button button--primary simulator-submit"
            disabled={loading || !topology || endpoints.length < 2 || (protocol === "UDP" && !payload.trim())}
          >
            {loading
              ? "Simulating…"
              : protocol === "TCP"
                ? "Start TCP handshake"
                : protocol === "ICMP"
                  ? "Send ICMP echo"
                  : "Transmit datagram"}
          </button>
        </form>

        <div className="simulator-output">
          {!result ? (
            <div className="simulation-placeholder">
              <span className="canvas-empty__icon" aria-hidden="true">↗</span>
              <strong>Simulation output</strong>
              <span>Generated packet details and per-device forwarding events appear here.</span>
            </div>
          ) : (
            <>
              <div className="simulation-result-heading">
                <div>
                  <span className="module-number">RUN {result.simulation_id.slice(0, 8).toUpperCase()}</span>
                  <h3>
                    {result.status === "delivered"
                      ? result.packet.protocol === "ICMP"
                        ? "Echo reply received"
                        : result.packet.protocol === "TCP"
                          ? "TCP handshake completed"
                          : "Datagram delivered"
                      : result.status.replace("_", " ")}
                  </h3>
                  <span className="simulation-id">Run ID · {result.simulation_id}</span>
                </div>
                <span className={`result-badge result-badge--${result.status}`}>{result.status}</span>
              </div>

              <div className="packet-facts">
                <div><span>Protocol</span><strong>IPv4 / {result.packet.protocol}</strong></div>
                <div><span>Source</span><strong>{formatEndpoint(result.packet, "source")}</strong></div>
                <div><span>Destination</span><strong>{formatEndpoint(result.packet, "destination")}</strong></div>
                <div><span>Packet size</span><strong>{result.packet.total_length} bytes</strong></div>
                <div><span>IPv4 header checksum</span><strong>0x{result.packet.header_checksum.toString(16).padStart(4, "0")}</strong></div>
                {result.packet.protocol === "UDP" ? (
                  <div><span>UDP checksum</span><strong>0x{result.packet.udp_checksum.toString(16).padStart(4, "0")}</strong></div>
                ) : result.packet.protocol === "TCP" ? (
                  <>
                    <div><span>TCP segment</span><strong>{result.packet.tcp_flags.join(" + ")}</strong></div>
                    <div><span>TCP sequence / acknowledgment</span><strong>{result.packet.tcp_sequence} / {result.packet.tcp_acknowledgment}</strong></div>
                    <div><span>TCP checksum</span><strong>0x{result.packet.tcp_checksum.toString(16).padStart(4, "0")}</strong></div>
                  </>
                ) : (
                  <>
                    <div><span>ICMP message</span><strong>{result.packet.icmp_type === 0 ? "Echo reply" : "Echo request"} · type {result.packet.icmp_type}, code {result.packet.icmp_code}</strong></div>
                    <div><span>ICMP identifier / sequence</span><strong>{result.packet.icmp_identifier} / {result.packet.icmp_sequence}</strong></div>
                    <div><span>ICMP checksum</span><strong>0x{result.packet.icmp_checksum.toString(16).padStart(4, "0")}</strong></div>
                  </>
                )}
                <div><span>Packet retained</span><strong>{result.payload_retained ? "Yes · opted in" : "No · transient only"}</strong></div>
              </div>

              {result.packet.raw_packet_hex && (
                <div className="packet-bytes">
                  <h4>Generated IPv4 datagram · hexadecimal</h4>
                  <code>{result.packet.raw_packet_hex.match(/.{1,2}/g)?.join(" ")}</code>
                </div>
              )}

              {result.handshake?.length > 0 && (
                <div className="packet-trace">
                  <h4>TCP three-way handshake</h4>
                  {result.handshake.map((segment, index) => (
                    <div className="trace-event trace-event--delivered" key={`${index}-${segment.tcp_sequence}`}>
                      <span className="trace-hop">{String(index + 1).padStart(2, "0")}</span>
                      <div className="trace-copy">
                        <strong>{segment.tcp_flags.join(" + ")}</strong>
                        <span>{segment.source_ip}:{segment.source_port} → {segment.destination_ip}:{segment.destination_port} · SEQ {segment.tcp_sequence} · ACK {segment.tcp_acknowledgment}</span>
                      </div>
                      <span className="trace-ttl">TCP</span>
                    </div>
                  ))}
                </div>
              )}

              {result.exchange?.length > 0 && (
                <div className="packet-trace">
                  <h4>ICMP echo exchange</h4>
                  {result.exchange.map((packet, index) => (
                    <div className="trace-event trace-event--delivered" key={`${index}-${packet.icmp_identifier}`}>
                      <span className="trace-hop">{String(index + 1).padStart(2, "0")}</span>
                      <div className="trace-copy">
                        <strong>{packet.icmp_type === 8 ? "Echo request" : "Echo reply"}</strong>
                        <span>{packet.source_ip} → {packet.destination_ip} · ID {packet.icmp_identifier} · SEQ {packet.icmp_sequence}</span>
                      </div>
                      <span className="trace-ttl">ICMP</span>
                    </div>
                  ))}
                </div>
              )}

              <div className="packet-trace">
                <h4>Forwarding trace</h4>
                {result.trace.map((event) => (
                  <div className={`trace-event trace-event--${event.action}`} key={`${event.packet_index ?? "udp"}-${event.hop}-${event.device_id}`}>
                    <span className="trace-hop">{String(event.hop).padStart(2, "0")}</span>
                    <div className="trace-copy">
                      <strong>{event.device_name}</strong>
                      <span>
                        {event.packet_index == null
                          ? ""
                          : result.packet.protocol === "ICMP"
                            ? `${event.packet_index === 0 ? "Echo request" : "Echo reply"} · `
                            : `${result.handshake[event.packet_index]?.tcp_flags.join(" + ") ?? "TCP"} · `}
                        {event.detail}
                      </span>
                    </div>
                    <span className="trace-ttl">TTL {event.remaining_ttl}</span>
                  </div>
                ))}
              </div>
              <p className="field-hint">
                This is simulator-generated traffic, not a capture from a physical network interface.
              </p>
            </>
          )}
        </div>
      </div>

      <p className="phase-scope">
        TCP models only SYN, SYN-ACK, and ACK; ICMP models Echo Request/Reply. These are simulated packets and do not open real sockets.
        Firewalls deny by default unless set to allow. Routing tables and VLANs are not modeled.
      </p>
    </section>
  );
}
