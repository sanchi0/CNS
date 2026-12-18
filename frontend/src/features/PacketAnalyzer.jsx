import { useEffect, useState } from "react";

import { analyzeSimulation, fetchRetainedSimulations } from "../services/api.js";

function formatRun(run) {
  const created = new Date(run.created_at).toLocaleString();
  return `${created} · ${run.protocol} · ${run.source_device_id} → ${run.destination_device_id} · ${run.status}`;
}

export default function PacketAnalyzer() {
  const [runs, setRuns] = useState([]);
  const [simulationId, setSimulationId] = useState("");
  const [packetIndex, setPacketIndex] = useState(0);
  const [engine, setEngine] = useState("scapy");
  const [analysis, setAnalysis] = useState(null);
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState({ kind: "info", text: "Loading retained simulation packets…" });

  const refreshRuns = async () => {
    const retained = await fetchRetainedSimulations();
    setRuns(retained);
    if (!retained.some((run) => run.simulation_id === simulationId)) {
      setSimulationId(retained[0]?.simulation_id ?? "");
      setPacketIndex(0);
      setAnalysis(null);
    }
    return retained;
  };

  useEffect(() => {
    let active = true;
    fetchRetainedSimulations()
      .then((retained) => {
        if (!active) return;
        setRuns(retained);
        setSimulationId(retained[0]?.simulation_id ?? "");
        setPacketIndex(0);
        setNotice(
          retained.length
            ? { kind: "success", text: `${retained.length} retained packet${retained.length === 1 ? "" : "s"} available.` }
            : { kind: "info", text: "No retained packets yet. Enable packet retention when transmitting a packet or PDU." },
        );
      })
      .catch((error) => {
        if (active) setNotice({ kind: "error", text: error.message });
      });
    return () => {
      active = false;
    };
  }, []);

  const runAnalysis = async (event) => {
    event.preventDefault();
    if (!simulationId) return;
    setLoading(true);
    setAnalysis(null);
    try {
      const result = await analyzeSimulation(simulationId, engine, packetIndex);
      setAnalysis(result);
      setNotice({ kind: "success", text: `Decoded with ${result.analyzer === "scapy" ? "Scapy" : "PyShark/TShark"}.` });
    } catch (error) {
      setNotice({ kind: "error", text: error.message });
    } finally {
      setLoading(false);
    }
  };

  const packet = analysis?.packet;
  const selectedRun = runs.find((run) => run.simulation_id === simulationId);

  return (
    <section className="workspace analyzer-workspace" aria-label="Packet analysis">
      <div className="workspace-heading">
        <div>
          <p className="eyebrow">PHASE 4 · SIMULATOR PACKET ANALYSIS</p>
          <h2>Packet analyzer</h2>
          <p className="workspace-description">
            Decode retained UDP datagrams, TCP segments, and ICMP echo packets from NETSEC's simulator.
          </p>
        </div>
        <div className={`storage-notice storage-notice--${notice.kind}`} role="status" aria-live="polite">
          <span className="status-dot" aria-hidden="true" />
          {notice.text}
        </div>
      </div>

      <form className="analysis-toolbar" onSubmit={runAnalysis}>
        <label className="analysis-run-select">
          Retained simulation / protocol
          <select
            value={simulationId}
            onChange={(event) => {
              setSimulationId(event.target.value);
              setPacketIndex(0);
              setAnalysis(null);
            }}
            disabled={loading || runs.length === 0}
            required
          >
            {runs.map((run) => (
              <option key={run.simulation_id} value={run.simulation_id}>{formatRun(run)}</option>
            ))}
          </select>
        </label>
        {(selectedRun?.protocol === "TCP" || selectedRun?.protocol === "ICMP") && (
          <label>
            {selectedRun.protocol === "TCP" ? "Handshake segment" : "ICMP exchange packet"}
            <select
              value={packetIndex}
              onChange={(event) => {
                setPacketIndex(Number(event.target.value));
                setAnalysis(null);
              }}
              disabled={loading}
            >
              {Array.from({ length: selectedRun.packet_count }, (_, index) => (
                <option key={index} value={index}>
                  {selectedRun.protocol === "TCP"
                    ? ["SYN", "SYN-ACK", "ACK"][index] ?? `Segment ${index + 1}`
                    : index === 0 ? "Echo request" : "Echo reply"}
                </option>
              ))}
            </select>
          </label>
        )}
        <label className="analysis-engine-select">
          Decoder
          <select
            value={engine}
            onChange={(event) => {
              setEngine(event.target.value);
              setAnalysis(null);
            }}
            disabled={loading}
          >
            <option value="scapy">Scapy</option>
            <option value="tshark">PyShark / TShark (optional)</option>
          </select>
        </label>
        <button
          type="submit"
          className="button button--primary"
          disabled={loading || !simulationId}
        >
          {loading ? "Analyzing…" : "Analyze packet"}
        </button>
        <button
          type="button"
          className="button button--secondary"
          onClick={() =>
            refreshRuns()
              .then((retained) =>
                setNotice({
                  kind: "success",
                  text: `${retained.length} retained packet${retained.length === 1 ? "" : "s"} available.`,
                }),
              )
              .catch((error) => setNotice({ kind: "error", text: error.message }))
          }
          disabled={loading}
        >
          Refresh
        </button>
      </form>

      {!packet ? (
        <div className="analysis-empty">
          <span className="canvas-empty__icon" aria-hidden="true">⌕</span>
          <strong>{runs.length ? "Select a retained run and analyze it" : "No retained packets to inspect"}</strong>
          <span>
            Only simulator-generated packets explicitly retained during transmission are available here.
          </span>
        </div>
      ) : (
        <div className="analysis-results">
          <div className="analysis-summary">
            <div className="analysis-summary-heading">
              <div>
                <span className="module-number">
                  ANALYZER · {analysis.analyzer.toUpperCase()}
                  {selectedRun?.protocol === "TCP"
                    ? ` · ${["SYN", "SYN-ACK", "ACK"][analysis.packet_index] ?? "TCP"}`
                    : selectedRun?.protocol === "ICMP"
                      ? ` · ${analysis.packet_index === 0 ? "ECHO REQUEST" : "ECHO REPLY"}`
                      : ""}
                </span>
                <h3>{packet.source_ip} <span>→</span> {packet.destination_ip}</h3>
              </div>
              <span className="result-badge result-badge--delivered">{packet.protocol}</span>
            </div>
            <div className="analysis-facts">
              <div><span>IPv4</span><strong>TTL {packet.ttl} · ID {packet.identification}</strong></div>
              <div><span>Header / total length</span><strong>{packet.ip_header_length} / {packet.total_length} bytes</strong></div>
              <div><span>IPv4 checksum</span><strong>{packet.ipv4_checksum} · {packet.ipv4_checksum_valid ? "valid" : "invalid"}</strong></div>
              {packet.source_port != null && packet.destination_port != null && (
                <div><span>{packet.protocol} endpoints</span><strong>{packet.source_port} → {packet.destination_port}</strong></div>
              )}
              {packet.protocol === "UDP" ? (
                <div><span>UDP length / checksum</span><strong>{packet.udp_length} bytes · {packet.udp_checksum} · {packet.udp_checksum_valid === null ? "not set" : packet.udp_checksum_valid ? "valid" : "invalid"}</strong></div>
              ) : packet.protocol === "TCP" ? (
                <>
                  <div><span>TCP flags</span><strong>{packet.tcp_flags.join(" + ") || "none"}</strong></div>
                  <div><span>Sequence / acknowledgment</span><strong>{packet.tcp_sequence} / {packet.tcp_acknowledgment}</strong></div>
                  <div><span>TCP checksum</span><strong>{packet.tcp_checksum} · {packet.tcp_checksum_valid ? "valid" : "invalid"}</strong></div>
                </>
              ) : (
                <>
                  <div><span>ICMP message</span><strong>{packet.icmp_type === 0 ? "Echo reply" : "Echo request"} · type {packet.icmp_type}, code {packet.icmp_code}</strong></div>
                  <div><span>ICMP identifier / sequence</span><strong>{packet.icmp_identifier} / {packet.icmp_sequence}</strong></div>
                  <div><span>ICMP checksum</span><strong>{packet.icmp_checksum} · {packet.icmp_checksum_valid ? "valid" : "invalid"}</strong></div>
                </>
              )}
              <div><span>Payload</span><strong>{packet.payload_length} bytes</strong></div>
            </div>
          </div>

          <div className="analysis-columns">
            <section className="analysis-card">
              <h3>Decoded layers</h3>
              <ol className="layer-list">
                {packet.layer_stack.map((layer, index) => (
                  <li key={`${layer}-${index}`}>
                    <span>{String(index + 1).padStart(2, "0")}</span>
                    <strong>{layer}</strong>
                  </li>
                ))}
              </ol>
              <h4>Payload preview</h4>
              <pre className="payload-preview">{packet.payload_preview || "(empty payload)"}</pre>
            </section>

            <section className="analysis-card">
              <h3>Retained packet bytes</h3>
              <code className="analysis-hex">{packet.raw_packet_hex.match(/.{1,2}/g)?.join(" ")}</code>
              {packet.warnings.length > 0 && (
                <div className="analysis-warnings" role="alert">
                  {packet.warnings.map((warning) => <p key={warning}>{warning}</p>)}
                </div>
              )}
            </section>
          </div>
        </div>
      )}

      <p className="phase-scope">
        This analyzer inspects retained IPv4/UDP datagrams, TCP handshake segments, and ICMP echo packets generated by the simulator.
        It does not open network interfaces or accept uploaded capture files.
      </p>
    </section>
  );
}
