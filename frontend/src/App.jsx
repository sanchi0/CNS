import { useEffect, useState } from "react";

import PacketAnalyzer from "./features/PacketAnalyzer.jsx";
import Simulator from "./features/Simulator.jsx";
import TLSLab from "./features/TLSLab.jsx";
import TopologyEditor from "./features/TopologyEditor.jsx";
import { fetchApiHealth } from "./services/api.js";

export default function App() {
  const [apiState, setApiState] = useState({ status: "checking" });
  const [activeView, setActiveView] = useState("topology");
  const browserTransport = window.location.protocol === "https:" ? "HTTPS browser connection" : "HTTP development connection";

  useEffect(() => {
    let active = true;

    fetchApiHealth()
      .then((health) => {
        if (active) setApiState({ status: "connected", version: health.version });
      })
      .catch((error) => {
        if (active) setApiState({ status: "unavailable", message: error.message });
      });

    return () => {
      active = false;
    };
  }, []);

  return (
    <main className={`shell${activeView === "topology" ? " shell--network-workbench" : ""}`}>
      <header className="topbar">
        <a className="brand" href="/" aria-label="NETSEC home">
          <span className="brand-mark" aria-hidden="true">N</span>
          <span>NETSEC</span>
        </a>
        <span className="phase-label">INTEGRATED NETWORK LAB</span>
      </header>

      <section className="app-intro">
        <div>
          <p className="eyebrow">NETWORK LAB PLATFORM · PHASE 5</p>
          <h1 id="page-title">Build. Simulate. <span>Understand.</span></h1>
        </div>
        <div className={`api-status api-status--${apiState.status}`} role="status" aria-live="polite">
          <span className="status-dot" aria-hidden="true" />
          {apiState.status === "checking" && `${browserTransport} · checking API…`}
          {apiState.status === "connected" && `${browserTransport} · API connected · v${apiState.version}`}
          {apiState.status === "unavailable" && `${browserTransport} · API unavailable · ${apiState.message}`}
        </div>
      </section>

      <nav className="module-nav" aria-label="NETSEC modules">
        <button
          type="button"
          className={activeView === "topology" ? "module-tab is-active" : "module-tab"}
          onClick={() => setActiveView("topology")}
        >
          Topology lab <span>ACTIVE</span>
        </button>
        <button
          type="button"
          className={activeView === "simulator" ? "module-tab is-active" : "module-tab"}
          onClick={() => setActiveView("simulator")}
        >
          Simulator <span>ACTIVE</span>
        </button>
        <button
          type="button"
          className={activeView === "analysis" ? "module-tab is-active" : "module-tab"}
          onClick={() => setActiveView("analysis")}
        >
          Packet analysis <span>ACTIVE</span>
        </button>
        <button
          type="button"
          className={activeView === "tls" ? "module-tab is-active" : "module-tab"}
          onClick={() => setActiveView("tls")}
        >
          HTTPS lab <span>ACTIVE</span>
        </button>
      </nav>

      {activeView === "topology" && <TopologyEditor />}
      {activeView === "simulator" && <Simulator />}
      {activeView === "analysis" && <PacketAnalyzer />}
      {activeView === "tls" && <TLSLab />}

      <footer className="footer">
        <span>NETSEC · Integrated Network Lab</span>
        <span>NETSEC · Local secure web server demonstration</span>
      </footer>
    </main>
  );
}
