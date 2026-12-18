import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  addEdge,
  applyEdgeChanges,
  applyNodeChanges,
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
} from "@xyflow/react";

import {
  createTopology,
  deleteTopology,
  fetchTopologies,
  fetchTopology,
  transmitPacket,
  updateTopology,
} from "../services/api.js";

const DEVICE_TYPES = ["pc", "router", "switch", "server", "firewall"];
const DEVICE_PORT_COUNTS = {
  pc: 1,
  router: 4,
  switch: 8,
  server: 2,
  firewall: 4,
};
const CONNECTION_TYPES = {
  automatic: { label: "Automatic", color: "#e0b34f" },
  "copper-straight-through": { label: "Copper straight-through", color: "#d9a441" },
  "copper-crossover": { label: "Copper crossover", color: "#ee8650" },
  fiber: { label: "Fiber", color: "#ae8bf2" },
  console: { label: "Console", color: "#68aee0", dash: "5 4" },
};

function portHandleId(role, index) {
  if (index === 0) return role === "source" ? "right" : "left";
  return `${role === "source" ? "out" : "in"}-${index}`;
}

function portIndexFromHandle(handleId, role) {
  if (!handleId || handleId === (role === "source" ? "right" : "left")) return 0;
  const match = handleId.match(/(?:out|in)-(\d+)$/);
  return match ? Number(match[1]) : null;
}

function portName(deviceType, index) {
  if (deviceType === "router") return `GigabitEthernet0/${index}`;
  if (deviceType === "switch") return `FastEthernet0/${index + 1}`;
  if (deviceType === "firewall") return `Ethernet0/${index + 1}`;
  return `Ethernet${index}`;
}

function isPortAvailable(nodeId, role, handleId, edges) {
  const requestedIndex = portIndexFromHandle(handleId, role);
  return !edges.some((edge) => {
    const sourceIndex = edge.source === nodeId
      ? portIndexFromHandle(edge.sourceHandle, "source")
      : null;
    const targetIndex = edge.target === nodeId
      ? portIndexFromHandle(edge.targetHandle, "target")
      : null;
    return sourceIndex === requestedIndex || targetIndex === requestedIndex;
  });
}

function nextAvailablePort(node, role, edges) {
  const portCount = DEVICE_PORT_COUNTS[node?.data?.deviceType] ?? 0;
  for (let index = 0; index < portCount; index += 1) {
    const handleId = portHandleId(role, index);
    if (isPortAvailable(node.id, role, handleId, edges)) return handleId;
  }
  return null;
}

function DeviceIcon({ deviceType }) {
  const icon = {
    pc: (
      <>
        <rect x="4" y="4" width="24" height="17" rx="2" />
        <path d="M12 27h8m-4-6v6" />
      </>
    ),
    router: (
      <>
        <path d="M9 10V5m14 5V5" />
        <rect x="4" y="10" width="24" height="14" rx="3" />
        <circle cx="10" cy="17" r="1" />
        <circle cx="16" cy="17" r="1" />
        <path d="M21 17h3" />
      </>
    ),
    switch: (
      <>
        <rect x="3" y="7" width="26" height="18" rx="3" />
        <path d="M8 13h2m4 0h2m4 0h2m-14 6h2m4 0h2m4 0h2" />
      </>
    ),
    server: (
      <>
        <rect x="6" y="3" width="20" height="8" rx="2" />
        <rect x="6" y="13" width="20" height="8" rx="2" />
        <path d="M10 7h8m-8 10h8m4-10h.01m0 10h.01m-14 8h16" />
      </>
    ),
    firewall: (
      <>
        <path d="M4 5h24v22H4zM4 12h24M4 20h24M12 5v7m9-7v7M8 12v8m9-8v8m8-8v8M13 20v7m9-7v7" />
      </>
    ),
  }[deviceType];

  return (
    <svg
      className="device-icon"
      viewBox="0 0 32 32"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {icon}
    </svg>
  );
}

function DeviceNode({ data, selected }) {
  const portCount = DEVICE_PORT_COUNTS[data.deviceType] ?? 1;
  const connectedPorts = new Set(data.connectedPorts ?? []);
  return (
    <div
      className={`device-node device-node--${data.deviceType}${selected ? " is-selected" : ""}${data.isPduSource ? " is-pdu-source" : ""}${data.isConnectSource ? " is-connect-source" : ""}${data.isPduDropTarget ? " is-pdu-drop-target" : ""}`}
    >
      {Array.from({ length: portCount }, (_, index) => {
        const top = `${((index + 1) / (portCount + 1)) * 100}%`;
        return (
          <Handle
            key={`target-${index}`}
            type="target"
            position={Position.Left}
            id={portHandleId("target", index)}
            className={`device-port${connectedPorts.has(index) ? " device-port--connected" : ""}`}
            style={{ top }}
            title={`${portName(data.deviceType, index)} · ${connectedPorts.has(index) ? "connected" : "available"}`}
          />
        );
      })}
      <div className="device-node__header">
        <DeviceIcon deviceType={data.deviceType} />
        <div className="device-node__identity">
          <span className="device-node__type">{data.deviceType}</span>
          <strong>{data.label}</strong>
        </div>
      </div>
      {data.ipAddress && <span className="device-node__ip">{data.ipAddress}</span>}
      {Array.from({ length: portCount }, (_, index) => {
        const top = `${((index + 1) / (portCount + 1)) * 100}%`;
        return (
          <Handle
            key={`source-${index}`}
            type="source"
            position={Position.Right}
            id={portHandleId("source", index)}
            className={`device-port${connectedPorts.has(index) ? " device-port--connected" : ""}`}
            style={{ top }}
            title={`${portName(data.deviceType, index)} · ${connectedPorts.has(index) ? "connected" : "available"}`}
          />
        );
      })}
    </div>
  );
}

function PacketMarker({ protocol }) {
  return (
    <div className="packet-marker" aria-hidden="true">
      <span className="packet-marker__pulse" />
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round">
        <path d="m3 8 9-5 9 5-9 5-9-5Zm0 0v9l9 5 9-5V8M12 13v9" />
      </svg>
      <strong>{protocol}</strong>
    </div>
  );
}

const nodeTypes = { device: DeviceNode };

function toPayload(name, nodes, edges) {
  return {
    name,
    nodes: nodes.map(({ id, position, data }) => ({
      id,
      position,
      data: {
        label: data.label,
        deviceType: data.deviceType,
        ipAddress: data.ipAddress || null,
        firewallPolicy: data.firewallPolicy ?? "deny",
      },
    })),
    edges: edges.map((edge) => ({
      id: edge.id,
      source: edge.source,
      target: edge.target,
      sourceHandle: edge.sourceHandle ?? null,
      targetHandle: edge.targetHandle ?? null,
      connectionType: edgeConnectionType(edge),
    })),
  };
}

function edgeConnectionType(edge) {
  return Object.hasOwn(CONNECTION_TYPES, edge?.connectionType)
    ? edge.connectionType
    : "automatic";
}

function connectionStyle(connectionType) {
  const type = CONNECTION_TYPES[connectionType] ?? CONNECTION_TYPES.automatic;
  return { stroke: type.color, strokeWidth: 2.5, ...(type.dash ? { strokeDasharray: type.dash } : {}) };
}

function createPacketTimeline(trace) {
  return trace.reduce((steps, event) => {
    if (steps[steps.length - 1]?.device_id !== event.device_id) {
      steps.push(event);
    }
    return steps;
  }, []);
}

function hasConnection(edges, sourceId, targetId) {
  return edges.some(
    (edge) =>
      (edge.source === sourceId && edge.target === targetId) ||
      (edge.source === targetId && edge.target === sourceId),
  );
}

function isAddressedEndpoint(node) {
  return ["pc", "server"].includes(node?.data?.deviceType) && Boolean(node?.data?.ipAddress);
}

export default function TopologyEditor() {
  const [nodes, setNodes] = useState([]);
  const [edges, setEdges] = useState([]);
  const [topologies, setTopologies] = useState([]);
  const [name, setName] = useState("Untitled topology");
  const [activeId, setActiveId] = useState(null);
  const [savedSnapshot, setSavedSnapshot] = useState(null);
  const [selectedNodeId, setSelectedNodeId] = useState(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState(null);
  const [connectionMode, setConnectionMode] = useState(false);
  const [connectionSourceId, setConnectionSourceId] = useState(null);
  const [connectionType, setConnectionType] = useState("automatic");
  const [pduMode, setPduMode] = useState(null);
  const [pduSourceId, setPduSourceId] = useState(null);
  const [pduProtocol, setPduProtocol] = useState("UDP");
  const [pduSourcePort, setPduSourcePort] = useState(49152);
  const [pduDestinationPort, setPduDestinationPort] = useState(9000);
  const [pduPayload, setPduPayload] = useState("NETSEC PDU");
  const [retainPduPackets, setRetainPduPackets] = useState(false);
  const [pduResult, setPduResult] = useState(null);
  const [packetRoute, setPacketRoute] = useState([]);
  const [packetStep, setPacketStep] = useState(0);
  const [packetProtocol, setPacketProtocol] = useState("");
  const [packetAnimationActive, setPacketAnimationActive] = useState(false);
  const [singleStepAnimation, setSingleStepAnimation] = useState(false);
  const [packetRunCompleted, setPacketRunCompleted] = useState(false);
  const [simulationMode, setSimulationMode] = useState("realtime");
  const [flowInstance, setFlowInstance] = useState(null);
  const [draggingDevice, setDraggingDevice] = useState(false);
  const [draggingPacket, setDraggingPacket] = useState(false);
  const [packetDropTargetId, setPacketDropTargetId] = useState(null);
  const topologyCanvasRef = useRef(null);
  const packetMarkerRef = useRef(null);
  const [notice, setNotice] = useState({ kind: "info", text: "Loading saved topologies…" });
  const [busy, setBusy] = useState(false);
  const selectedNode = nodes.find((node) => node.id === selectedNodeId);
  const selectedEdge = edges.find((edge) => edge.id === selectedEdgeId);
  const pduSource = nodes.find((node) => node.id === pduSourceId);
  const currentSnapshot = useMemo(
    () => toPayload(name, nodes, edges),
    [name, nodes, edges],
  );
  const topologyNeedsSave =
    !activeId || JSON.stringify(currentSnapshot) !== JSON.stringify(savedSnapshot);

  const refreshTopologies = useCallback(async () => {
    const saved = await fetchTopologies();
    setTopologies(saved);
  }, []);

  useEffect(() => {
    refreshTopologies()
      .then(() => setNotice({ kind: "success", text: "Topology storage is ready." }))
      .catch((error) => setNotice({ kind: "error", text: error.message }));
  }, [refreshTopologies]);

  useEffect(() => {
    if (!packetAnimationActive || packetRoute.length === 0) return undefined;
    const canvas = topologyCanvasRef.current;
    const marker = packetMarkerRef.current;
    if (!canvas || !marker) return undefined;

    if (packetStep >= packetRoute.length - 1) {
      if (simulationMode === "simulation") {
        setPacketAnimationActive(false);
        return undefined;
      }
      const timeout = window.setTimeout(() => {
        setPacketRoute([]);
        setPacketStep(0);
        setPacketAnimationActive(false);
        setPacketRunCompleted(true);
      }, 900);
      return () => window.clearTimeout(timeout);
    }

    const findDeviceElement = (deviceId) =>
      Array.from(canvas.querySelectorAll(".react-flow__node")).find(
        (element) => element.dataset.id === deviceId,
      );
    const currentElement = findDeviceElement(packetRoute[packetStep]);
    const nextElement = findDeviceElement(packetRoute[packetStep + 1]);
    if (!currentElement || !nextElement) {
      const timeout = window.setTimeout(() => {
        setPacketRoute([]);
        setPacketStep(0);
        setPacketAnimationActive(false);
      }, 900);
      return () => window.clearTimeout(timeout);
    }

    const canvasBounds = canvas.getBoundingClientRect();
    const getCenter = (element) => {
      const bounds = element.getBoundingClientRect();
      return {
        x: bounds.left + bounds.width / 2 - canvasBounds.left,
        y: bounds.top + bounds.height / 2 - canvasBounds.top,
      };
    };
    const from = getCenter(currentElement);
    const to = getCenter(nextElement);
    marker.style.left = `${from.x}px`;
    marker.style.top = `${from.y}px`;
    const animation = marker.animate(
      [
        { left: `${from.x}px`, top: `${from.y}px` },
        { left: `${to.x}px`, top: `${to.y}px` },
      ],
      { duration: 650, easing: "linear", fill: "forwards" },
    );
    let advanced = false;
    const advanceToNextDevice = () => {
      if (advanced) return;
      advanced = true;
      animation.onfinish = null;
      marker.style.left = `${to.x}px`;
      marker.style.top = `${to.y}px`;
      setPacketStep((current) => current + 1);
      if (singleStepAnimation) {
        setPacketAnimationActive(false);
        setSingleStepAnimation(false);
      }
    };
    animation.onfinish = advanceToNextDevice;
    const timeout = window.setTimeout(advanceToNextDevice, 650);
    return () => {
      window.clearTimeout(timeout);
      animation.cancel();
    };
  }, [packetAnimationActive, packetRoute, packetStep, simulationMode, singleStepAnimation]);

  useEffect(() => {
    if (packetAnimationActive || packetRoute.length === 0) return;
    const canvas = topologyCanvasRef.current;
    const marker = packetMarkerRef.current;
    const currentElement = canvas && Array.from(canvas.querySelectorAll(".react-flow__node"))
      .find((element) => element.dataset.id === packetRoute[packetStep]);
    if (!canvas || !marker || !currentElement) return;

    const canvasBounds = canvas.getBoundingClientRect();
    const deviceBounds = currentElement.getBoundingClientRect();
    marker.style.left = `${deviceBounds.left + deviceBounds.width / 2 - canvasBounds.left}px`;
    marker.style.top = `${deviceBounds.top + deviceBounds.height / 2 - canvasBounds.top}px`;
  }, [packetAnimationActive, packetRoute, packetStep]);

  const onConnect = useCallback(
    (connection) => {
      if (
        !connection.source ||
        !connection.target ||
        !connection.sourceHandle ||
        !connection.targetHandle ||
        !isPortAvailable(connection.source, "source", connection.sourceHandle, edges) ||
        !isPortAvailable(connection.target, "target", connection.targetHandle, edges)
      ) {
        setNotice({ kind: "warning", text: "Choose an unused interface at both ends of the cable." });
        return;
      }
      setEdges((current) => {
        if (hasConnection(current, connection.source, connection.target)) return current;
        return addEdge(
          {
            ...connection,
            id: `link-${crypto.randomUUID()}`,
            connectionType,
            style: connectionStyle(connectionType),
          },
          current,
        );
      });
      setNotice({
        kind: "success",
        text: `${CONNECTION_TYPES[connectionType].label} link created. Save the topology to keep it.`,
      });
    },
    [connectionType, edges],
  );

  const addDevice = (deviceType, position) => {
    const count = nodes.filter((node) => node.data.deviceType === deviceType).length + 1;
    const columns = Math.max(1, Math.floor(window.innerWidth / 250));
    setNodes((current) => [
      ...current,
      {
        id: `${deviceType}-${crypto.randomUUID()}`,
        type: "device",
        position: position ?? {
          x: 80 + (current.length % columns) * 210,
          y: 80 + Math.floor(current.length / columns) * 130,
        },
        data: {
          label: `${deviceType[0].toUpperCase()}${deviceType.slice(1)} ${count}`,
          deviceType,
          ipAddress: "",
          firewallPolicy: "deny",
        },
      },
    ]);
  };

  const updateSelectedNode = (key, value) => {
    setNodes((current) =>
      current.map((node) =>
        node.id === selectedNodeId
          ? { ...node, data: { ...node.data, [key]: value } }
          : node,
      ),
    );
  };

  const startNewTopology = () => {
    setActiveId(null);
    setSavedSnapshot(null);
    setName("Untitled topology");
    setNodes([]);
    setEdges([]);
    setSelectedNodeId(null);
    setSelectedEdgeId(null);
    setConnectionMode(false);
    setConnectionSourceId(null);
    setConnectionType("automatic");
    setPduMode(null);
    setPduSourceId(null);
    setPduResult(null);
    setPacketRoute([]);
    setPacketStep(0);
    setPacketAnimationActive(false);
    setSingleStepAnimation(false);
    setPacketRunCompleted(false);
    setSimulationMode("realtime");
    setNotice({ kind: "info", text: "New unsaved topology." });
  };

  const loadTopology = async (id) => {
    if (!id) return;
    setBusy(true);
    try {
      const topology = await fetchTopology(id);
      const loadedNodes = topology.nodes.map((node) => ({ ...node, type: "device" }));
      const loadedEdges = topology.edges.map((edge) => ({
        ...edge,
        connectionType: edgeConnectionType(edge),
        style: connectionStyle(edgeConnectionType(edge)),
      }));
      setActiveId(topology.id);
      setName(topology.name);
      setNodes(loadedNodes);
      setEdges(loadedEdges);
      setSavedSnapshot(toPayload(topology.name, loadedNodes, loadedEdges));
      setSelectedNodeId(null);
      setSelectedEdgeId(null);
      setConnectionMode(false);
      setConnectionSourceId(null);
      setPduMode(null);
      setPduSourceId(null);
      setPduResult(null);
      setPacketRoute([]);
      setPacketStep(0);
      setPacketAnimationActive(false);
      setSingleStepAnimation(false);
      setPacketRunCompleted(false);
      setNotice({ kind: "success", text: `Loaded “${topology.name}”.` });
    } catch (error) {
      setNotice({ kind: "error", text: error.message });
    } finally {
      setBusy(false);
    }
  };

  const saveTopology = async (saveAsNew = false) => {
    setBusy(true);
    try {
      const payload = toPayload(name, nodes, edges);
      const saved = activeId && !saveAsNew
        ? await updateTopology(activeId, payload)
        : await createTopology(payload);
      setActiveId(saved.id);
      setName(saved.name);
      setSavedSnapshot(toPayload(saved.name, saved.nodes, saved.edges));
      await refreshTopologies();
      setNotice({ kind: "success", text: `Saved “${saved.name}”.` });
    } catch (error) {
      setNotice({ kind: "error", text: error.message });
    } finally {
      setBusy(false);
    }
  };

  const removeTopology = async () => {
    if (!activeId || !window.confirm(`Delete “${name}”? This cannot be undone.`)) return;
    setBusy(true);
    try {
      await deleteTopology(activeId);
      startNewTopology();
      await refreshTopologies();
      setNotice({ kind: "success", text: "Topology deleted." });
    } catch (error) {
      setNotice({ kind: "error", text: error.message });
    } finally {
      setBusy(false);
    }
  };

  const deleteSelectedComponent = () => {
    if (selectedNodeId) {
      const node = nodes.find((item) => item.id === selectedNodeId);
      setNodes((current) => current.filter((item) => item.id !== selectedNodeId));
      setEdges((current) =>
        current.filter(
          (edge) => edge.source !== selectedNodeId && edge.target !== selectedNodeId,
        ),
      );
      setSelectedNodeId(null);
      setSelectedEdgeId(null);
      setNotice({ kind: "info", text: `Removed “${node?.data.label ?? "device"}”. Save changes to keep this deletion.` });
      return;
    }

    if (selectedEdgeId) {
      setEdges((current) => current.filter((edge) => edge.id !== selectedEdgeId));
      setSelectedEdgeId(null);
      setNotice({ kind: "info", text: "Connection removed. Save changes to keep this deletion." });
    }
  };

  const chooseConnectionTool = (type) => {
    setConnectionType(type);
    setConnectionMode(true);
    setConnectionSourceId(null);
    setPduMode(null);
    setPduSourceId(null);
    setNotice({
      kind: "info",
      text: `${CONNECTION_TYPES[type].label} selected. Click anywhere on the first device, then anywhere on the second; free interfaces are assigned automatically.`,
    });
  };

  const cancelConnectionTool = () => {
    setConnectionMode(false);
    setConnectionSourceId(null);
    setNotice({ kind: "info", text: "Connection tool stopped." });
  };

  const choosePduMode = (mode) => {
    const nextMode = pduMode === mode ? null : mode;
    setPduMode(nextMode);
    setPduSourceId(null);
    setConnectionMode(false);
    setConnectionSourceId(null);
    setDraggingPacket(false);
    setPacketDropTargetId(null);
    setPduResult(null);
    setPacketRoute([]);
    setPacketAnimationActive(false);
    setPacketRunCompleted(false);
    if (nextMode) {
      setNotice({
        kind: "info",
        text: `${mode === "simple" ? "Simple" : "Custom"} PDU: select source, then destination.`,
      });
    } else {
      setNotice({ kind: "info", text: "PDU selection cancelled." });
    }
  };

  const sendPdu = async (sourceDeviceId, destinationDeviceId, mode) => {
    if (topologyNeedsSave) {
      setNotice({
        kind: "error",
        text: "Save this topology and its connections before sending a PDU.",
      });
      return;
    }
    const source = nodes.find((node) => node.id === sourceDeviceId);
    const destination = nodes.find((node) => node.id === destinationDeviceId);
    if (!isAddressedEndpoint(source) || !isAddressedEndpoint(destination)) {
      setNotice({
        kind: "error",
        text: "PDUs require source and destination PCs or servers with IPv4 addresses.",
      });
      return;
    }

    const protocol = mode === "simple" ? "ICMP" : pduProtocol;
    setBusy(true);
    setPduResult(null);
    setPacketProtocol(protocol);
    setPacketRoute([]);
    setPacketStep(0);
    setSingleStepAnimation(false);
    setPacketAnimationActive(false);
    setPacketRunCompleted(false);
    try {
      const result = await transmitPacket({
        topology_id: activeId,
        source_device_id: sourceDeviceId,
        destination_device_id: destinationDeviceId,
        protocol,
        source_port: Number(pduSourcePort),
        destination_port: Number(pduDestinationPort),
        payload: protocol === "TCP" ? "" : pduPayload,
        retain_packet: retainPduPackets,
      });
      const timeline = createPacketTimeline(result.trace);
      const route = timeline.map((event) => event.device_id);
      setPduResult({
        mode,
        protocol,
        sourceName: source.data.label,
        destinationName: destination.data.label,
        timeline,
        result,
      });
      setPacketRoute(route.length ? route : [sourceDeviceId]);
      setPacketStep(0);
      setSingleStepAnimation(false);
      setPacketRunCompleted(false);
      setPacketAnimationActive(simulationMode === "realtime");
      setNotice({
        kind: result.status === "delivered" ? "success" : "warning",
        text: result.message,
      });
    } catch (error) {
      setPacketRoute([]);
      setPacketAnimationActive(false);
      setSingleStepAnimation(false);
      setPacketRunCompleted(false);
      setNotice({ kind: "error", text: error.message });
    } finally {
      setBusy(false);
    }
  };

  const changeSimulationMode = (mode) => {
    setSimulationMode(mode);
    setSingleStepAnimation(false);
    if (mode === "simulation") {
      setPacketAnimationActive(false);
      if (packetRoute.length === 0 && pduResult?.timeline?.length) {
        setPacketRoute(pduResult.timeline.map((event) => event.device_id));
        setPacketStep(0);
        setPacketRunCompleted(false);
      }
      setNotice({ kind: "info", text: "Simulation mode: use Capture/Forward to advance one device event at a time." });
      return;
    }
    if (packetRoute.length > 0) {
      setPacketRunCompleted(false);
      setPacketAnimationActive(true);
    }
    setNotice({ kind: "info", text: "Realtime mode: packets animate automatically across the saved topology." });
  };

  const stepPacket = (direction) => {
    if (packetAnimationActive || packetRoute.length === 0) return;
    setPacketStep((current) => Math.min(
      packetRoute.length - 1,
      Math.max(0, current + direction),
    ));
  };

  const captureAndForward = () => {
    if (packetAnimationActive || packetStep >= packetRoute.length - 1) return;
    setSingleStepAnimation(true);
    setPacketAnimationActive(true);
  };

  const playPacket = () => {
    if (packetRoute.length === 0) return;
    if (packetStep >= packetRoute.length - 1) setPacketStep(0);
    setSingleStepAnimation(false);
    setPacketRunCompleted(false);
    setPacketAnimationActive(true);
  };

  const resetPacket = () => {
    setPacketAnimationActive(false);
    setSingleStepAnimation(false);
    setPacketStep(0);
    setPacketRunCompleted(false);
  };

  const handleNodeClick = async (_event, node) => {
    setSelectedNodeId(node.id);
    setSelectedEdgeId(null);
    if (connectionMode) {
      if (!connectionSourceId) {
        if (!nextAvailablePort(node, "source", edges)) {
          setNotice({ kind: "warning", text: `“${node.data.label}” has no free output ports.` });
          return;
        }
        setConnectionSourceId(node.id);
        setNotice({ kind: "info", text: `Step 2 of 2: “${node.data.label}” selected. Click anywhere on the second device; its next free interface will be assigned automatically.` });
        return;
      }
      if (connectionSourceId === node.id) {
        setConnectionSourceId(null);
        setNotice({ kind: "info", text: "Select a different device for the connection." });
        return;
      }
      if (hasConnection(edges, connectionSourceId, node.id)) {
        setConnectionSourceId(null);
        setNotice({ kind: "warning", text: "Those devices are already connected." });
        return;
      }
      const sourceNode = nodes.find((item) => item.id === connectionSourceId);
      const sourceHandle = nextAvailablePort(sourceNode, "source", edges);
      const targetHandle = nextAvailablePort(node, "target", edges);
      if (!sourceHandle || !targetHandle) {
        setConnectionSourceId(null);
        setNotice({ kind: "warning", text: "One of those devices has no free ports for another connection." });
        return;
      }
      setEdges((current) => addEdge(
        {
          id: `link-${crypto.randomUUID()}`,
          source: connectionSourceId,
          target: node.id,
          sourceHandle,
          targetHandle,
          connectionType,
          style: connectionStyle(connectionType),
        },
        current,
      ));
      setConnectionSourceId(null);
      const sourcePortName = portName(
        sourceNode.data.deviceType,
        Number(portIndexFromHandle(sourceHandle, "source")),
      );
      const targetPortName = portName(
        node.data.deviceType,
        Number(portIndexFromHandle(targetHandle, "target")),
      );
      setNotice({
        kind: "success",
        text: `Connected ${sourceNode.data.label} (${sourcePortName}) to ${node.data.label} (${targetPortName}) with ${CONNECTION_TYPES[connectionType].label}. Save to keep the link.`,
      });
      return;
    }

    if (!pduMode) return;
    if (!pduSourceId) {
      setPduSourceId(node.id);
      setNotice({ kind: "info", text: `Source “${node.data.label}” selected. Drag the packet onto a receiver or click a destination.` });
      return;
    }
    if (pduSourceId === node.id) {
      setNotice({ kind: "warning", text: "Choose a different destination device." });
      return;
    }
    const mode = pduMode;
    const sourceId = pduSourceId;
    setPduMode(null);
    setPduSourceId(null);
    setPacketDropTargetId(null);
    await sendPdu(sourceId, node.id, mode);
  };

  const canvasNodes = useMemo(() => {
    const visibleNodes = nodes.map((node) => ({
        ...node,
        data: {
          ...node.data,
          isPduSource: node.id === pduSourceId,
          isConnectSource: node.id === connectionSourceId,
          isPduDropTarget: node.id === packetDropTargetId,
          connectedPorts: edges.flatMap((edge) => {
            if (edge.source === node.id) {
              return [portIndexFromHandle(edge.sourceHandle, "source")];
            }
            if (edge.target === node.id) {
              return [portIndexFromHandle(edge.targetHandle, "target")];
            }
            return [];
          }),
        },
      }));
    return visibleNodes;
  }, [nodes, edges, pduSourceId, connectionSourceId, packetDropTargetId]);

  const handleCanvasDrop = async (event) => {
    event.preventDefault();
    setDraggingDevice(false);
    setDraggingPacket(false);
    setPacketDropTargetId(null);
    const deviceType = event.dataTransfer.getData("application/netsec-device");
    if (DEVICE_TYPES.includes(deviceType)) {
      if (!flowInstance) {
        setNotice({ kind: "error", text: "The topology canvas is still initializing. Try dropping the device again." });
        return;
      }
      const position = flowInstance.screenToFlowPosition({
        x: event.clientX,
        y: event.clientY,
      });
      addDevice(deviceType, position);
      setNotice({ kind: "success", text: `${deviceType} added at the drop location.` });
      return;
    }

    const sourceId = event.dataTransfer.getData("application/netsec-pdu-source");
    const mode = event.dataTransfer.getData("application/netsec-pdu-mode");
    const targetElement = event.target instanceof Element
      ? event.target.closest(".react-flow__node-device")
      : null;
    const targetId = targetElement?.getAttribute("data-id");
    if (!sourceId || !["simple", "custom"].includes(mode)) {
      setNotice({ kind: "warning", text: "Drag a selected Simple or Custom PDU packet from the Packet tools panel." });
      return;
    }
    if (!targetId) {
      setNotice({ kind: "warning", text: "Drop the packet onto a destination device." });
      return;
    }
    if (!nodes.some((node) => node.id === sourceId) || mode !== pduMode || sourceId !== pduSourceId) {
      setNotice({ kind: "error", text: "The selected packet or sender is no longer available. Select a PDU mode and sender again." });
      return;
    }
    if (sourceId === targetId) {
      setNotice({ kind: "warning", text: "Drop the packet onto a different destination device." });
      return;
    }

    setPduMode(null);
    setPduSourceId(null);
    await sendPdu(sourceId, targetId, mode);
  };

  return (
    <section className="workspace" aria-label="Network topology editor">
      <div className="workspace-heading">
        <div>
          <p className="eyebrow">PHASE 2 · TOPOLOGY DESIGN</p>
          <h2>Topology lab</h2>
          <p className="workspace-description">
            Add devices, connect multiple endpoints through switches, configure IPv4 addresses, and save your lab.
          </p>
        </div>
        <div className={`storage-notice storage-notice--${notice.kind}`} role="status" aria-live="polite">
          <span className="status-dot" aria-hidden="true" />
          {notice.text}
        </div>
      </div>

      <div className="topology-toolbar">
        <div className="topology-actions">
          <button type="button" className="button button--secondary" onClick={startNewTopology} disabled={busy}>
            New topology
          </button>
          <select
            aria-label="Load saved topology"
            value={activeId ?? ""}
            onChange={(event) => loadTopology(event.target.value)}
            disabled={busy || topologies.length === 0}
          >
            <option value="">Open saved topology…</option>
            {topologies.map((topology) => (
              <option key={topology.id} value={topology.id}>{topology.name}</option>
            ))}
          </select>
        </div>
        <div className="topology-actions topology-edit-actions">
          <button
            type="button"
            className="button button--danger"
            onClick={deleteSelectedComponent}
            disabled={busy || (!selectedNodeId && !selectedEdgeId)}
          >
            Delete selected
          </button>
        </div>
        <label className="topology-name">
          <span className="sr-only">Topology name</span>
          <input value={name} maxLength={120} onChange={(event) => setName(event.target.value)} />
        </label>
        <div className="topology-actions">
          {activeId && (
            <button type="button" className="button button--danger" onClick={removeTopology} disabled={busy}>
              Delete
            </button>
          )}
          {activeId && (
            <button type="button" className="button button--secondary" onClick={() => saveTopology(true)} disabled={busy}>
              Save copy
            </button>
          )}
          <button
            type="button"
            className="button button--primary"
            onClick={() => saveTopology()}
            disabled={busy || !name.trim()}
          >
            {busy ? "Working…" : activeId ? "Save changes" : "Save topology"}
          </button>
        </div>
      </div>

      <div className="simulation-modebar" role="group" aria-label="Packet simulation mode">
        <span className="simulation-modebar__label">Workspace mode</span>
        <button
          type="button"
          className={`button ${simulationMode === "realtime" ? "button--active" : "button--secondary"}`}
          onClick={() => changeSimulationMode("realtime")}
          aria-pressed={simulationMode === "realtime"}
        >
          Realtime
        </button>
        <button
          type="button"
          className={`button ${simulationMode === "simulation" ? "button--active" : "button--secondary"}`}
          onClick={() => changeSimulationMode("simulation")}
          aria-pressed={simulationMode === "simulation"}
        >
          Simulation
        </button>
        <span className="simulation-modebar__hint">
          {simulationMode === "realtime"
            ? "Packets animate automatically."
            : "Send a PDU, then advance its device-by-device event trace."}
        </span>
      </div>

      <div className="workspace-document-bar">
        <div className="workspace-document">
          <span className="workspace-document__tab">Logical workspace</span>
          <strong>{name}</strong>
          <span className={`workspace-document__state${topologyNeedsSave ? " is-unsaved" : ""}`}>
            {topologyNeedsSave ? "Unsaved changes" : "Saved"}
          </span>
        </div>
        <div className="workspace-document__tools" role="toolbar" aria-label="Canvas view controls">
          <button
            type="button"
            className="workspace-view-button"
            onClick={() => flowInstance?.zoomOut()}
            disabled={!flowInstance}
            aria-label="Zoom out"
            title="Zoom out"
          >
            −
          </button>
          <button
            type="button"
            className="workspace-view-button"
            onClick={() => flowInstance?.zoomIn()}
            disabled={!flowInstance}
            aria-label="Zoom in"
            title="Zoom in"
          >
            +
          </button>
          <button
            type="button"
            className="workspace-view-button workspace-view-button--fit"
            onClick={() => flowInstance?.fitView({ padding: 0.18, duration: 250 })}
            disabled={!flowInstance || nodes.length === 0}
          >
            Fit topology
          </button>
        </div>
      </div>

      {pduResult && (
        <section className="pdu-result" aria-live="polite">
          <div className="pdu-result__heading">
            <div>
              <span className="module-number">{pduResult.mode === "simple" ? "SIMPLE PDU · ICMP" : `CUSTOM PDU · ${pduResult.protocol}`}</span>
              <h3>{pduResult.sourceName} <span>→</span> {pduResult.destinationName}</h3>
            </div>
            <span className={`result-badge result-badge--${pduResult.result.status}`}>
              {pduResult.result.status.replace("_", " ")}
            </span>
          </div>
          <p className="pdu-result__message">{pduResult.result.message}</p>
          <div className="pdu-exchange">
            {(pduResult.result.exchange?.length
              ? pduResult.result.exchange
              : pduResult.result.handshake?.length
                ? pduResult.result.handshake
                : [pduResult.result.packet]
            ).map((packet, index) => (
              <div className="pdu-exchange__packet" key={`${packet.protocol}-${index}`}>
                <span>{packet.protocol === "ICMP"
                  ? packet.icmp_type === 8 ? "Echo request" : "Echo reply"
                  : packet.protocol === "TCP"
                    ? packet.tcp_flags.join(" + ")
                    : `${packet.source_port} → ${packet.destination_port}`}</span>
                <strong>{packet.source_ip} → {packet.destination_ip}</strong>
                <small>{packet.total_length} bytes · TTL {packet.ttl}</small>
              </div>
            ))}
          </div>
          <h4>Device trace</h4>
          {pduResult.result.trace.length ? (
            <ol className="pdu-trace">
              {pduResult.result.trace.map((event, index) => (
                <li key={`${event.packet_index ?? 0}-${event.device_id}-${index}`}>
                  <span>{event.packet_index == null ? "Packet" : `${pduResult.protocol} ${event.packet_index + 1}`}</span>
                  <strong>{event.device_name}</strong>
                  <small>{event.action} · {event.detail}</small>
                </li>
              ))}
            </ol>
          ) : (
            <p className="inspector-empty">No device forwarding events were recorded.</p>
          )}
        </section>
      )}

      <div className="lab-layout">
        <aside className="lab-sidebar">
          <div className="sidebar-section pdu-tools">
            <h3>Packet tools</h3>
            <p>Save the topology, choose the sender and receiver, then watch the packet follow its trace.</p>
            <div className="pdu-mode-buttons">
              <button
                type="button"
                className={`button ${pduMode === "simple" ? "button--active" : "button--secondary"}`}
                onClick={() => choosePduMode("simple")}
                disabled={busy}
                aria-pressed={pduMode === "simple"}
              >
                Simple PDU
              </button>
              <button
                type="button"
                className={`button ${pduMode === "custom" ? "button--active" : "button--secondary"}`}
                onClick={() => choosePduMode("custom")}
                disabled={busy}
                aria-pressed={pduMode === "custom"}
              >
                Custom PDU
              </button>
            </div>
            {pduMode === "custom" && (
              <div className="pdu-settings">
                <label>
                  Protocol
                  <select value={pduProtocol} onChange={(event) => setPduProtocol(event.target.value)} disabled={busy}>
                    <option value="UDP">UDP datagram</option>
                    <option value="TCP">TCP handshake</option>
                  </select>
                </label>
                {pduProtocol === "UDP" && (
                  <>
                    <label>
                      Source port
                      <input type="number" min="1" max="65535" value={pduSourcePort} onChange={(event) => setPduSourcePort(event.target.value)} />
                    </label>
                    <label>
                      Destination port
                      <input type="number" min="1" max="65535" value={pduDestinationPort} onChange={(event) => setPduDestinationPort(event.target.value)} />
                    </label>
                    <label>
                      UDP payload
                      <textarea value={pduPayload} maxLength={1200} onChange={(event) => setPduPayload(event.target.value)} rows={2} />
                    </label>
                  </>
                )}
              </div>
            )}
            {pduMode && (
              <>
                {pduSource && (
                  <div
                    className={`pdu-drag-source pdu-drag-source--${pduMode}`}
                    draggable={!busy}
                    role="img"
                    aria-label={`Drag ${pduMode === "simple" ? "ICMP Simple PDU" : `Custom ${pduProtocol} PDU`} from ${pduSource.data.label} onto a destination device, or click the destination`}
                    onDragStart={(event) => {
                      event.dataTransfer.setData("application/netsec-pdu-source", pduSource.id);
                      event.dataTransfer.setData("application/netsec-pdu-mode", pduMode);
                      event.dataTransfer.effectAllowed = "copy";
                      setDraggingPacket(true);
                    }}
                    onDragEnd={() => {
                      setDraggingPacket(false);
                      setPacketDropTargetId(null);
                    }}
                  >
                    <PacketMarker protocol={pduMode === "simple" ? "ICMP" : pduProtocol} />
                    <span>
                      <strong>{pduSource.data.label}</strong>
                      <small>Drag packet onto receiver</small>
                    </span>
                  </div>
                )}
                <label className="retention-option retention-option--compact">
                  <input type="checkbox" checked={retainPduPackets} onChange={(event) => setRetainPduPackets(event.target.checked)} />
                  <span><strong>Retain packet bytes</strong><small>Opt in for inspection in Packet Analyzer.</small></span>
                </label>
                <span className="field-hint">
                  {topologyNeedsSave
                    ? "Save topology changes before sending."
                    : pduSource
                      ? "Drag the packet onto a receiver, or click a destination device."
                      : "Select the source device to start."}
                </span>
              </>
            )}
          </div>

          <div className="sidebar-section inspector">
            <h3>{selectedEdge ? "Connection details" : "Device settings"}</h3>
            {selectedEdge ? (
              <>
                <div className="connection-inspector">
                  <span>Cable type</span>
                  <strong>{CONNECTION_TYPES[edgeConnectionType(selectedEdge)].label}</strong>
                  <span>From</span>
                  <strong>
                    {nodes.find((node) => node.id === selectedEdge.source)?.data.label ?? "Unknown device"}
                    {" · "}
                    {portName(
                      nodes.find((node) => node.id === selectedEdge.source)?.data.deviceType,
                      Number(portIndexFromHandle(selectedEdge.sourceHandle, "source")),
                    )}
                  </strong>
                  <span>To</span>
                  <strong>
                    {nodes.find((node) => node.id === selectedEdge.target)?.data.label ?? "Unknown device"}
                    {" · "}
                    {portName(
                      nodes.find((node) => node.id === selectedEdge.target)?.data.deviceType,
                      Number(portIndexFromHandle(selectedEdge.targetHandle, "target")),
                    )}
                  </strong>
                </div>
                <span className="field-hint">Link type is recorded for the lab; packet forwarding currently uses logical connectivity.</span>
              </>
            ) : selectedNode ? (
              <>
                <label>
                  Device name
                  <input
                    value={selectedNode.data.label}
                    maxLength={80}
                    onChange={(event) => updateSelectedNode("label", event.target.value)}
                  />
                </label>
                <label>
                  IPv4 address
                  <input
                    value={selectedNode.data.ipAddress ?? ""}
                    inputMode="decimal"
                    placeholder="192.168.1.10"
                    onChange={(event) => updateSelectedNode("ipAddress", event.target.value)}
                  />
                </label>
                {selectedNode.data.deviceType === "firewall" && (
                  <label>
                    Firewall policy
                    <select
                      value={selectedNode.data.firewallPolicy ?? "deny"}
                      onChange={(event) => updateSelectedNode("firewallPolicy", event.target.value)}
                    >
                      <option value="deny">Deny all (default)</option>
                      <option value="allow">Allow all</option>
                    </select>
                  </label>
                )}
                <span className="field-hint">Leave blank for devices without an address.</span>
              </>
            ) : (
              <p className="inspector-empty">Select a device on the canvas to edit its name or address.</p>
            )}
          </div>

          <div className="sidebar-section canvas-help">
            <h3>Canvas controls</h3>
            <p>Drag between free port dots to cable devices, or use the connection tools below. Click a link to inspect or delete it.</p>
            <span>{nodes.length} devices · {edges.length} connections</span>
          </div>
        </aside>

        <div
          ref={topologyCanvasRef}
          className={`topology-canvas${draggingDevice ? " is-device-drop-target" : ""}${draggingPacket ? " is-packet-drop-target" : ""}`}
          onDrop={handleCanvasDrop}
          onDragOver={(event) => {
            event.preventDefault();
            const targetElement = event.target instanceof Element
              ? event.target.closest(".react-flow__node-device")
              : null;
            const targetId = targetElement?.getAttribute("data-id") ?? null;
            setPacketDropTargetId((current) => {
              const nextTargetId = draggingPacket && targetId !== pduSourceId ? targetId : null;
              return current === nextTargetId ? current : nextTargetId;
            });
            event.dataTransfer.dropEffect = draggingPacket ? "copy" : "move";
          }}
        >
          {draggingDevice && (
            <div className="drop-target-hint" aria-hidden="true">
              Drop device here
            </div>
          )}
          {draggingPacket && (
            <div className="drop-target-hint drop-target-hint--packet" aria-hidden="true">
              Drop packet on the receiver
            </div>
          )}
          <div className="workspace-tool-rail" role="toolbar" aria-label="Workspace tools">
            <button
              type="button"
              onClick={() => chooseConnectionTool(connectionType)}
              aria-pressed={connectionMode}
              title="Connect devices"
            >
              ↔
            </button>
            <button
              type="button"
              onClick={() => flowInstance?.fitView({ padding: 0.18, duration: 250 })}
              disabled={!flowInstance || nodes.length === 0}
              title="Fit topology"
              aria-label="Fit topology"
            >
              ⌖
            </button>
            <button
              type="button"
              onClick={deleteSelectedComponent}
              disabled={busy || (!selectedNodeId && !selectedEdgeId)}
              title="Delete selected device or connection"
              aria-label="Delete selected device or connection"
            >
              ×
            </button>
          </div>
          <ReactFlow
            nodes={canvasNodes}
            edges={edges}
            nodeTypes={nodeTypes}
            onInit={setFlowInstance}
            onNodesChange={(changes) => {
              setNodes((current) => applyNodeChanges(changes, current));
              const removedIds = new Set(
                changes.filter((change) => change.type === "remove").map((change) => change.id),
              );
              if (removedIds.size > 0) {
                setEdges((current) =>
                  current.filter(
                    (edge) => !removedIds.has(edge.source) && !removedIds.has(edge.target),
                  ),
                );
              }
            }}
            onEdgesChange={(changes) => setEdges((current) => applyEdgeChanges(changes, current))}
            onSelectionChange={({ nodes: selectedNodes, edges: selectedEdges }) => {
              setSelectedNodeId(selectedNodes[0]?.id ?? null);
              setSelectedEdgeId(selectedEdges[0]?.id ?? null);
            }}
            onNodeClick={handleNodeClick}
            onEdgeClick={(_event, edge) => {
              setSelectedEdgeId(edge.id);
              setSelectedNodeId(null);
            }}
            onConnect={onConnect}
            isValidConnection={({ source, target, sourceHandle, targetHandle }) => {
              const sourceNode = nodes.find((node) => node.id === source);
              const targetNode = nodes.find((node) => node.id === target);
              return Boolean(
                source &&
                  target &&
                  source !== target &&
                  !hasConnection(edges, source, target) &&
                  sourceHandle &&
                  targetHandle &&
                  isPortAvailable(source, "source", sourceHandle, edges) &&
                  isPortAvailable(target, "target", targetHandle, edges) &&
                  sourceNode &&
                  targetNode,
              );
            }}
            fitView
            deleteKeyCode={["Backspace", "Delete"]}
          >
            <Background color="#d3cbe1" gap={20} size={1} />
            <Controls />
            <MiniMap
              pannable
              zoomable
              nodeColor={(node) => ({
                pc: "#59c7b6",
                router: "#a589ed",
                switch: "#5c9de6",
                server: "#e5aa66",
                firewall: "#e1747d",
              })[node.data?.deviceType] ?? "#7d8ca1"}
            />
          </ReactFlow>
          {packetRoute.length > 0 && (
            <div ref={packetMarkerRef} className="packet-marker-overlay" aria-hidden="true">
              <PacketMarker protocol={packetProtocol} />
            </div>
          )}
          {nodes.length === 0 && (
            <div className="canvas-empty">
              <span className="canvas-empty__icon" aria-hidden="true">⌘</span>
              <strong>Your topology starts here</strong>
              <span>Add a device from the palette to begin designing.</span>
            </div>
          )}
        </div>
      </div>
      <div className="simulator-tool-tray" aria-label="Simulator device and connection tools">
        <section className="simulator-tool-tray__section">
          <div className="simulator-tool-tray__heading">
            <strong>Network devices</strong>
            <span>Click to add or drag onto the workspace</span>
          </div>
          <div className="simulator-device-tools">
            {DEVICE_TYPES.map((deviceType) => (
              <button
                type="button"
                className="simulator-device-tool"
                key={deviceType}
                draggable={!busy}
                onClick={() => addDevice(deviceType)}
                onDragStart={(event) => {
                  event.dataTransfer.setData("application/netsec-device", deviceType);
                  event.dataTransfer.effectAllowed = "move";
                  setDraggingDevice(true);
                }}
                onDragEnd={() => setDraggingDevice(false)}
                disabled={busy}
                title={`Add ${deviceType}`}
              >
                <span className={`palette-icon palette-icon--${deviceType}`} aria-hidden="true">
                  <DeviceIcon deviceType={deviceType} />
                </span>
                <span>{deviceType[0].toUpperCase()}{deviceType.slice(1)}</span>
              </button>
            ))}
          </div>
        </section>
        <section className="simulator-tool-tray__section simulator-tool-tray__section--connections">
          <div className="simulator-tool-tray__heading">
            <strong>Connections</strong>
            <span>Choose a cable, then click anywhere on each device; free interfaces are assigned automatically</span>
          </div>
          <div className="simulator-connection-tools" role="group" aria-label="Connection type">
            {Object.entries(CONNECTION_TYPES).map(([type, connection]) => (
              <button
                type="button"
                key={type}
                className={`simulator-connection-tool${connectionMode && connectionType === type ? " is-active" : ""}`}
                style={{ "--connection-color": connection.color }}
                onClick={() => chooseConnectionTool(type)}
                disabled={busy}
                aria-pressed={connectionMode && connectionType === type}
              >
                <span className="simulator-connection-tool__cable" aria-hidden="true" />
                <span>{connection.label}</span>
              </button>
            ))}
            {connectionMode && (
              <button
                type="button"
                className="simulator-connection-cancel"
                onClick={cancelConnectionTool}
                disabled={busy}
              >
                Cancel
              </button>
            )}
          </div>
          <div className={`simulator-link-status${connectionMode ? " is-ready" : ""}`} role="status" aria-live="polite">
            <span className="simulator-link-status__light" aria-hidden="true" />
            {connectionMode
              ? connectionSourceId
                ? `Step 2 of 2 · ${nodes.find((node) => node.id === connectionSourceId)?.data.label ?? "First device"} selected. Click anywhere on the second device.`
                : `Step 1 of 2 · ${CONNECTION_TYPES[connectionType].label} ready. Click anywhere on the first device.`
              : `${edges.length} link${edges.length === 1 ? "" : "s"} · ${nodes.length} device${nodes.length === 1 ? "" : "s"}`}
          </div>
        </section>
      </div>
      <section className="simulation-events" aria-label="Simulation event list">
        <div className="simulation-events__heading">
          <div>
            <span className="module-number">PACKET EVENT LIST</span>
            <h3>{pduResult ? `${pduResult.protocol} · ${pduResult.sourceName} → ${pduResult.destinationName}` : "No packet run yet"}</h3>
          </div>
          {simulationMode === "simulation" && pduResult && (
            <div className="simulation-controls">
              <button type="button" className="button button--secondary" onClick={() => stepPacket(-1)} disabled={packetAnimationActive || packetStep === 0}>
                Back
              </button>
              <button type="button" className="button button--primary" onClick={captureAndForward} disabled={packetAnimationActive || packetStep >= packetRoute.length - 1}>
                {packetAnimationActive ? "Advancing…" : "Capture / Forward"}
              </button>
              <button type="button" className="button button--secondary" onClick={playPacket} disabled={packetAnimationActive || packetRoute.length === 0}>
                Auto Play
              </button>
              <button type="button" className="button button--secondary" onClick={() => setPacketAnimationActive(false)} disabled={!packetAnimationActive}>
                Pause
              </button>
              <button type="button" className="button button--secondary" onClick={resetPacket} disabled={packetRoute.length === 0 || (packetStep === 0 && !packetAnimationActive)}>
                Reset
              </button>
            </div>
          )}
        </div>
        {pduResult?.timeline?.length ? (
          <ol className="simulation-event-list">
            {pduResult.timeline.map((event, index) => {
              const isCurrent = packetRoute.length > 0 && index === packetStep;
              const isVisited = packetRoute.length > 0 && index < packetStep;
              const isComplete = packetRunCompleted && packetRoute.length === 0;
              return (
                <li
                  key={`${event.packet_index ?? 0}-${event.device_id}-${index}`}
                  className={
                    isCurrent
                      ? "is-current"
                      : isVisited
                        ? "is-visited"
                        : isComplete
                          ? "is-complete"
                          : ""
                  }
                  aria-current={isCurrent ? "step" : undefined}
                >
                  <span>{index + 1}</span>
                  <div>
                    <strong>{event.device_name}</strong>
                    <small>{event.action} · {event.detail}</small>
                  </div>
                  <em>
                    {isCurrent ? "Current" : isVisited ? "Visited" : isComplete ? "Complete" : "Pending"}
                  </em>
                </li>
              );
            })}
          </ol>
        ) : (
          <p className="simulation-events__empty">
            Add devices, save the topology, and send a Simple or Custom PDU to inspect the forwarding events here.
          </p>
        )}
      </section>
      <p className="phase-scope">
        PDUs are simulated in the Python engine across this saved topology; they do not send traffic to external networks.
      </p>
    </section>
  );
}
