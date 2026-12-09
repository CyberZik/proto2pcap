const protocols = {
  rtsp: {
    name: "RTSP", monogram: "RT", detail: "Control stream", port: 554,
    description: "Compose camera and media-control exchanges, from a focused request to a complete DESCRIBE → SETUP → PLAY → TEARDOWN session.",
    fields: [
      { key: "method", label: "Method", type: "select", value: "DESCRIBE", options: ["OPTIONS","DESCRIBE","SETUP","PLAY","PAUSE","TEARDOWN","GET_PARAMETER","SET_PARAMETER","ANNOUNCE","RECORD"] },
      { key: "version", label: "RTSP version", type: "select", value: "1.0", options: ["1.0","2.0"] },
      { key: "uri", label: "Request URI", value: "rtsp://camera.example:554/live/stream", full: true },
      { key: "cseq", label: "CSeq", type: "number", value: 1, min: 0 },
      { key: "session", label: "Session ID", value: "12345678" },
      { key: "transport", label: "Transport", value: "RTP/AVP/TCP;unicast;interleaved=0-1", full: true },
      { key: "full_session", label: "Generate complete RTSP session", type: "toggle", value: false, full: true }
    ],
    flow: [["C→S","TCP SYN","Transport setup"],["C→S","RTSP request","Selected method and headers"],["S→C","RTSP 200 OK","Session-aware response"],["C↔S","TCP FIN","Clean teardown"]]
  },
  sip: {
    name: "SIP", monogram: "SI", detail: "VoIP signaling", port: 5060,
    description: "Generate cleartext SIP over TCP with transaction headers, byte-accurate Content-Length, optional bodies, or a complete INVITE call flow.",
    fields: [
      { key: "method", label: "Method", type: "select", value: "OPTIONS", options: ["OPTIONS","REGISTER","INVITE","ACK","BYE","CANCEL","MESSAGE","INFO","UPDATE","PRACK","SUBSCRIBE","NOTIFY","REFER"] },
      { key: "domain", label: "SIP domain", value: "pbx.example.com" },
      { key: "caller", label: "Caller", value: "alice" },
      { key: "callee", label: "Callee", value: "bob" },
      { key: "call_id", label: "Call-ID", value: "call-001@client.example", full: true },
      { key: "cseq", label: "CSeq", type: "number", value: 1, min: 1 },
      { key: "full_call", label: "Generate complete INVITE call flow", type: "toggle", value: false },
      { key: "body", label: "Optional message body", type: "textarea", value: "", placeholder: "Leave blank to generate SDP for INVITE", full: true }
    ],
    flow: [["C→S","TCP SYN","Stream transport"],["C→S","SIP request","Via · From · To · Call-ID"],["S→C","SIP response","Provisional and final status"],["C↔S","TCP FIN","Clean teardown"]]
  },
  http2: {
    name: "HTTP/2", monogram: "H2", detail: "Cleartext h2c", port: 80,
    description: "Construct a binary HTTP/2 h2c exchange with the connection preface, SETTINGS negotiation, HPACK header blocks, and stream DATA frames.",
    fields: [
      { key: "method", label: "Method", type: "select", value: "GET", options: ["GET","POST","PUT","PATCH","DELETE"] },
      { key: "scheme", label: "Scheme", type: "select", value: "http", options: ["http","https"] },
      { key: "authority", label: "Authority", value: "api.example.com" },
      { key: "path", label: "Path", value: "/v1/telemetry" },
      { key: "status", label: "Response status", type: "select", value: "200", options: ["200","201","204","400","401","403","404","429","500","503"] },
      { key: "content_type", label: "Content type", value: "application/json" },
      { key: "request_body", label: "Request DATA", type: "textarea", value: "", placeholder: "Optional stream payload", full: true },
      { key: "response_body", label: "Response DATA", type: "textarea", value: "{\"status\":\"ok\",\"source\":\"proto2pcap\"}\n", full: true }
    ],
    flow: [["C→S","Client preface","PRI * HTTP/2.0"],["C↔S","SETTINGS","Connection negotiation"],["C→S","HEADERS · DATA","Stream 1 request"],["S→C","HEADERS · DATA","Stream 1 response"]]
  },
  dns: {
    name: "DNS/TCP", monogram: "DN", detail: "Framed lookup", port: 53,
    description: "Create a length-prefixed DNS query and matching response over TCP, including encoded QNAME labels and an A or AAAA answer record.",
    fields: [
      { key: "name", label: "Query name", value: "sensor.example.com", full: true },
      { key: "record_type", label: "Record type", type: "select", value: "A", options: ["A","AAAA"] },
      { key: "answer", label: "Answer address", value: "192.0.2.25" },
      { key: "transaction_id", label: "Transaction ID", type: "number", value: 10768, min: 0, max: 65535 },
      { key: "ttl", label: "TTL", type: "number", value: 300, min: 0 }
    ],
    flow: [["C→S","TCP SYN","Reliable DNS transport"],["C→S","Length + query","QNAME · QTYPE · QCLASS"],["S→C","Length + answer","Compressed name · RDATA"],["C↔S","TCP FIN","Clean teardown"]]
  },
  mqtt: {
    name: "MQTT", monogram: "MQ", detail: "Publish flow", port: 1883,
    description: "Model an MQTT 3.1.1 client session with CONNECT, CONNACK, a QoS-aware PUBLISH exchange, and optional graceful disconnect.",
    fields: [
      { key: "client_id", label: "Client ID", value: "proto2pcap-client" },
      { key: "topic", label: "Topic", value: "lab/telemetry" },
      { key: "qos", label: "Publish QoS", type: "select", value: "1", options: ["0","1"] },
      { key: "keepalive", label: "Keepalive (seconds)", type: "number", value: 60, min: 0, max: 65535 },
      { key: "payload", label: "Publish payload", type: "textarea", value: "{\"temperature\":24.6}", full: true },
      { key: "clean_session", label: "Clean session", type: "toggle", value: true },
      { key: "include_disconnect", label: "Include DISCONNECT", type: "toggle", value: true }
    ],
    flow: [["C→S","CONNECT","MQTT 3.1.1 session"],["S→C","CONNACK","Connection accepted"],["C→S","PUBLISH","Topic and application payload"],["S→C","PUBACK","QoS 1 acknowledgement"]]
  }
};

let activeProtocol = "rtsp";
let previousDefaultPort = protocols.rtsp.port;
let toastTimer;

const protocolTabs = document.querySelector("#protocolTabs");
const protocolFields = document.querySelector("#protocolFields");
const protocolTitle = document.querySelector("#protocolTitle");
const protocolBadge = document.querySelector("#protocolBadge");
const protocolDescription = document.querySelector("#protocolDescription");
const flowList = document.querySelector("#flowList");
const serverPort = document.querySelector("#serverPort");
const form = document.querySelector("#captureForm");
const generateButton = document.querySelector("#generateButton");

function escapeHtml(value) {
  return String(value).replace(/[&<>"]/g, char => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"})[char]);
}

function renderTabs() {
  protocolTabs.innerHTML = Object.entries(protocols).map(([key, protocol]) => `
    <button class="protocol-tab" type="button" role="tab" aria-selected="${key === activeProtocol}" data-protocol="${key}">
      <span class="protocol-monogram">${protocol.monogram}</span>
      <span><span class="protocol-name">${protocol.name}</span><span class="protocol-detail">${protocol.detail}</span></span>
    </button>`).join("");
}

function renderField(field) {
  const classes = `field${field.full ? " full" : ""}`;
  if (field.type === "toggle") {
    return `<label class="toggle-control ${field.full ? "field full" : ""}">
      <input data-option="${field.key}" type="checkbox" ${field.value ? "checked" : ""}>
      <span class="toggle"></span><span>${escapeHtml(field.label)}</span>
    </label>`;
  }
  const attributes = [
    `data-option="${field.key}"`,
    field.min !== undefined ? `min="${field.min}"` : "",
    field.max !== undefined ? `max="${field.max}"` : "",
    field.placeholder ? `placeholder="${escapeHtml(field.placeholder)}"` : ""
  ].join(" ");
  let control;
  if (field.type === "select") {
    control = `<select ${attributes}>${field.options.map(option => `<option value="${escapeHtml(option)}" ${String(option) === String(field.value) ? "selected" : ""}>${escapeHtml(option)}</option>`).join("")}</select>`;
  } else if (field.type === "textarea") {
    control = `<textarea ${attributes}>${escapeHtml(field.value)}</textarea>`;
  } else {
    control = `<input type="${field.type || "text"}" value="${escapeHtml(field.value)}" ${attributes} autocomplete="off">`;
  }
  return `<label class="${classes}"><span>${escapeHtml(field.label)}</span>${control}</label>`;
}

function renderProtocol() {
  const protocol = protocols[activeProtocol];
  protocolTitle.textContent = protocol.name;
  protocolBadge.textContent = `TCP / ${protocol.port}`;
  protocolDescription.textContent = protocol.description;
  protocolFields.innerHTML = protocol.fields.map(renderField).join("");
  flowList.innerHTML = protocol.flow.map((step, index) => `
    <li class="flow-step ${index > 0 && index < protocol.flow.length - 1 ? "application" : ""}">
      <span class="direction-tag">${step[0]}</span>
      <div><strong>${step[1]}</strong><span>${step[2]}</span></div>
    </li>`).join("");
  renderTabs();
  updateEndpoints();
}

function selectProtocol(key) {
  if (!protocols[key] || key === activeProtocol) return;
  const currentPort = Number(serverPort.value);
  activeProtocol = key;
  if (currentPort === previousDefaultPort) serverPort.value = protocols[key].port;
  previousDefaultPort = protocols[key].port;
  renderProtocol();
}

function updateEndpoints() {
  const network = getValues("[data-network]", "network");
  document.querySelector("#clientEndpoint").textContent = `${network.client_ip || "—"}:${network.client_port || "—"}`;
  document.querySelector("#serverEndpoint").textContent = `${network.server_ip || "—"}:${network.server_port || "—"}`;
  protocolBadge.textContent = `TCP / ${network.server_port || protocols[activeProtocol].port}`;
}

function getValues(selector, namespace) {
  const values = {};
  document.querySelectorAll(selector).forEach(control => {
    const key = control.dataset[namespace];
    values[key] = control.type === "checkbox" ? control.checked : control.value;
  });
  return values;
}

function showToast(title, message, error = false) {
  const toast = document.querySelector("#toast");
  document.querySelector("#toastTitle").textContent = title;
  document.querySelector("#toastMessage").textContent = message;
  toast.classList.toggle("error", error);
  toast.classList.add("visible");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove("visible"), 4200);
}

async function generateCapture(event) {
  event.preventDefault();
  generateButton.disabled = true;
  generateButton.classList.add("loading");
  const buttonTitle = generateButton.querySelector("strong");
  const originalTitle = buttonTitle.textContent;
  buttonTitle.textContent = "Constructing packets";

  try {
    const response = await fetch("/api/generate", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({
        protocol: activeProtocol,
        options: getValues("[data-option]", "option"),
        network: getValues("[data-network]", "network")
      })
    });
    if (!response.ok) {
      const error = await response.json().catch(() => ({detail: "Capture generation failed"}));
      throw new Error(error.detail || "Capture generation failed");
    }

    const blob = await response.blob();
    const disposition = response.headers.get("Content-Disposition") || "";
    const filenameMatch = disposition.match(/filename="?([^";]+)"?/i);
    const filename = filenameMatch ? filenameMatch[1] : `proto2pcap-${activeProtocol}.pcap`;
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);

    const messages = response.headers.get("X-Application-Messages") || "—";
    const bytes = Number(response.headers.get("X-PCAP-Bytes") || blob.size).toLocaleString();
    showToast("Capture generated", `${bytes} bytes · ${messages} application messages · ${filename}`);
  } catch (error) {
    showToast("Unable to generate capture", error.message, true);
  } finally {
    generateButton.disabled = false;
    generateButton.classList.remove("loading");
    buttonTitle.textContent = originalTitle;
  }
}

async function checkHealth() {
  const status = document.querySelector("#serviceStatus");
  try {
    const response = await fetch("/api/health");
    if (!response.ok) throw new Error();
    const data = await response.json();
    status.classList.add("ready");
    status.querySelector("span:last-child").textContent = `${data.protocols} protocols ready`;
  } catch {
    status.querySelector("span:last-child").textContent = "Engine unavailable";
  }
}

protocolTabs.addEventListener("click", event => {
  const tab = event.target.closest("[data-protocol]");
  if (tab) selectProtocol(tab.dataset.protocol);
});
form.addEventListener("input", updateEndpoints);
form.addEventListener("submit", generateCapture);

renderProtocol();
checkHealth();
