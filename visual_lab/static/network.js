const SVG_NS = "http://www.w3.org/2000/svg";
const ROLE_LABELS = {client: "عميل", server: "خادم", management: "إدارة محمية", decoy: "طُعم", attacker: "جهاز اختبار"};

function svgElement(tag, attributes = {}, text = "") {
  const element = document.createElementNS(SVG_NS, tag);
  for (const [name, value] of Object.entries(attributes)) element.setAttribute(name, value);
  if (text) element.textContent = text;
  return element;
}

function positionsFor(topology) {
  const centers = [[300, 240], [755, 240], [530, 465]];
  const offsets = [[[-190, -140], [0, -165], [185, -140]], [[-80, -165], [110, -165], [210, 0]], [[300, 70], [95, 145], [-230, 100]]];
  const positions = new Map();
  topology.switches.forEach((networkSwitch, index) => {
    const [x, y] = centers[index];
    positions.set(networkSwitch.name, {x, y});
    topology.hosts.filter(host => host.switch === networkSwitch.name).forEach((host, hostIndex) => {
      const [dx, dy] = offsets[index][hostIndex];
      positions.set(host.name, {x: x + dx, y: y + dy});
    });
  });
  return positions;
}

export class NetworkView {
  constructor(topology, onSelect, onHop) {
    this.topology = topology;
    this.positions = positionsFor(topology);
    this.onSelect = onSelect;
    this.onHop = onHop;
    this.svg = document.querySelector("#network");
    this.marker = document.querySelector("#packet-marker");
    this.zoomLevel = 1;
    this.center = {x: 530, y: 350};
    this.progress = 0;
    this.playing = false;
    this.points = [];
    this.frame = null;
    this.reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
    this.drawLinks();
    this.drawDevices();
    this.enablePan();
  }

  drawLinks() {
    const layer = document.querySelector("#links");
    layer.replaceChildren();
    this.topology.links.forEach(link => this.drawLink(layer, link.a, link.b, [link.a_port, link.b_port]));
    this.topology.hosts.forEach(host => this.drawLink(layer, host.switch, host.name, [host.port]));
    this.showPorts(false);
  }

  drawLink(layer, source, destination, ports) {
    const a = this.positions.get(source), b = this.positions.get(destination);
    layer.append(svgElement("line", {x1: a.x, y1: a.y, x2: b.x, y2: b.y, class: `link ${ports.length === 2 ? "switch-link" : ""}`}));
    ports.forEach((port, index) => {
      const ratio = index === 0 ? .24 : .76;
      layer.append(svgElement("text", {x: a.x + (b.x - a.x) * ratio + 6, y: a.y + (b.y - a.y) * ratio - 8, class: "port-label"}, `p${port}`));
    });
  }

  drawDevices() {
    const layer = document.querySelector("#nodes");
    layer.replaceChildren();
    const devices = [...this.topology.switches.map(node => ({...node, role: "switch"})), ...this.topology.hosts];
    devices.forEach(device => {
      const point = this.positions.get(device.name);
      const group = svgElement("g", {class: `device ${device.role}`, transform: `translate(${point.x} ${point.y})`, tabindex: "0", role: "button", "aria-label": `${device.name}, ${device.ip || "محول"}`, "data-name": device.name});
      group.append(svgElement("title", {}, `${device.name} ${device.ip || "OpenFlow switch"}: اضغط لفحص الجهاز`));
      group.append(svgElement("rect", {x: -54, y: -36, width: 108, height: 132, class: "hit-target"}));
      group.append(svgElement("rect", {x: -43, y: -34, width: 86, height: 68, rx: 12, class: "selection-ring"}));
      group.append(svgElement("rect", {x: -35, y: -26, width: 70, height: 52, rx: device.role === "switch" ? 7 : 9, class: "shell"}));
      group.append(svgElement("path", {d: this.iconPath(device.role), class: "device-icon"}));
      group.append(svgElement("text", {x: 0, y: 52, class: "node-label", direction: "ltr"}, device.name));
      group.append(svgElement("text", {x: 0, y: 72, class: "ip-label", direction: "ltr"}, device.ip || `DPID ${device.dpid}`));
      if (device.role !== "switch") group.append(svgElement("text", {x: 0, y: 90, class: "role-label", direction: "rtl"}, ROLE_LABELS[device.role]));
      const select = () => this.onSelect(device.name);
      group.addEventListener("click", select);
      group.addEventListener("keydown", event => {
        if (event.key === "Enter" || event.key === " ") { event.preventDefault(); select(); }
      });
      layer.append(group);
    });
  }

  iconPath(role) {
    if (role === "switch") return "M-23-10H23V10H-23Z M-17-3H-11V3H-17Z M-7-3H-1V3H-7Z M3-3H9V3H3Z M13-3H19V3H13Z M-15-17H15";
    if (role === "decoy" || role === "server") return "M-15-17H15V17H-15Z M-15-5H15 M-15 7H15 M-9-11H-5 M-9 1H-5 M-9 13H-5";
    if (role === "management") return "M0-18L17-11V1Q17 13 0 20Q-17 13-17 1V-11Z M-7 0L-1 6L9-7";
    if (role === "attacker") return "M-18-14H18V9H-18Z M-24 17H24 M0-8V0 M0 4V5";
    return "M-20-15H20V9H-20Z M0 9V17 M-12 17H12";
  }

  setThreat(ip) {
    this.topology.hosts.forEach(host => {
      const node = this.svg.querySelector(`[data-name="${host.name}"]`);
      node.classList.toggle("attacker", host.ip === ip);
      node.querySelector(".role-label").textContent = host.ip === ip ? "مصدر التهديد" : ROLE_LABELS[host.role];
    });
  }

  select(name) {
    this.svg.querySelectorAll(".device").forEach(node => {
      const selected = node.getAttribute("data-name") === name;
      node.classList.toggle("selected", selected);
      node.setAttribute("aria-pressed", selected);
    });
  }

  showPorts(visible) {
    this.svg.querySelectorAll(".port-label").forEach(label => label.toggleAttribute("hidden", !visible));
  }

  setPacket(packet) {
    this.pause();
    this.progress = 0;
    const layer = document.querySelector("#route");
    layer.replaceChildren();
    this.points = packet ? packet.path.map(name => this.positions.get(name)) : [];
    this.marker.toggleAttribute("hidden", !packet);
    if (!packet) { this.onHop(0, false); return; }
    const failed = packet.status !== "delivered";
    layer.append(svgElement("polyline", {points: this.points.map(point => `${point.x},${point.y}`).join(" "), class: `route-line ${failed ? "failed" : ""}`}));
    if (failed) {
      const end = this.points.at(-1);
      const stop = svgElement("g", {transform: `translate(${end.x + 46} ${end.y - 28})`});
      stop.append(svgElement("circle", {r: 12, class: "route-stop"}));
      stop.append(svgElement("path", {d: "M-4-4L4 4 M-4 4L4-4", class: "route-stop"}));
      layer.append(stop);
    }
    this.paintProgress();
  }

  paintProgress() {
    if (!this.points.length) return;
    const index = Math.min(Math.floor(this.progress), this.points.length - 1);
    const a = this.points[index], b = this.points[Math.min(index + 1, this.points.length - 1)];
    const fraction = this.progress - index;
    this.marker.setAttribute("transform", `translate(${a.x + (b.x - a.x) * fraction} ${a.y + (b.y - a.y) * fraction})`);
    this.onHop(index, this.playing);
  }

  play() {
    if (!this.points.length) return;
    if (this.reducedMotion.matches) {
      this.progress = this.points.length - 1;
      this.paintProgress();
      return;
    }
    if (this.progress >= this.points.length - 1) this.progress = 0;
    this.playing = true;
    let previous = null;
    const tick = timestamp => {
      if (previous !== null) this.progress = Math.min(this.points.length - 1, this.progress + (timestamp - previous) / 650);
      previous = timestamp;
      if (this.progress >= this.points.length - 1) this.playing = false;
      this.paintProgress();
      this.frame = this.playing ? requestAnimationFrame(tick) : null;
    };
    this.frame = requestAnimationFrame(tick);
  }

  pause() {
    if (this.frame !== null) cancelAnimationFrame(this.frame);
    this.frame = null;
    this.playing = false;
    this.paintProgress();
  }

  step() {
    this.pause();
    this.progress = Math.min(this.points.length - 1, Math.floor(this.progress) + 1);
    this.paintProgress();
  }

  zoom(factor) {
    this.zoomLevel = Math.max(1, Math.min(2.5, this.zoomLevel * factor));
    this.updateViewBox();
  }

  fit() {
    this.zoomLevel = 1;
    this.center = {x: 530, y: 350};
    this.updateViewBox();
  }

  updateViewBox() {
    const width = 1060 / this.zoomLevel, height = 700 / this.zoomLevel;
    this.center.x = Math.max(width / 2, Math.min(1060 - width / 2, this.center.x));
    this.center.y = Math.max(height / 2, Math.min(700 - height / 2, this.center.y));
    this.svg.setAttribute("viewBox", `${this.center.x - width / 2} ${this.center.y - height / 2} ${width} ${height}`);
  }

  enablePan() {
    let drag = null;
    this.svg.addEventListener("pointerdown", event => {
      if (event.target.closest(".device") || this.zoomLevel === 1) return;
      drag = {x: event.clientX, y: event.clientY, center: {...this.center}};
      this.svg.setPointerCapture(event.pointerId);
    });
    this.svg.addEventListener("pointermove", event => {
      if (!drag) return;
      const scale = Math.max(1060 / this.svg.clientWidth, 700 / this.svg.clientHeight) / this.zoomLevel;
      this.center = {x: drag.center.x - (event.clientX - drag.x) * scale, y: drag.center.y - (event.clientY - drag.y) * scale};
      this.updateViewBox();
    });
    this.svg.addEventListener("pointerup", () => { drag = null; });
    this.svg.addEventListener("pointercancel", () => { drag = null; });
  }
}
