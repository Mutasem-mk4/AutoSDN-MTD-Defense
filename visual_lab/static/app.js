import {NetworkView} from "/network.js";

const $ = selector => document.querySelector(selector);
const EXPLANATIONS = {
  decoy_redirect: "تصل حركة المصدر المحدد إلى decoy1 بدل الخادم، ويُعاد كتابة عنوان الرد ليبدو صادرًا من الهدف الأصلي. بقية المستخدمين يصلون إلى الخادم الحقيقي.",
  ip_mutation: "يُحجب العنوان القديم عن المصدر المحدد ويُنشأ له VIP مؤقت. يبقى IP الخادم الحقيقي ثابتًا ويستمر المستخدمون الشرعيون باستخدامه.",
  path_reroute: "تمر حركة المصدر المحدد عبر المحول الثالث بدل الوصلة المباشرة. يبقى الهدف قابلًا للوصول؛ تغيير المسار وحده لا يمنع الهجوم.",
};
const STATES = {baseline: "خط الأساس", active: "الدفاع نشط في النموذج", rolled_back: "تم التراجع", expired: "انتهت مدة الدفاع", rejected: "المقترح مرفوض"};
const VERDICTS = {approved: "مقبول", hard_reject: "رفض حاسم", soft_reject: "يحتاج تعديلًا"};
const POLICIES = {flow_validation: "صلاحية القواعد", protected_resources: "حماية الإدارة", forwarding_loops: "عدم وجود حلقات", blast_radius: "حدّ التأثير", legitimate_forwarding: "حفظ الاتصالات الشرعية"};
const ROLES = {client: "عميل", server: "خادم", decoy: "طُعم", management: "إدارة محمية", attacker: "جهاز اختبار"};
const lab = {topology: null, report: null, view: null, phase: "baseline", elapsed: 0, before: false, reverse: false, selectedNode: "s3", requestNumber: 0, abort: null, busy: false};

function element(tag, text = "", className = "") {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}

function setOptions(select, entries, selected) {
  select.replaceChildren(...entries.map(([value, label]) => {
    const option = element("option", label);
    option.value = value;
    return option;
  }));
  if (entries.some(([value]) => value === selected)) select.value = selected;
}

function hostOptions() {
  return lab.topology.topology.hosts.map(host => [host.ip, `${host.name} · ${host.ip}`]);
}

function requestSettings() {
  return {
    strategy_type: $("#strategy").value, attacker_ip: $("#attacker").value,
    target_ip: $("#target").value, ttl_sec: Number($("#ttl").value),
    seed: Number($("#seed").value), elapsed_sec: lab.elapsed, phase: lab.phase,
    probe_src_ip: $("#probe-source").value, probe_dst_ip: $("#probe-target").value,
  };
}

function updateButtons() {
  const ready = Boolean(lab.report) && !lab.busy;
  const active = ready && lab.report.lifecycle.state === "active";
  $("#apply").disabled = lab.busy || !lab.topology || !$("#seed").validity.valid || (lab.report && lab.report.verification.status !== "approved");
  ["#rollback", "#expire", "#advance"].forEach(id => { $(id).disabled = !active; });
  ["#send", "#export", "#play", "#step"].forEach(id => { $(id).disabled = !ready; });
  ["#view-before", "#view-after", "#probe-legitimate"].forEach(id => { $(id).disabled = !ready; });
  ["#probe-attacker", "#node-source", "#node-target"].forEach(id => { $(id).disabled = !lab.view || lab.busy; });
  $("#probe-vip").disabled = !ready || !lab.report.proposal.arp_entries.length;
  $("#reverse").disabled = !ready || !selectedExchange().reverse;
  $("#apply").textContent = lab.busy ? "جارٍ حساب التجربة…" : active ? "إعادة تطبيق الدفاع" : "تطبيق الدفاع في المحاكاة";
}

function showError(message) {
  const banner = $("#error");
  banner.textContent = message;
  banner.hidden = !message;
}

async function refreshExperiment() {
  const requestNumber = ++lab.requestNumber;
  lab.abort?.abort();
  if (!$("#seed").reportValidity()) {
    lab.busy = false;
    lab.report = null;
    clearExperiment();
    showError("أدخل بذرة صحيحة بين 0 و2147483647 لإعادة حساب التجربة.");
    updateButtons();
    return false;
  }
  lab.abort = new AbortController();
  lab.busy = true;
  lab.view.pause();
  updateButtons();
  showError("");
  try {
    const response = await fetch("/api/experiment", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(requestSettings()), signal: lab.abort.signal});
    const report = await response.json();
    if (!response.ok) {
      const details = report.details?.map(issue => `${issue.field}: ${issue.message}`).join("\n");
      throw new Error(`${report.error}${details ? `\n${details}` : ""}`);
    }
    if (requestNumber !== lab.requestNumber) return false;
    lab.report = report;
    renderExperiment();
    return true;
  } catch (failure) {
    if (failure.name === "AbortError" || requestNumber !== lab.requestNumber) return false;
    lab.report = null;
    clearExperiment();
    showError(`تعذّر حساب التجربة. عدّل الإعدادات وأعد المحاولة.\n${failure.message}`);
    return false;
  } finally {
    if (requestNumber === lab.requestNumber) {
      lab.busy = false;
      updateButtons();
    }
  }
}

function renderExperiment() {
  renderLifecycle();
  renderVerification();
  renderPipeline();
  updateProbeTargets();
  lab.view.setThreat(lab.report.request.attacker_ip);
  renderTechnical();
  renderInspector();
  renderPacket();
}

function renderLifecycle() {
  const {lifecycle} = lab.report;
  $("#state-label").textContent = STATES[lifecycle.state];
  $(".canvas-state").classList.toggle("active", lifecycle.state === "active");
  $("#clock").textContent = `${lifecycle.elapsed_sec}s`;
  $("#ttl-status").textContent = lifecycle.state === "active" ? `متبقٍ ${lifecycle.remaining_sec} ثانية محاكاة. لا يتقدم الوقت تلقائيًا.` : "يتقدّم الوقت بأزرار المحاكاة فقط.";
}

function renderVerification() {
  const {verification, legitimate_audit: audit} = lab.report;
  $("#verdict").textContent = VERDICTS[verification.status] || verification.status;
  $("#verdict").className = `verdict ${verification.status}`;
  $("#policy-checks").replaceChildren(...verification.policy_checks.map(check => {
    const row = element("li", "", check.passed ? "" : "failed");
    row.append(element("span", check.passed ? "✓" : "✕", "check-mark"), element("span", POLICIES[check.policy_name] || check.policy_name));
    if (check.reason) row.title = check.reason;
    return row;
  }));
  $("#verification-reason").textContent = verification.status === "approved" ? "قبول ضمن نموذج التوجيه والسياسات الحالية." : verification.overall_reason;
  $("#legit-count").textContent = `${audit.unchanged}/${audit.checked}`;
  $("#blast-count").textContent = verification.blast_radius;
}

function renderPipeline() {
  const {proposal, verification, lifecycle} = lab.report;
  $("#pipeline-rules").textContent = `${proposal.proposed_changes.length} قواعد من المترجم`;
  $("#pipeline-qva").textContent = VERDICTS[verification.status] || verification.status;
  $("#pipeline-state").textContent = STATES[lifecycle.state];
}

function updateProbeTargets() {
  const selected = $("#probe-target").value;
  const entries = [...hostOptions(), ...lab.report.proposal.arp_entries.map(entry => [entry.ip, `VIP · ${entry.ip}`])];
  setOptions($("#probe-target"), entries, selected);
}

function selectedExchange() {
  const comparison = lab.report.packets.selected;
  return lab.before ? comparison.before : comparison.after;
}

function currentPacket() {
  const exchange = selectedExchange();
  return lab.reverse ? exchange.reverse : exchange.forward;
}

function packetDescription(packet) {
  if (packet.status === "arp_unresolved") return "لا يوجد رد ARP لهذا المصدر؛ لم تغادر الحزمة الجهاز.";
  if (packet.status === "dropped") return `أُسقطت الحزمة عند ${packet.path.at(-1)}.`;
  if (packet.status === "loop") return "اكتُشفت حلقة توجيه.";
  const destination = lab.topology.topology.hosts.find(host => host.name === packet.delivered_to);
  return destination.role === "decoy" ? `وصلت إلى الطُعم ${destination.name}.` : `وصلت إلى ${packet.delivered_to}.`;
}

function renderPacket() {
  if (!selectedExchange().reverse) lab.reverse = false;
  const packet = currentPacket();
  $("#view-before").setAttribute("aria-pressed", lab.before);
  $("#view-after").setAttribute("aria-pressed", !lab.before);
  $("#reverse").setAttribute("aria-pressed", lab.reverse);
  $("#reverse").textContent = lab.reverse ? "عرض الإرسال" : "عرض الرد";
  $("#reverse").disabled = !selectedExchange().reverse;
  $("#packet-outcome").textContent = packetDescription(packet);
  $("#packet-outcome").className = packet.status === "delivered" ? "delivered" : "failed";
  $("#headers-before").textContent = `${packet.src_ip} → ${packet.dst_ip}`;
  $("#headers-after").textContent = packet.final_src ? `${packet.final_src} → ${packet.final_dst}` : "لم تصل";
  $("#hop-log").replaceChildren(...packet.path.map(name => {
    const row = element("li");
    row.append(element("span", name, "hop-name"));
    return row;
  }));
  lab.view.setPacket(packet);
}

function updateHop(index, playing) {
  const hops = [...$("#hop-log").children];
  hops.forEach((hop, hopIndex) => {
    hop.classList.toggle("current", hopIndex === index);
    if (hopIndex === index) hop.setAttribute("aria-current", "step");
    else hop.removeAttribute("aria-current");
  });
  $("#step-label").textContent = hops.length ? `${index + 1} / ${hops.length}` : "";
  $("#play").textContent = playing ? "Ⅱ" : "▶";
  $("#play").setAttribute("aria-label", playing ? "إيقاف حركة الحزمة مؤقتًا" : "تشغيل حركة الحزمة");
}

function renderTechnical() {
  const {proposal, lifecycle} = lab.report;
  $("#intent-json").textContent = JSON.stringify(lab.report.intent, null, 2);
  $("#rollback-json").textContent = JSON.stringify(proposal.rollback_plan, null, 2);
  $("#rules-title").textContent = lifecycle.state === "active" ? "قواعد نشطة داخل النموذج" : "قواعد المقترح (غير نشطة)";
  $("#rules-body").replaceChildren(...proposal.proposed_changes.map(rule => {
    const row = element("tr");
    row.append(element("td", rule.switch_id), element("td", rule.priority), element("td", Object.entries(rule.match_fields).map(([key, value]) => `${key}=${value}`).join("\n")), element("td", rule.actions.join("\n") || "DROP"));
    return row;
  }));
  $("#vip-details").textContent = proposal.arp_entries.length ? proposal.arp_entries.map(entry => `${entry.ip}\nProxy ARP فقط للمصدر ${entry.only_for_requester}.\n${lifecycle.state === "active" ? "العنوان نشط في النموذج." : "العنوان غير نشط الآن."}`).join("\n\n") : "لا تُنشئ هذه الاستراتيجية عنوانًا افتراضيًا.";
}

function renderInspector() {
  const topology = lab.topology.topology;
  const host = topology.hosts.find(node => node.name === lab.selectedNode);
  const networkSwitch = topology.switches.find(node => node.name === lab.selectedNode);
  const details = host ? [["الدور", ROLES[host.role]], ["IP", host.ip], ["MAC", host.mac], ["المحول", host.switch], ["المنفذ", host.port]] : [["النوع", "OpenFlow switch"], ["DPID", networkSwitch.dpid], ["الأجهزة المتصلة", topology.hosts.filter(node => node.switch === networkSwitch.name).length]];
  $("#node-name").textContent = lab.selectedNode;
  $("#node-details").replaceChildren(...details.map(([name, value]) => {
    const row = element("div");
    row.append(element("dt", name), element("dd", value));
    return row;
  }));
  $("#node-probe-actions").hidden = !host;
  const count = lab.report ? lab.report.proposal.proposed_changes.filter(rule => rule.switch_id === lab.selectedNode).length : 0;
  $("#switch-rules-note").textContent = host ? "يمكنك اختياره مصدرًا أو وجهةً لحزمة التجربة." : `${lab.report?.lifecycle.state === "active" ? count : 0} قواعد دفاع نشطة في النموذج؛ ${count} في المقترح. مسارات خط الأساس ضمنية من النموذج.`;
  lab.view.select(lab.selectedNode);
}

function clearExperiment() {
  lab.view.setThreat($("#attacker").value);
  lab.view.setPacket(null);
  $("#state-label").textContent = "تعذّر بناء المقترح";
  $(".canvas-state").classList.remove("active");
  $("#verdict").textContent = "تعذّر الحساب";
  $("#verdict").className = "verdict hard_reject";
  $("#policy-checks").replaceChildren();
  $("#hop-log").replaceChildren();
  $("#step-label").textContent = "";
  $("#clock").textContent = `${lab.elapsed}s`;
  $("#ttl-status").textContent = "لم تُفعّل قواعد في هذه التجربة.";
  $("#packet-outcome").textContent = "عدّل إعدادات التجربة لإعادة حساب المسار.";
  ["#legit-count", "#blast-count", "#headers-before", "#headers-after", "#pipeline-rules", "#pipeline-qva", "#pipeline-state"].forEach(id => { $(id).textContent = "—"; });
  ["#intent-json", "#rollback-json", "#verification-reason", "#vip-details"].forEach(id => { $(id).textContent = ""; });
  $("#rules-body").replaceChildren();
  $("#rules-title").textContent = "لا يوجد مقترح صالح";
  renderInspector();
}

function scenarioChanged() {
  lab.phase = "baseline";
  lab.elapsed = 0;
  lab.reverse = false;
  lab.before = false;
  $("#strategy-description").textContent = EXPLANATIONS[$("#strategy").value];
  $("#probe-source").value = $("#attacker").value;
  setOptions($("#probe-target"), hostOptions(), $("#target").value);
  return refreshExperiment();
}

function setProbe(source, destination) {
  $("#probe-source").value = source;
  $("#probe-target").value = destination;
  lab.reverse = false;
  return refreshExperiment();
}

function resetExperiment() {
  if (!lab.topology) { boot(); return; }
  $("#attacker").value = "10.0.3.99";
  $("#target").value = "10.0.2.1";
  $("#strategy").value = "decoy_redirect";
  $("#ttl").value = "120";
  $("#seed").value = "7";
  lab.view.fit();
  scenarioChanged();
}

function exportReport() {
  const report = {schema_version: 1, title: "AutoSDN-MTD visual model experiment", topology: lab.topology, experiment: lab.report};
  const url = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], {type: "application/json"}));
  const link = element("a");
  link.href = url;
  link.download = `autosdn-model-${lab.report.proposal.proposal_id}.json`;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function bindEvents() {
  ["#attacker", "#target", "#strategy", "#ttl", "#seed"].forEach(id => { $(id).addEventListener("change", scenarioChanged); });
  ["#probe-source", "#probe-target"].forEach(id => { $(id).addEventListener("change", () => { lab.reverse = false; refreshExperiment(); }); });
  $("#apply").addEventListener("click", () => { lab.phase = "active"; lab.elapsed = 0; lab.before = false; lab.reverse = false; refreshExperiment(); });
  $("#rollback").addEventListener("click", () => { lab.phase = "rollback"; refreshExperiment(); });
  $("#expire").addEventListener("click", () => { lab.elapsed = Number($("#ttl").value); refreshExperiment(); });
  $("#advance").addEventListener("click", () => { lab.elapsed += 30; refreshExperiment(); });
  $("#send").addEventListener("click", async () => { if (await refreshExperiment()) lab.view.play(); });
  $("#play").addEventListener("click", () => { if (lab.view.playing) lab.view.pause(); else lab.view.play(); });
  $("#step").addEventListener("click", () => lab.view.step());
  $("#reverse").addEventListener("click", () => { lab.reverse = !lab.reverse; renderPacket(); });
  $("#view-before").addEventListener("click", () => { lab.before = true; renderPacket(); });
  $("#view-after").addEventListener("click", () => { lab.before = false; renderPacket(); });
  $("#probe-attacker").addEventListener("click", () => setProbe($("#attacker").value, $("#target").value));
  $("#probe-legitimate").addEventListener("click", () => setProbe(lab.report.packets.legitimate.after.forward.src_ip, $("#target").value));
  $("#probe-vip").addEventListener("click", () => setProbe($("#attacker").value, lab.report.proposal.arp_entries[0].ip));
  $("#node-source").addEventListener("click", () => setProbe(lab.topology.topology.hosts.find(host => host.name === lab.selectedNode).ip, $("#probe-target").value));
  $("#node-target").addEventListener("click", () => setProbe($("#probe-source").value, lab.topology.topology.hosts.find(host => host.name === lab.selectedNode).ip));
  $("#ports").addEventListener("change", event => lab.view.showPorts(event.target.checked));
  $("#zoom-in").addEventListener("click", () => lab.view.zoom(1.25));
  $("#zoom-out").addEventListener("click", () => lab.view.zoom(.8));
  $("#zoom-reset").addEventListener("click", () => lab.view.fit());
  $("#reset").addEventListener("click", resetExperiment);
  $("#seed").addEventListener("input", updateButtons);
  $("#export").addEventListener("click", exportReport);
}

async function boot() {
  document.querySelectorAll("button:not(#reset), input, select").forEach(control => { control.disabled = true; });
  try {
    const response = await fetch("/api/topology");
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    lab.topology = await response.json();
    const topology = lab.topology.topology;
    ["#attacker", "#target", "#probe-source", "#probe-target"].forEach(id => setOptions($(id), hostOptions(), id.includes("source") || id === "#attacker" ? "10.0.3.99" : "10.0.2.1"));
    $("#network-summary").textContent = `${topology.switches.length} محولات / ${topology.hosts.length} أجهزة / ${lab.topology.network}`;
    lab.view = new NetworkView(topology, name => { lab.selectedNode = name; renderInspector(); }, updateHop);
    document.querySelectorAll("input, select, .canvas-tools button").forEach(control => { control.disabled = false; });
    await scenarioChanged();
  } catch (failure) {
    showError(`تعذّر الاتصال بالمختبر المحلي. تأكد من تشغيل الخادم ثم اضغط «تجربة جديدة».\n${failure.message}`);
  }
}

bindEvents();
boot();
