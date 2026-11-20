import {NetworkView} from "/network.js";

const $ = selector => document.querySelector(selector);
let snapshot = null, topology = null, view = null, selected = null;
let request = null, timer = null, generation = 0;
const BACKENDS = {"ryu-legacy-lab": "Ryu القديم · مختبر فقط", "odl-sr1-candidate": "OpenDaylight SR1 المعدّل · مرشح تجريبي"};
const STRATEGIES = {decoy_redirect: "تحويل إلى طُعم", ip_mutation: "عنوان افتراضي", path_reroute: "تغيير المسار"};

function clearSnapshot(message) {
  snapshot = null;
  $("#live-data").hidden = true;
  $("#live-export").disabled = true;
  $("#live-rules").replaceChildren();
  $("#live-status").textContent = message;
  $("#live-stamp").textContent = "لا توجد لقطة حالية معروضة.";
}

function render() {
  if (!snapshot) return;
  const device = [...topology.switches, ...topology.hosts].find(node => node.name === selected);
  const networkSwitch = device?.switch || device?.name;
  $("#live-node").textContent = device ? `${device.name}${device.ip ? " · " + device.ip : ""}` : "كل المحولات";
  $("#live-summary").textContent = `${snapshot.active_proposals.length} دفاع / ${snapshot.active_rule_count} قاعدة دفاع نشطة في الشبكة`;
  $("#live-backend").textContent = `نوع الاتصال المحدد في إعداد الخادم: ${BACKENDS[snapshot.backend]}`;
  const rows = [];
  for (const proposal of snapshot.active_proposals) {
    for (const rule of proposal.rules) {
      if (networkSwitch && rule.switch_id !== networkSwitch) continue;
      const row = document.createElement("tr");
      for (const text of [rule.switch_id, STRATEGIES[proposal.strategy], JSON.stringify(rule.match_fields), rule.actions.join("; ") || "DROP", proposal.receipt_id]) {
        const cell = document.createElement("td");
        cell.textContent = text;
        row.append(cell);
      }
      rows.push(row);
    }
  }
  $("#live-rules").replaceChildren(...rows);
  $("#live-empty").textContent = rows.length ? "" : "لا توجد قواعد دفاع نشطة ضمن الاختيار؛ هذا لا يعني أن جداول التوجيه فارغة.";
  if (view && selected) view.select(selected);
}

async function refresh() {
  clearTimeout(timer);
  request?.abort();
  const current = ++generation;
  if (document.hidden) { clearSnapshot("التحديث متوقف أثناء إخفاء الصفحة."); return; }
  request = new AbortController();
  const controller = request;
  const timeout = setTimeout(() => controller.abort(), 7000);
  $("#live-status").textContent = snapshot ? "جارٍ التحديث؛ المعروض لقطة سابقة بوقت الجلب أدناه." : "جارٍ جلب لقطة جديدة والتحقق منها…";
  $("#live-export").disabled = true;
  $("#live-refresh").disabled = true;
  try {
    if (!topology) {
      const model = await fetch("/api/topology", {signal: controller.signal});
      if (!model.ok) throw new Error();
      topology = (await model.json()).topology;
      view = new NetworkView(topology, name => { selected = name; render(); }, () => {});
      view.showPorts(true);
    }
    const response = await fetch("/api/live", {signal: controller.signal, cache: "no-store"});
    const observed = await response.json();
    if (current !== generation) return;
    if (!response.ok || observed.mode !== "observed") {
      clearSnapshot(observed.reason === "not_configured" ? "الاتصال الحي غير مُجهّز. المحاكاة التعليمية متاحة بشكل مستقل." : "تعذّر التحقق من حالة المتحكم. لا تُعرض بيانات قديمة كحالة حية.");
      return;
    }
    snapshot = observed;
    $("#live-data").hidden = false;
    $("#live-export").disabled = false;
    $("#live-status").textContent = "لقطة مؤكدة من المتحكم — وليست قياسًا للحزم";
    $("#live-stamp").textContent = `وقت الجلب: ${new Date(snapshot.observed_at).toLocaleTimeString("ar-JO")} · إصدار الحالة ${snapshot.state_version}`;
    render();
  } catch {
    if (current === generation) clearSnapshot("الاتصال غير متاح أو انتهت مهلته. لا توجد لقطة حالية معروضة.");
  } finally {
    clearTimeout(timeout);
    if (current === generation) {
      $("#live-refresh").disabled = false;
      if (!document.hidden) timer = setTimeout(refresh, 5000);
    }
  }
}

$("#live-refresh").addEventListener("click", refresh);
$("#live-all").addEventListener("click", () => { selected = null; view?.select(""); render(); });
$("#live-export").addEventListener("click", () => {
  if (!snapshot) return;
  const documentSnapshot = {kind: "controller-observation", schema_version: 1, topology_source: "DEFAULT_MODEL (reference, not discovered)", snapshot};
  const url = URL.createObjectURL(new Blob([JSON.stringify(documentSnapshot, null, 2)], {type: "application/json"}));
  const link = document.createElement("a");
  link.href = url;
  link.download = "autosdn-controller-snapshot.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
document.addEventListener("visibilitychange", refresh);
refresh();
