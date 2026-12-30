const $ = selector => document.querySelector(selector);
const all = selector => document.querySelectorAll(selector);
const format = value => value.toLocaleString("en-US");
const labels = { allow: "Allowed", block: "Blocked", detect: "Detected", shed: "Shed", error: "Error" };
const svgNS = "http://www.w3.org/2000/svg";
let latest = initial;

function element(tag, text, className) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text != null) el.textContent = text;
  return el;
}

function navigate() {
  const views = Array.from(all("main > section"));
  const current = views.find(view => "#" + view.id === location.hash) || views[0];
  for (const view of views) view.hidden = view !== current;
  for (const link of all("nav a")) {
    if (link.hash === "#" + current.id) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  document.title = current.querySelector("h1").textContent + " · GoWAF";
  window.scrollTo(0, 0);
}
window.addEventListener("hashchange", () => {
  $(".notice")?.remove(); // it was about the page being left
  navigate();
});
navigate();
const account = $("#account");
$(".avatar").textContent = $(".username").textContent.slice(0, 1).toUpperCase();
document.addEventListener("click", event => {
  if (!account.contains(event.target)) account.open = false;
});
document.addEventListener("keydown", event => {
  if (event.key === "Escape") account.open = false;
});
$(".notice button")?.addEventListener("click", () => $(".notice").remove());

const metrics = $("#metrics");
const metricsDialog = element("dialog");
metricsDialog.setAttribute("aria-label", "All metrics");
document.body.append(metricsDialog);
metricsDialog.append(metrics);
$("#more").onclick = () => metricsDialog.showModal();
$("#metrics button").onclick = () => metricsDialog.close();

function paintStrip() {
  const strip = $("#strip");
  const size = $("#window").value;
  const verdicts = (latest.recentVerdicts || []).slice(-size);
  const counts = {allow:0, block:0, detect:0, shed:0, error:0};
  strip.dataset.size = size;
  const bars = verdicts.map((value, i) => {
    counts[value]++;
    const bar = element("i", null, value);
    bar.title = labels[value] + " · " + (i + 1) + " of " + verdicts.length + " (oldest first)";
    return bar;
  });
  if (!bars.length) bars.push(element("span", "Waiting for the first request through the proxy", "empty"));
  strip.replaceChildren(...bars);
  for (const key in counts) $(".legend ." + key + " b").textContent = counts[key];
}
$("#window").onchange = paintStrip;
const zoom = $("#zoom");
const traffic = $("#traffic");
const expand = $("#expand");
function toggleZoom(on) {
  (on ? zoom : $("#overview")).insertBefore(traffic, on ? null : $("#overview .lower"));
  expand.setAttribute("aria-label", on ? "Collapse graph" : "Expand graph");
  expand.querySelector("use").setAttribute("href", on ? "#i-close" : "#i-expand");
}
expand.onclick = () => {
  if (zoom.open) zoom.close();
  else {
    toggleZoom(true);
    zoom.showModal();
  }
};
zoom.onclose = () => { toggleZoom(false); expand.focus({preventScroll:true}); };

const details = $("#details");
$("#details button").onclick = () => details.close();
for (const dialog of all("dialog")) {
  dialog.addEventListener("click", event => {
    if (event.target !== dialog) return;
    const box = dialog.getBoundingClientRect();
    if (event.clientX < box.left || event.clientX > box.right ||
        event.clientY < box.top || event.clientY > box.bottom) dialog.close();
  });
}

function rulesFor(event) {
  if (event.rules?.length) return event.rules;
  return event.ruleId || event.ruleMsg ? [{id:event.ruleId, msg:event.ruleMsg}] : [];
}

function showMatch(event) {
  const fields = {
    "Time (UTC)":event.time.slice(0,19).replace("T"," "),
    "Action":labels[event.action] + " · HTTP " + event.status,
    "Client IP":event.clientIp, "Request":event.method + " " + event.host + event.path,
    "Phase":event.phase, "Backend":event.backend,
    "Latency":format(event.latencyMs) + " ms", "Reference":event.requestId
  };
  const list = $("#details dl");
  list.replaceChildren();
  for (const [key, value] of Object.entries(fields)) {
    if (value) list.append(element("dt", key), element("dd", value));
  }
  const rules = $("#rules");
  rules.replaceChildren();
  for (const rule of rulesFor(event)) {
    const p = element("p");
    p.append(element("code", rule.id), rule.msg || "");
    rules.append(p);
  }
  if (!rules.childElementCount) rules.append(element("p", "No rule details were recorded."));
  details.showModal();
}

// Request fields are untrusted. Only insert them as text.
function matchRow(event, full) {
  const row = element("tr");
  row.dataset.match = event.requestId;
  const cell = text => row.appendChild(element("td", text));
  cell(event.time.slice(11,19));
  const button = element("button", labels[event.action], "action " + event.action);
  button.setAttribute("aria-label", labels[event.action] + " · View match " + event.requestId);
  cell().append(button);
  cell(event.clientIp);
  const req = cell();
  req.title = event.host + event.path;
  req.append(element("span", event.method, event.method === "POST" ? "method post" : "method"), event.path);
  const rules = rulesFor(event);
  const id = cell(rules[0]?.id || "none");
  if (rules.length > 1) id.append(element("span", "+" + (rules.length-1), "extra"));
  if (full) {
    cell(event.status);
    cell(event.requestId);
  }
  const arrow = document.createElementNS(svgNS, "svg");
  const use = document.createElementNS(svgNS, "use");
  use.setAttribute("href", "#i-right");
  arrow.classList.add("icon");
  arrow.setAttribute("aria-hidden", "true");
  arrow.append(use);
  cell().append(arrow);
  row.onclick = () => showMatch(event);
  return row;
}

function paintMatches() {
  const query = $("#search").value.trim().toLowerCase();
  const action = $("#action").value;
  const recent = latest.recent || [];
  const filtered = recent.filter(e => {
    if (action && action !== e.action) return false;
    if (!query) return true;
    return [e.requestId,e.clientIp,e.method,e.host+e.path,e.status,e.ruleId,e.ruleMsg,
      ...rulesFor(e).map(r => r.id + " " + r.msg)].join(" ").toLowerCase().includes(query);
  });
  for (const [table, events] of [[$("#recent"),recent.slice(0,6)],[$("#log"),filtered]]) {
    const focused = table.querySelector("tr:focus-within");
    const rows = events.map(event => matchRow(event, table.id === "log"));
    if (!rows.length) {
      const empty = element("tr");
      const td = element("td", recent.length ? "No matches for these filters" : "No blocked or detected requests yet", "empty");
      td.colSpan = table.id === "log" ? 8 : 6;
      empty.append(td);
      rows.push(empty);
    }
    table.replaceChildren(...rows);
    if (focused) {
      const replacement = rows.find(row => row.dataset.match === focused.dataset.match) || rows[0];
      replacement.querySelector("button")?.focus({preventScroll:true});
    }
  }
}
$("#search").oninput = $("#action").onchange = paintMatches;
$("#view-all").onclick = () => {
  $("#search").value = $("#action").value = "";
  paintMatches();
};

function paintBreakers() {
  if (!breakersEnabled) return;
  const breakers = latest.breakers || {};
  for (const parent of all(".backends")) {
    const children = Object.keys(breakers).sort().map(key => {
      const state = breakers[key];
      const row = element("div");
      const tone = state === "closed" ? "allow" : state === "open" ? "block" : "detect";
      row.append(element("code",key), element("span",state,tone));
      return row;
    });
    if (!children.length) children.push(element("p", "Waiting for backend traffic"));
    parent.replaceChildren(...children);
  }
}

// The mini charts track changes between successful polls in this tab.
// Start with a blank chart until enough real samples have arrived.
const historyByKey = new Map();
function sparkline(key, delta) {
  const samples = historyByKey.get(key) || [];
  historyByKey.set(key, samples);
  samples.push(delta);
  if (samples.length > 36) samples.shift();
  if (samples.length < 2) return;
  const card = $('.metric [data-value="' + key + '"]').parentElement;
  const max = Math.max(1, ...samples);
  const points = samples.map((v,i) => [i * 100 / (samples.length-1), 35-v*31/max]);
  const path = points.map(([x,y],i) => (i ? "L" : "M") + x + " " + y).join(" ");
  function svg(tag, attrs) {
    const el = document.createElementNS(svgNS, tag);
    for (const [name,value] of Object.entries(attrs)) el.setAttribute(name,value);
    return el;
  }
  const chart = svg("svg",{class:"spark",viewBox:"0 0 100 40",preserveAspectRatio:"none","aria-hidden":"true"});
  const shade = svg("linearGradient",{id:"shade-"+key,x1:0,x2:0,y1:0,y2:1});
  shade.append(svg("stop",{offset:0,"stop-color":"currentColor","stop-opacity":.25}),
    svg("stop",{offset:1,"stop-color":"currentColor","stop-opacity":0}));
  chart.append(shade,svg("path",{d:path+"L100 40H0Z",fill:"url(#shade-"+key+")"}),
    svg("path",{d:path,fill:"none",stroke:"currentColor","stroke-width":1.7,"stroke-linejoin":"round","vector-effect":"non-scaling-stroke"}));
  card.querySelector(".spark")?.remove();
  card.append(chart);
  card.title = "Change per refresh · last " + samples.length + " samples";
}

function paint(stats) {
  if (stats.mode !== initial.mode || stats.bridge !== initial.bridge) {
    location.reload();
    return;
  }
  const previous = latest;
  latest = stats;
  const seconds = stats.uptimeSeconds;
  const min = Math.floor(seconds/60);
  $("#uptime").textContent = min < 1 ? seconds+"s" :
    (min >= 1440 ? Math.floor(min/1440)+"d " : "") +
    (min >= 60 ? Math.floor(min/60)%24+"h " : "") + min%60+"m";
  for (const field of all("[data-value]")) field.textContent = format(stats[field.dataset.value]);
  for (const bar of all("[data-gauge]")) {
    bar.max = bar.dataset.gauge === "queued" ? stats.queueCap || 1 : stats.limit;
    bar.value = stats[bar.dataset.gauge];
  }
  if (interrupted || seconds < previous.uptimeSeconds) {
    interrupted = false;
    historyByKey.clear();
    for (const card of all(".metric")) {
      card.querySelector(".spark")?.remove();
      card.removeAttribute("title");
    }
  } else if (stats !== previous) {
    for (const field of all(".metric strong")) {
      const key = field.dataset.value;
      if (stats[key] < previous[key]) historyByKey.delete(key);
      else sparkline(key, stats[key]-previous[key]);
    }
  }
  if (stats === previous || JSON.stringify(previous.recentVerdicts) !== JSON.stringify(stats.recentVerdicts)) paintStrip();
  if (stats === previous || JSON.stringify(previous.recent) !== JSON.stringify(stats.recent)) paintMatches();
  if (stats === previous || JSON.stringify(previous.breakers) !== JSON.stringify(stats.breakers)) paintBreakers();
}

document.addEventListener("submit", event => {
  let question = event.target.dataset.confirm;
  const mode = event.target.elements.namedItem("mode")?.value;
  if (mode === "off") question = "Turn off global firewall inspection?";
  if (mode === "detect" && initial.mode === "block") question = "Allow globally matched traffic and log it instead of blocking?";
  if (question && !confirm(question)) event.preventDefault();
});
const response = $("input[name=inspectResponse]");
const body = $("input[name=inspectResponseBody]");
body.onchange = () => { if (body.checked) response.checked = true; };
response.onchange = () => { if (!response.checked) body.checked = false; };

const live = $("#live");
let interrupted = false;
let timer;
let pending;
function statusLabel(text, hint) {
  if (text === "Offline" || text === "Paused") interrupted = true;
  live.querySelector("span").textContent = text;
  live.title = hint;
  live.setAttribute("aria-label",hint);
  live.classList.toggle("stopped",text !== "Live");
}
async function refresh() {
  const request = new AbortController();
  pending = request;
  const timeout = setTimeout(() => request.abort(), 8000);
  try {
    const result = await fetch("/api/stats", {signal:request.signal,credentials:"same-origin"});
    if (!result.ok) throw new Error("Update failed");
    const stats = await result.json();
    if (pending !== request) return;
    paint(stats);
    statusLabel("Live","Pause live updates");
  } catch {
    if (pending === request) statusLabel("Offline","Retry now · showing last successful update");
  } finally {
    clearTimeout(timeout);
    if (pending === request) {
      pending = null;
      timer = setTimeout(refresh, 2000);
    }
  }
}
live.onclick = () => {
  clearTimeout(timer);
  pending?.abort();
  pending = null;
  const paused = !live.classList.contains("stopped");
  if (paused) statusLabel("Paused","Resume live updates");
  else {
    statusLabel("Updating","Pause live updates");
    refresh();
  }
};
paint(initial);
document.body.classList.add("ready");
timer = setTimeout(refresh, 2000);
