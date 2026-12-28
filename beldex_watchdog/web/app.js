// Beldex Watchdog status page.
//
// Everything shown comes from /api/status on this machine. Values are written
// with textContent only (never innerHTML), and class names come from the fixed
// tables below, so text from the daemon can never become markup or script.
(function () {
  "use strict";

  var SVG_NS = "http://www.w3.org/2000/svg";
  var EVENTS_SHOWN = 25;

  var STATES = {
    healthy: { label: "Healthy", tone: "good", icon: "ok", phrase: "is healthy" },
    starting: { label: "Starting", tone: "info", icon: "info", phrase: "is starting" },
    degraded: { label: "Needs attention", tone: "warning", icon: "warn", phrase: "needs attention" },
    unresponsive: { label: "Not answering", tone: "serious", icon: "warn", phrase: "is not answering" },
    critical: { label: "Critical", tone: "critical", icon: "crit", phrase: "has a critical problem" },
    wedged: { label: "Hung", tone: "critical", icon: "crit", phrase: "is not responding (hung)" },
    down: { label: "Stopped", tone: "critical", icon: "crit", phrase: "is not running" },
    restarting: { label: "Restarting", tone: "info", icon: "info", phrase: "is being restarted" },
    unknown: { label: "Waiting for first check", tone: "neutral", icon: "unknown", phrase: "has not been checked yet" }
  };
  var PAUSED = { label: "Paused", tone: "neutral", icon: "pause" };
  var CHECKS = {
    ok: { tone: "good", icon: "ok", word: "OK" },
    warn: { tone: "warning", icon: "warn", word: "Warning" },
    crit: { tone: "critical", icon: "crit", word: "Critical" },
    unknown: { tone: "neutral", icon: "unknown", word: "No data" }
  };
  var LEVELS = {
    ok: { tone: "good", icon: "ok", word: "Resolved" },
    info: { tone: "info", icon: "info", word: "Info" },
    warn: { tone: "warning", icon: "warn", word: "Warning" },
    crit: { tone: "critical", icon: "crit", word: "Critical" }
  };
  var PROBES = {
    ok: { cls: "s-ok", height: 0.4, word: "Answered" },
    error: { cls: "s-error", height: 0.7, word: "Answered with an error" },
    timeout: { cls: "s-fail", height: 1, word: "No answer (timed out)" },
    refused: { cls: "s-fail", height: 1, word: "No answer (connection refused)" }
  };
  var TONES = ["tone-good", "tone-warning", "tone-serious", "tone-critical", "tone-info", "tone-neutral"];

  // ------------------------------------------------------------------ helpers

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) { node.className = className; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }

  function svgEl(tag, attrs) {
    var node = document.createElementNS(SVG_NS, tag);
    Object.keys(attrs || {}).forEach(function (key) { node.setAttribute(key, attrs[key]); });
    return node;
  }

  function setTone(node, tone) {
    TONES.forEach(function (name) { node.classList.remove(name); });
    node.classList.add("tone-" + tone);
  }

  function makeIcon(name, tone) {
    var svg = svgEl("svg", { "class": "icon", "aria-hidden": "true", focusable: "false" });
    svg.appendChild(svgEl("use", { href: "#i-" + name }));
    setTone(svg, tone);
    return svg;
  }

  function setIcon(svg, name, tone) {
    svg.firstChild.setAttribute("href", "#i-" + name);
    setTone(svg, tone);
  }

  function setText(node, text) {
    if (node.textContent !== text) { node.textContent = text; }
  }

  function isNum(value) { return typeof value === "number" && isFinite(value); }
  function text(value, max) { return typeof value === "string" ? value.slice(0, max || 400) : ""; }
  function obj(value) { return value && typeof value === "object" && !Array.isArray(value) ? value : {}; }
  function list(value) { return Array.isArray(value) ? value : []; }

  var intFormat = new Intl.NumberFormat("en-US", { maximumFractionDigits: 0 });
  function fmtInt(value) { return isNum(value) ? intFormat.format(value) : "—"; }

  function fmtDuration(seconds) {
    if (!isNum(seconds)) { return "—"; }
    var total = Math.max(0, Math.floor(seconds));
    if (total < 60) { return total + "s"; }
    var minutes = Math.floor(total / 60);
    var secs = total % 60;
    if (minutes < 60) { return secs ? minutes + "m " + secs + "s" : minutes + "m"; }
    var hours = Math.floor(minutes / 60);
    minutes = minutes % 60;
    if (hours < 24) { return minutes ? hours + "h " + minutes + "m" : hours + "h"; }
    var days = Math.floor(hours / 24);
    hours = hours % 24;
    return hours ? days + "d " + hours + "h" : days + "d";
  }

  function fmtBytes(count) {
    if (!isNum(count)) { return "—"; }
    var units = ["B", "KiB", "MiB", "GiB", "TiB"];
    var value = Math.max(0, count);
    var index = 0;
    while (value >= 1024 && index < units.length - 1) { value /= 1024; index += 1; }
    return (index === 0 ? String(Math.round(value)) : value.toFixed(1)) + " " + units[index];
  }

  function pad(value) { return value < 10 ? "0" + value : String(value); }

  function fmtClock(ts) {
    if (!isNum(ts) || ts <= 0) { return "—"; }
    var date = new Date(ts * 1000);
    var clock = pad(date.getHours()) + ":" + pad(date.getMinutes()) + ":" + pad(date.getSeconds());
    var today = new Date();
    if (date.toDateString() === today.toDateString()) { return clock; }
    return date.getFullYear() + "-" + pad(date.getMonth() + 1) + "-" + pad(date.getDate()) + " " + clock;
  }

  function fmtUtc(ts) {
    return isNum(ts) && ts > 0 ? new Date(ts * 1000).toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC") : "";
  }

  // The node's clock is the reference, so "3s ago" is right even if this
  // browser's clock is off (for example when viewing through an SSH tunnel).
  var clockOffset = 0;
  function serverNow() { return Date.now() / 1000 - clockOffset; }

  function setAgo(node, ts, prefix, suffix) {
    if (isNum(ts) && ts > 0) {
      node.dataset.ago = String(ts);
      node.dataset.prefix = prefix || "";
      node.dataset.suffix = suffix === undefined ? " ago" : suffix;
      node.title = fmtUtc(ts);
      refreshAgo(node);
    } else {
      delete node.dataset.ago;
      node.removeAttribute("title");
    }
  }

  function refreshAgo(node) {
    var ts = Number(node.dataset.ago);
    setText(node, node.dataset.prefix + fmtDuration(serverNow() - ts) + node.dataset.suffix);
  }

  // ------------------------------------------------------------------ tooltip

  var tooltip = document.getElementById("tooltip");

  function showTooltip(strong, lines, x, y) {
    tooltip.textContent = "";
    tooltip.appendChild(el("strong", "", strong));
    lines.forEach(function (line) { tooltip.appendChild(el("span", "", line)); });
    tooltip.hidden = false;
    var box = tooltip.getBoundingClientRect();
    var left = Math.min(Math.max(8, x + 12), window.innerWidth - box.width - 8);
    var top = y - box.height - 12;
    if (top < 8) { top = y + 16; }
    tooltip.style.left = left + "px";
    tooltip.style.top = top + "px";
  }

  function hideTooltip() { tooltip.hidden = true; }

  // ------------------------------------------------------------------ probe history strip

  function createStrip() {
    var wrap = el("div", "strip-wrap");
    var svg = svgEl("svg", { "class": "strip", role: "img", tabindex: "0" });
    var axis = el("div", "strip-axis");
    var axisLeft = el("span");
    var axisRight = el("span", "", "now");
    axis.appendChild(axisLeft);
    axis.appendChild(axisRight);

    var legend = el("ul", "legend");
    [["Answered", "good", "h-short"], ["Answered with an error", "serious", "h-mid"], ["No answer", "critical", "h-tall"]].forEach(function (item) {
      var li = el("li");
      var swatch = el("span", "swatch " + item[2]);
      setTone(swatch, item[1]);
      li.appendChild(swatch);
      li.appendChild(document.createTextNode(item[0]));
      legend.appendChild(li);
    });

    var tableBox = el("div", "probe-table");
    tableBox.hidden = true;
    var table = el("table");
    var head = el("tr");
    ["When", "Result", "Response time"].forEach(function (name, index) {
      var th = el("th", index === 2 ? "num" : "", name);
      th.scope = "col";
      head.appendChild(th);
    });
    var thead = el("thead");
    thead.appendChild(head);
    var tbody = el("tbody");
    table.appendChild(thead);
    table.appendChild(tbody);
    tableBox.appendChild(table);

    wrap.appendChild(svg);
    wrap.appendChild(axis);
    wrap.appendChild(legend);
    wrap.appendChild(tableBox);

    var shown = [];
    var step = 0;
    var selected = -1;
    var hoverBand = null;
    var height = 44;

    function describe(entry) {
      var kind = PROBES[entry[1]] || PROBES.error;
      var strong = entry[1] === "ok" && isNum(entry[2]) ? "Answered in " + Math.round(entry[2]) + " ms" : kind.word;
      return [strong, [fmtClock(entry[0]) + " · " + fmtDuration(serverNow() - entry[0]) + " ago"]];
    }

    function draw() {
      var width = Math.max(120, Math.floor(svg.getBoundingClientRect().width || wrap.clientWidth || 600));
      var all = svg._history || [];
      var capacity = Math.max(10, Math.floor(width / 5));
      shown = all.slice(-capacity);
      step = shown.length ? width / Math.max(shown.length, 60) : 0;
      svg.setAttribute("viewBox", "0 0 " + width + " " + height);
      while (svg.firstChild) { svg.removeChild(svg.firstChild); }
      hoverBand = svgEl("rect", { "class": "s-hover", x: "0", y: "0", width: "0", height: String(height), visibility: "hidden" });
      svg.appendChild(hoverBand);
      var base = height - 1;
      var barWidth = Math.max(2, Math.min(24, step - 2)); // 2px gap between neighbours
      var offset = width - shown.length * step; // newest probe sits at the right edge
      shown.forEach(function (entry, index) {
        var kind = PROBES[entry[1]] || PROBES.error;
        var barHeight = Math.round((base - 2) * kind.height);
        var x = offset + index * step + (step - barWidth) / 2;
        var y = base - barHeight;
        var r = Math.min(2, barWidth / 2);
        var path = "M" + x + "," + base + "V" + (y + r) + "Q" + x + "," + y + " " + (x + r) + "," + y +
          "H" + (x + barWidth - r) + "Q" + (x + barWidth) + "," + y + " " + (x + barWidth) + "," + (y + r) + "V" + base + "Z";
        svg.appendChild(svgEl("path", { "class": "bar " + kind.cls, d: path }));
      });
      svg.appendChild(svgEl("line", { "class": "baseline", x1: "0", x2: String(width), y1: String(base + 0.5), y2: String(base + 0.5) }));
      svg._offset = offset;

      var failed = shown.filter(function (entry) { return entry[1] !== "ok"; }).length;
      svg.setAttribute("aria-label", shown.length
        ? "Last " + shown.length + " RPC probes: " + (shown.length - failed) + " answered, " + failed + " did not. Use the arrow keys to step through them, or show them as a table."
        : "No probes yet.");
      if (shown.length) {
        setAgo(axisLeft, shown[0][0]);
      } else {
        setText(axisLeft, "");
      }
      if (selected >= shown.length) { selected = -1; }
    }

    function select(index, clientX, clientY) {
      if (!shown.length || index < 0 || index >= shown.length) {
        selected = -1;
        if (hoverBand) { hoverBand.setAttribute("visibility", "hidden"); }
        hideTooltip();
        return;
      }
      selected = index;
      var x = svg._offset + index * step;
      hoverBand.setAttribute("x", String(x));
      hoverBand.setAttribute("width", String(step));
      hoverBand.setAttribute("visibility", "visible");
      var box = svg.getBoundingClientRect();
      var scale = box.width / Number(svg.getAttribute("viewBox").split(" ")[2]);
      var parts = describe(shown[index]);
      showTooltip(parts[0], parts[1], clientX === undefined ? box.left + (x + step / 2) * scale : clientX, clientY === undefined ? box.top : clientY);
    }

    svg.addEventListener("pointermove", function (event) {
      var box = svg.getBoundingClientRect();
      var width = Number(svg.getAttribute("viewBox").split(" ")[2]);
      var x = (event.clientX - box.left) * (width / box.width) - svg._offset;
      select(step ? Math.floor(x / step) : -1, event.clientX, event.clientY);
    });
    svg.addEventListener("pointerleave", function () { select(-1); });
    svg.addEventListener("blur", function () { select(-1); });
    svg.addEventListener("keydown", function (event) {
      if (!shown.length) { return; }
      var next = selected;
      if (event.key === "ArrowLeft") { next = selected < 0 ? shown.length - 1 : Math.max(0, selected - 1); }
      else if (event.key === "ArrowRight") { next = selected < 0 ? shown.length - 1 : Math.min(shown.length - 1, selected + 1); }
      else if (event.key === "Home") { next = 0; }
      else if (event.key === "End") { next = shown.length - 1; }
      else if (event.key === "Escape") { select(-1); return; }
      else { return; }
      event.preventDefault();
      select(next);
    });

    if (window.ResizeObserver) {
      new ResizeObserver(function () { draw(); }).observe(wrap);
    }

    function fillTable() {
      tbody.textContent = "";
      (svg._history || []).slice(-120).reverse().forEach(function (entry) {
        var kind = PROBES[entry[1]] || PROBES.error;
        var row = el("tr");
        var when = el("td", "when", fmtClock(entry[0]));
        when.title = fmtUtc(entry[0]);
        row.appendChild(when);
        row.appendChild(el("td", "", kind.word));
        row.appendChild(el("td", "num", entry[1] === "ok" && isNum(entry[2]) ? Math.round(entry[2]) + " ms" : "—"));
        tbody.appendChild(row);
      });
    }

    return {
      root: wrap,
      tableBox: tableBox,
      update: function (history) {
        svg._history = list(history).filter(function (entry) { return Array.isArray(entry) && isNum(entry[0]) && typeof entry[1] === "string"; });
        draw();
        if (!tableBox.hidden) { fillTable(); }
        if (selected >= 0) { select(selected); }
      },
      toggleTable: function () {
        tableBox.hidden = !tableBox.hidden;
        if (!tableBox.hidden) { fillTable(); }
        return !tableBox.hidden;
      }
    };
  }

  // ------------------------------------------------------------------ sparkline

  function drawSpark(svg, history) {
    while (svg.firstChild) { svg.removeChild(svg.firstChild); }
    var recent = list(history).slice(-24);
    var latest = recent[recent.length - 1];
    var points = recent.filter(function (entry) { return Array.isArray(entry) && entry[1] === "ok" && isNum(entry[2]); });
    // No trend line while the latest probe failed: the tile then says "No answer" on its own.
    if (points.length < 2 || !Array.isArray(latest) || latest[1] !== "ok") { svg.setAttribute("display", "none"); return; }
    svg.removeAttribute("display");
    var width = 64, height = 22, padY = 5, padX = 5;
    var values = points.map(function (entry) { return entry[2]; });
    var low = Math.min.apply(null, values);
    var high = Math.max.apply(null, values);
    var span = high - low || 1;
    var coords = values.map(function (value, index) {
      var x = padX + (width - 2 * padX) * (index / (values.length - 1));
      var y = height - padY - (height - 2 * padY) * ((value - low) / span);
      return [x, y];
    });
    svg.appendChild(svgEl("polyline", { "class": "spark-line", points: coords.map(function (c) { return c[0].toFixed(1) + "," + c[1].toFixed(1); }).join(" ") }));
    var last = coords[coords.length - 1];
    svg.appendChild(svgEl("circle", { "class": "spark-dot", cx: last[0].toFixed(1), cy: last[1].toFixed(1), r: "4" }));
  }

  // ------------------------------------------------------------------ node card

  function createTile(label) {
    var tile = el("div", "tile");
    tile.appendChild(el("div", "tile-label", label));
    var value = el("div", "tile-value");
    var valueText = el("span", "", "—");
    value.appendChild(valueText);
    var sub = el("div", "tile-sub", "");
    tile.appendChild(value);
    tile.appendChild(sub);
    return { root: tile, value: valueText, valueRow: value, sub: sub };
  }

  function createNodeView(name) {
    var card = el("section", "card node");
    card.setAttribute("aria-label", "Node " + name);

    var head = el("div", "card-head");
    var title = el("div", "node-title");
    title.appendChild(el("h2", "", name));
    var where = el("span", "muted", "");
    title.appendChild(where);
    var badge = el("span", "badge");
    var badgeIcon = makeIcon("unknown", "neutral");
    var badgeText = el("span", "", "");
    badge.appendChild(badgeIcon);
    badge.appendChild(badgeText);
    head.appendChild(title);
    head.appendChild(badge);
    card.appendChild(head);

    var notice = el("div", "notice tone-neutral");
    var noticeIcon = makeIcon("pause", "neutral");
    var noticeText = el("div", "", "");
    notice.appendChild(noticeIcon);
    notice.appendChild(noticeText);
    notice.hidden = true;
    card.appendChild(notice);

    var tiles = el("div", "tiles");
    var tHeight = createTile("Block height");
    var tPeers = createTile("Peers");
    var tRpc = createTile("RPC response");
    var tUptime = createTile("Daemon uptime");
    var tMaster = createTile("Master node");
    var tDisk = createTile("Disk free");
    var spark = svgEl("svg", { "class": "spark", viewBox: "0 0 64 22", "aria-hidden": "true", focusable: "false" });
    tRpc.valueRow.appendChild(spark);
    [tHeight, tPeers, tRpc, tUptime, tMaster, tDisk].forEach(function (tile) { tiles.appendChild(tile.root); });
    card.appendChild(tiles);

    var probeHead = el("div", "section-head");
    var probeTitle = el("div");
    probeTitle.appendChild(el("h3", "", "RPC probes"));
    var probeNote = el("p", "muted", "");
    probeTitle.appendChild(probeNote);
    var tableButton = el("button", "ghost-button", "Show as table");
    tableButton.type = "button";
    tableButton.setAttribute("aria-expanded", "false");
    probeHead.appendChild(probeTitle);
    probeHead.appendChild(tableButton);
    card.appendChild(probeHead);
    var strip = createStrip();
    card.appendChild(strip.root);
    tableButton.addEventListener("click", function () {
      var open = strip.toggleTable();
      tableButton.textContent = open ? "Hide table" : "Show as table";
      tableButton.setAttribute("aria-expanded", open ? "true" : "false");
    });

    var checksHead = el("div", "section-head checks-head");
    checksHead.appendChild(el("h3", "", "Checks"));
    var checkedAt = el("p", "muted", "");
    checksHead.appendChild(checkedAt);
    card.appendChild(checksHead);
    var checks = el("ul", "checks");
    card.appendChild(checks);

    card.appendChild(el("h3", "", "Automatic restart"));
    var protection = el("dl", "protection");
    card.appendChild(protection);

    function renderChecks(items) {
      checks.textContent = "";
      list(items).forEach(function (item) {
        var check = obj(item);
        var kind = CHECKS[check.status] || CHECKS.unknown;
        var li = el("li");
        var icon = makeIcon(kind.icon, kind.tone);
        icon.removeAttribute("aria-hidden");
        icon.setAttribute("role", "img");
        icon.setAttribute("aria-label", kind.word);
        li.appendChild(icon);
        li.appendChild(el("div", "check-title", text(check.title, 80)));
        var body = el("div", "check-text");
        body.appendChild(el("div", "", text(check.summary, 600)));
        if (text(check.advice)) { body.appendChild(el("div", "check-advice", text(check.advice, 600))); }
        li.appendChild(body);
        checks.appendChild(li);
      });
      if (!checks.firstChild) {
        var empty = el("li");
        empty.appendChild(makeIcon("unknown", "neutral"));
        empty.appendChild(el("div", "check-title", "No checks yet"));
        empty.appendChild(el("div", "check-text", "The first check has not finished."));
        checks.appendChild(empty);
      }
    }

    function protectionRow(label, value, small, iconName, tone) {
      var row = el("div");
      row.appendChild(el("dt", "", label));
      var dd = el("dd");
      if (iconName) { dd.appendChild(makeIcon(iconName, tone)); }
      dd.appendChild(document.createTextNode(value));
      if (small) { dd.appendChild(el("small", "", small)); }
      row.appendChild(dd);
      return row;
    }

    function renderProtection(raw) {
      var p = obj(raw);
      protection.textContent = "";
      var extras = [];
      if (p.restart_when_down) { extras.push("a stopped daemon"); }
      if (p.restart_on_stall) { extras.push("a stuck sync"); }
      if (p.auto_restart) {
        protection.appendChild(protectionRow("Auto-restart", "On", "restarts the daemon if it hangs for " + fmtDuration(p.wedge_after) + (extras.length ? "; also " + extras.join(" and ") : ""), "ok", "good"));
      } else if (p.any_restart) {
        protection.appendChild(protectionRow("Auto-restart", "Partly on", "acts on " + extras.join(" and ") + ", but not on a hang", "info", "info"));
      } else {
        protection.appendChild(protectionRow("Auto-restart", "Off", "the watchdog alerts, you restart", "unknown", "neutral"));
      }
      if (p.any_restart) {
        protection.appendChild(p.armed
          ? protectionRow("Armed", "Yes", "the RPC address is proven to work", "ok", "good")
          : protectionRow("Armed", "Not yet", "waiting for the first RPC answer", "unknown", "neutral"));
        var used = isNum(p.restarts_used) ? p.restarts_used : 0;
        var max = isNum(p.max_restarts) && p.max_restarts > 0 ? p.max_restarts : 1;
        var full = used >= max;
        var row = protectionRow("Restarts used", used + " of " + max, "in the last " + fmtDuration(p.restart_window), full ? "crit" : null, "critical");
        var meter = el("div", "meter");
        setTone(meter, full ? "critical" : "info");
        meter.setAttribute("role", "meter");
        meter.setAttribute("aria-valuemin", "0");
        meter.setAttribute("aria-valuemax", String(max));
        meter.setAttribute("aria-valuenow", String(Math.min(used, max)));
        meter.setAttribute("aria-label", "Restarts used");
        var fill = el("div", "meter-fill");
        fill.style.width = Math.round(100 * Math.min(used, max) / max) + "%";
        meter.appendChild(fill);
        row.appendChild(meter);
        protection.appendChild(row);
      }
      if (isNum(p.last_restart) && p.last_restart > 0) {
        protection.appendChild(protectionRow("Last restart", fmtClock(p.last_restart), p.last_restart_ok === false ? "the restart command failed" : "the restart command succeeded",
          p.last_restart_ok === false ? "crit" : "ok", p.last_restart_ok === false ? "critical" : "good"));
      }
      if (isNum(p.grace_left) && p.grace_left > 0) {
        protection.appendChild(protectionRow("Startup grace", fmtDuration(p.grace_left) + " left", "silence is expected while the daemon starts", "info", "info"));
      }
    }

    function update(raw, interval) {
      var node = obj(raw);
      var info = node.info ? obj(node.info) : null;
      var rpc = obj(node.rpc);
      var proc = obj(node.process);
      var paused = isNum(node.paused_until) && node.paused_until > serverNow();
      var state = STATES[node.state] || STATES.unknown;
      var shownState = paused ? PAUSED : state;

      setText(where, [text(node.unit, 120), text(node.rpc_address, 120)].filter(Boolean).join(" · "));
      setIcon(badgeIcon, shownState.icon, shownState.tone);
      setTone(badge, shownState.tone);
      setText(badgeText, paused ? "Paused · " + state.label.toLowerCase() : state.label);

      if (paused) {
        notice.hidden = false;
        setText(noticeText, "Paused until " + fmtClock(node.paused_until) + ". The watchdog keeps watching this node but sends no alerts and takes no action.");
      } else {
        notice.hidden = true;
      }

      // Block height
      var stale = node.info_is_stale === true;
      tHeight.root.classList.toggle("is-stale", stale);
      setText(tHeight.value, info ? fmtInt(info.height) : "—");
      if (!info) { setText(tHeight.sub, "no answer yet"); }
      else if (stale) { setText(tHeight.sub, "last known; the RPC is not answering"); }
      else if (isNum(node.network_height) && node.network_height - info.height >= 10) { setText(tHeight.sub, fmtInt(node.network_height - info.height) + " behind the network"); }
      else if (isNum(node.network_height)) { setText(tHeight.sub, "in step with the network"); }
      else { setText(tHeight.sub, text(info.nettype, 20) || "mainnet"); }

      // Peers
      tPeers.root.classList.toggle("is-stale", stale);
      if (info && isNum(info.peers_out) && isNum(info.peers_in)) {
        setText(tPeers.value, fmtInt(info.peers_out + info.peers_in));
        setText(tPeers.sub, info.peers_out + " outgoing · " + info.peers_in + " incoming");
      } else {
        setText(tPeers.value, "—");
        setText(tPeers.sub, info ? "not reported by this RPC" : "no data");
      }

      // RPC response
      if (rpc.outcome === "ok" && isNum(rpc.latency_ms)) {
        setText(tRpc.value, Math.round(rpc.latency_ms) + " ms");
        delete tRpc.sub.dataset.ago;
        setText(tRpc.sub, "latest probe answered");
      } else if (rpc.outcome) {
        setText(tRpc.value, rpc.outcome === "error" ? "Error" : "No answer");
        if (isNum(rpc.last_ok)) { setAgo(tRpc.sub, rpc.last_ok, "last answer "); }
        else { delete tRpc.sub.dataset.ago; setText(tRpc.sub, "has never answered"); }
      } else {
        setText(tRpc.value, "—");
        setText(tRpc.sub, "not checked yet");
      }
      drawSpark(spark, node.history);

      // Daemon uptime
      if (proc.state === "running") {
        setText(tUptime.value, fmtDuration(proc.age));
        setText(tUptime.sub, [isNum(proc.pid) ? "pid " + proc.pid : "", info && text(info.version, 40) ? "v" + text(info.version, 40) : ""].filter(Boolean).join(" · "));
      } else if (proc.state === "not_running") {
        setText(tUptime.value, "Stopped");
        setText(tUptime.sub, text(proc.detail, 120));
      } else {
        setText(tUptime.value, info && isNum(info.start_time) ? fmtDuration(serverNow() - info.start_time) : "—");
        setText(tUptime.sub, text(proc.detail, 120) || (info && text(info.version, 40) ? "v" + text(info.version, 40) : ""));
      }

      // Master node
      var mn = node.master_node ? obj(node.master_node) : null;
      tMaster.root.classList.toggle("is-stale", stale);
      if (mn) {
        var label = text(mn.label, 40);
        setText(tMaster.value, label.charAt(0).toUpperCase() + label.slice(1));
        if (isNum(mn.last_uptime_proof) && mn.last_uptime_proof > 0 && mn.registered) { setAgo(tMaster.sub, mn.last_uptime_proof, "uptime proof "); }
        else { delete tMaster.sub.dataset.ago; setText(tMaster.sub, mn.registered ? "no uptime proof yet" : ""); }
      } else {
        delete tMaster.sub.dataset.ago;
        setText(tMaster.value, "—");
        setText(tMaster.sub, info && info.master_node === false ? "not a master node" : "no data");
      }

      // Disk
      tDisk.root.classList.toggle("is-stale", stale);
      setText(tDisk.value, info && isNum(info.free_space) ? fmtBytes(info.free_space) : "—");
      setText(tDisk.sub, info && isNum(info.database_size) ? "blockchain " + fmtBytes(info.database_size) : "");

      strip.update(node.history);
      var history = list(node.history);
      setText(probeNote, history.length ? history.length + " probes, one every " + fmtDuration(interval) : "No probes yet");
      if (isNum(node.checked_at)) { setAgo(checkedAt, node.checked_at, "checked "); }
      renderChecks(node.checks);
      renderProtection(node.protection);
    }

    return { root: card, update: update };
  }

  // ------------------------------------------------------------------ page

  var nodesBox = document.getElementById("nodes");
  var views = {};
  var overall = document.getElementById("overall");
  var overallIcon = document.getElementById("overall-icon-use");
  var overallTitle = document.getElementById("overall-title");
  var overallDetail = document.getElementById("overall-detail");
  var overallFresh = document.getElementById("overall-fresh");
  var hostLine = document.getElementById("host-line");
  var eventsBody = document.getElementById("events-body");
  var eventsEmpty = document.getElementById("events-empty");
  var eventsTable = document.getElementById("events-table");
  var eventsMore = document.getElementById("events-more");
  var footerAlerts = document.getElementById("footer-alerts");
  var showAllEvents = false;
  var lastStatus = null;
  var failures = 0;
  var pollTimer = null;

  function setOverall(tone, iconName, title, detail) {
    setTone(overall, tone);
    overallIcon.setAttribute("href", "#i-" + iconName);
    setText(overallTitle, title);
    setText(overallDetail, detail);
  }

  function firstProblem(node) {
    var checks = list(node.checks).map(obj);
    var worst = checks.filter(function (c) { return c.status === "crit"; })[0] || checks.filter(function (c) { return c.status === "warn"; })[0];
    return worst ? text(worst.title, 80) + ": " + text(worst.summary, 300) : "";
  }

  function renderOverall(status) {
    var nodes = list(status.nodes).map(obj);
    var active = nodes.filter(function (node) { return !(isNum(node.paused_until) && node.paused_until > serverNow()); });
    var critical = active.filter(function (node) { return ["wedged", "down", "critical", "restarting"].indexOf(node.state) >= 0; });
    var troubled = active.filter(function (node) { return node.state !== "healthy"; });
    var one = nodes.length === 1;
    if (!nodes.length) {
      setOverall("neutral", "unknown", "No nodes are configured", "Add a [node:name] section to the configuration.");
    } else if (!active.length) {
      setOverall("neutral", "pause", "Monitoring is paused", "No alerts are sent and nothing is restarted until the pause ends.");
    } else if (critical.length) {
      var c = critical[0];
      var phrase = (STATES[c.state] || STATES.critical).phrase;
      setOverall("critical", "crit", critical.length === 1 ? text(c.name, 40) + " " + phrase : critical.length + " of " + nodes.length + " nodes are in trouble", firstProblem(c));
    } else if (troubled.length) {
      var t = troubled[0];
      var state = STATES[t.state] || STATES.unknown;
      setOverall(state.tone === "good" ? "warning" : state.tone, state.icon, troubled.length === 1 ? text(t.name, 40) + " " + state.phrase : troubled.length + " of " + nodes.length + " nodes need attention", firstProblem(t));
    } else {
      setOverall("good", "ok", one ? text(nodes[0].name, 40) + " is healthy" : "All " + nodes.length + " nodes are healthy", "Nothing needs your attention.");
    }
  }

  function renderEvents(status) {
    var events = list(status.events).map(obj).filter(function (event) { return isNum(event.ts); }).reverse();
    var visible = showAllEvents ? events : events.slice(0, EVENTS_SHOWN);
    eventsBody.textContent = "";
    visible.forEach(function (event) {
      var level = LEVELS[event.level] || LEVELS.info;
      var row = el("tr");
      var when = el("td", "when", fmtClock(event.ts));
      when.title = fmtUtc(event.ts);
      row.appendChild(when);
      row.appendChild(el("td", "nodecell", text(event.node, 40) || "watchdog"));
      var cell = el("td");
      var inner = el("div", "cell-with-icon");
      var icon = makeIcon(level.icon, level.tone);
      icon.removeAttribute("aria-hidden");
      icon.setAttribute("role", "img");
      icon.setAttribute("aria-label", level.word);
      inner.appendChild(icon);
      inner.appendChild(el("span", "", text(event.message, 600)));
      cell.appendChild(inner);
      row.appendChild(cell);
      eventsBody.appendChild(row);
    });
    eventsEmpty.hidden = events.length > 0;
    eventsTable.hidden = events.length === 0;
    eventsMore.hidden = showAllEvents || events.length <= EVENTS_SHOWN;
    if (!eventsMore.hidden) { setText(eventsMore, "Show " + (events.length - EVENTS_SHOWN) + " older events"); }
  }

  function renderFooter(status) {
    var alerts = obj(status.alerts);
    var channels = list(alerts.channels).filter(function (name) { return typeof name === "string"; });
    var parts = [];
    if (channels.length) {
      parts.push("Alerts go to " + channels.join(", ") + ": " + fmtInt(alerts.sent) + " sent, " + fmtInt(alerts.failed) + " failed, " + fmtInt(alerts.suppressed) + " held back.");
      if (text(alerts.last_error)) { parts.push("Last delivery problem: " + text(alerts.last_error, 200) + "."); }
    } else {
      parts.push("No alert channel is configured: problems only appear on this page and in the log.");
    }
    var reference = obj(status.reference);
    if (reference.enabled) {
      var height = obj(reference.height);
      parts.push(isNum(height.height) ? "Reference node " + text(height.source, 80) + " is at height " + fmtInt(height.height) + "." : "Reference nodes have not answered yet.");
    }
    if (status.heartbeat === true) { parts.push("Heartbeat pings are on."); }
    setText(footerAlerts, parts.join(" "));
  }

  function render(status) {
    var watchdog = obj(status.watchdog);
    var interval = isNum(watchdog.interval) ? watchdog.interval : 30;
    setText(hostLine, [text(watchdog.host_label, 64), "watchdog " + text(watchdog.version, 20), isNum(watchdog.started_at) ? "running for " + fmtDuration(serverNow() - watchdog.started_at) : ""].filter(Boolean).join(" · "));
    document.title = "Beldex Watchdog · " + (text(watchdog.host_label, 64) || "status");

    var seen = {};
    list(status.nodes).forEach(function (raw) {
      var node = obj(raw);
      var name = text(node.name, 40);
      if (!name) { return; }
      seen[name] = true;
      if (!views[name]) {
        views[name] = createNodeView(name);
        nodesBox.appendChild(views[name].root);
      }
      views[name].update(node, interval);
    });
    Object.keys(views).forEach(function (name) {
      if (!seen[name]) {
        nodesBox.removeChild(views[name].root);
        delete views[name];
      }
    });
    renderOverall(status);
    renderEvents(status);
    renderFooter(status);
    setAgo(overallFresh, status.generated_at, "Updated ");
  }

  function markUnreachable() {
    document.body.classList.add("is-stale");
    setOverall("critical", "crit", "Cannot reach the watchdog",
      lastStatus ? "Showing the last status, from " + fmtClock(lastStatus.generated_at) + ". Is the beldex-watchdog service still running?" : "No status has been received. Is the beldex-watchdog service running?");
  }

  function schedule(delay) {
    window.clearTimeout(pollTimer);
    pollTimer = window.setTimeout(poll, delay);
  }

  function poll() {
    if (document.hidden) { schedule(2000); return; }
    var controller = window.AbortController ? new AbortController() : null;
    var timeout = window.setTimeout(function () { if (controller) { controller.abort(); } }, 8000);
    var requested = Date.now() / 1000;
    window.fetch("api/status", { cache: "no-store", credentials: "omit", signal: controller ? controller.signal : undefined })
      .then(function (response) {
        if (!response.ok) { throw new Error("HTTP " + response.status); }
        return response.json();
      })
      .then(function (status) {
        window.clearTimeout(timeout);
        status = obj(status);
        if (!isNum(status.generated_at)) { throw new Error("unexpected reply"); }
        clockOffset = (requested + Date.now() / 1000) / 2 - status.generated_at;
        failures = 0;
        lastStatus = status;
        document.body.classList.remove("is-stale");
        render(status);
        var interval = obj(status.watchdog).interval;
        schedule(Math.min(5000, Math.max(1500, (isNum(interval) ? interval : 30) * 500)));
      })
      .catch(function () {
        window.clearTimeout(timeout);
        failures += 1;
        if (failures >= 2) { markUnreachable(); }
        schedule(Math.min(15000, 2000 * failures));
      });
  }

  // Relative times ("3s ago") keep counting between polls.
  window.setInterval(function () {
    var nodes = document.querySelectorAll("[data-ago]");
    for (var i = 0; i < nodes.length; i += 1) { refreshAgo(nodes[i]); }
  }, 1000);

  document.addEventListener("visibilitychange", function () { if (!document.hidden) { schedule(0); } });
  window.addEventListener("scroll", hideTooltip, { passive: true });

  eventsMore.addEventListener("click", function () {
    showAllEvents = true;
    if (lastStatus) { renderEvents(lastStatus); }
  });

  // Theme: follow the system unless the viewer picks light or dark.
  var themeButton = document.getElementById("theme-toggle");
  var themeLabel = document.getElementById("theme-label");
  var THEMES = ["system", "light", "dark"];

  function currentTheme() {
    var value = document.documentElement.getAttribute("data-theme");
    return value === "light" || value === "dark" ? value : "system";
  }

  function applyTheme(theme) {
    if (theme === "system") { document.documentElement.removeAttribute("data-theme"); }
    else { document.documentElement.setAttribute("data-theme", theme); }
    try {
      if (theme === "system") { window.localStorage.removeItem("beldex-watchdog-theme"); }
      else { window.localStorage.setItem("beldex-watchdog-theme", theme); }
    } catch (err) { /* storage unavailable: the choice lasts until the page is closed */ }
    setText(themeLabel, "Theme: " + theme);
  }

  themeButton.addEventListener("click", function () {
    applyTheme(THEMES[(THEMES.indexOf(currentTheme()) + 1) % THEMES.length]);
  });
  setText(themeLabel, "Theme: " + currentTheme());

  poll();
})();
