(() => {
  "use strict";

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

  const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (char) => ESC[char] || char);

  const TOOL_KEYS = ["sherlock", "maigret", "blackbird", "leaks", "spiderfoot"];
  const TOOL_LABELS = {
    sherlock: "Sherlock",
    maigret: "Maigret",
    blackbird: "Blackbird",
    leaks: "Leaks",
    spiderfoot: "SpiderFoot",
  };
  const TOOL_LETTERS = { Sherlock: "S", Maigret: "M", Blackbird: "B", SpiderFoot: "F" };
  const TOOL_SOURCES = ["Sherlock", "Maigret", "Blackbird", "SpiderFoot"];
  const STATE_LABELS = {
    queued: "ожидает",
    running: "работает",
    done: "готово",
    error: "ошибка",
    off: "отключён",
  };
  const CONF_LABELS = {
    high: "высокая",
    medium: "средняя",
    low: "низкая",
    unverified: "не проверено",
  };
  const TYPE_LABELS = {
    auto: "авто",
    username: "ник",
    email: "email",
    domain: "домен",
    phone: "телефон",
  };
  const MODE_LABELS = {
    quick: "быстрый",
    normal: "обычный",
    deep: "глубокий",
  };
  const TLDS = new Set([
    "com", "net", "org", "io", "ru", "su", "dev", "ai", "co", "me", "app",
    "info", "biz", "site", "online", "tech", "store", "blog", "cloud", "tv",
    "xyz", "pro", "top", "live", "space", "website", "uk", "de", "fr", "it",
    "es", "nl", "pl", "cz", "se", "no", "fi", "dk", "ch", "at", "be", "ca",
    "us", "au", "nz", "jp", "kr", "cn", "in", "br", "mx", "ar", "tr", "ua",
    "by", "kz", "ge", "am", "az", "il", "ir", "ae", "sa", "za", "eu",
  ]);

  const state = {
    config: null,
    mode: "normal",
    scan: null,
    result: null,
    filters: { q: "", conf: "all", source: "all" },
    sherlock: { q: "", status: "all" },
    es: null,
    timers: new Map(),
    globalTimer: null,
    eventCount: 0,
    busy: false,
    toolsAvailable: {},
  };

  // ------------------------------------------------------------------ utils

  function api(path, options = {}) {
    const opts = { ...options, headers: { ...(options.headers || {}) } };
    if (opts.body && typeof opts.body !== "string") {
      opts.body = JSON.stringify(opts.body);
      opts.headers["Content-Type"] = "application/json";
    }
    return fetch(path, opts).then(async (response) => {
      const text = await response.text();
      let data = {};
      if (text) {
        try {
          data = JSON.parse(text);
        } catch {
          data = {};
        }
      }
      if (!response.ok) {
        throw new Error(data.error || `HTTP ${response.status}`);
      }
      return data;
    });
  }

  function formatDuration(seconds) {
    const total = Math.max(0, Math.round(Number(seconds) || 0));
    if (total < 60) return `${total} с`;
    const minutes = Math.floor(total / 60);
    const rest = total % 60;
    if (minutes < 60) return `${minutes} мин${rest ? ` ${rest} с` : ""}`;
    const hours = Math.floor(minutes / 60);
    const min = minutes % 60;
    return `${hours} ч${min ? ` ${min} мин` : ""}`;
  }

  function formatDate(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return new Intl.DateTimeFormat("ru-RU", {
      day: "numeric",
      month: "short",
      hour: "2-digit",
      minute: "2-digit",
    }).format(date).replace(",", " ·");
  }

  function formatTime(date = new Date()) {
    return date.toLocaleTimeString("ru-RU", { hour12: false });
  }

  function safeUrl(value) {
    try {
      const url = new URL(String(value));
      if (url.protocol === "http:" || url.protocol === "https:") return url.href;
    } catch {
      /* ignore */
    }
    return "";
  }

  function displayUrl(value) {
    return String(value || "")
      .replace(/^https?:\/\//i, "")
      .replace(/^www\./i, "");
  }

  function detectType(value) {
    const text = String(value || "").trim();
    if (!text) return "username";
    if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(text)) return "email";
    if (/^(?=.{1,253}$)(?:[a-z0-9-]+\.)+[a-z]{2,}$/i.test(text)) {
      const tld = text.split(".").pop().toLowerCase();
      if (TLDS.has(tld) || text.toLowerCase().startsWith("www.")) return "domain";
    }
    const compact = text.replace(/[\s().-]+/g, "");
    if (/^\+?\d{7,15}$/.test(compact)) return "phone";
    return "username";
  }

  function effectiveType() {
    const chosen = $("#target-type").value;
    return chosen === "auto" ? detectType($("#target").value) : chosen;
  }

  function isVerified(finding) {
    return (finding.sources || []).length >= 2 || finding.confidence === "high";
  }

  function toolKey(name) {
    return String(name || "").toLowerCase();
  }

  // ------------------------------------------------------------------ server state

  function setServerState(text, tone = "idle") {
    const el = $("#server-state");
    el.dataset.tone = tone;
    $("#server-state-text").textContent = text;
  }

  function scrollToStage() {
    if (!window.matchMedia("(max-width: 900px)").matches) return;
    const stage = document.querySelector(".stage");
    if (!stage) return;
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    stage.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "start" });
  }

  function showAlert(title, text, tone = "error") {
    const box = $("#alert");
    box.classList.remove("hidden");
    box.dataset.tone = tone;
    $("#alert-title").textContent = title;
    $("#alert-text").textContent = text || "";
  }

  function hideAlert() {
    $("#alert").classList.add("hidden");
  }

  // ------------------------------------------------------------------ form

  function setMode(mode) {
    state.mode = ["quick", "normal", "deep"].includes(mode) ? mode : "normal";
    $$("#mode-group button").forEach((button) => {
      button.classList.toggle("active", button.dataset.mode === state.mode);
    });
  }

  function updateTypeUI() {
    const type = effectiveType();
    $("#type-readout").textContent = TYPE_LABELS[type] || "ник";
    const help = $("#target-help");
    if (type === "email") {
      help.textContent = "Email: Blackbird, утечки и SpiderFoot проверят регистрации и базы.";
    } else if (type === "domain") {
      help.textContent = "Домен: SpiderFoot соберёт DNS, whois и сертификаты.";
    } else if (type === "phone") {
      help.textContent = "Телефон: локальный разбор номера и модуль SpiderFoot.";
    } else {
      help.textContent = "Например: torvalds, user@example.com, +7 926 123-45-67";
    }

    const available = state.toolsAvailable || {};
    const isUsername = type === "username";
    const isEmail = type === "email";
    const accountSearch = isUsername || isEmail;
    const sherlock = $('input[data-tool="sherlock"]');
    const maigret = $('input[data-tool="maigret"]');
    const blackbird = $('input[data-tool="blackbird"]');
    const leaks = $('input[data-tool="leaks"]');
    const spiderfoot = $('input[data-tool="spiderfoot"]');

    sherlock.disabled = state.busy || !isUsername || available.sherlock === false;
    maigret.disabled = state.busy || !isUsername || available.maigret === false;
    blackbird.disabled = state.busy || !accountSearch || available.blackbird === false;
    leaks.disabled = state.busy || !accountSearch || available.leaks === false;

    const onlySpiderfoot = type === "domain" || type === "phone";
    spiderfoot.disabled = state.busy || available.spiderfoot === false;
    if (onlySpiderfoot && !spiderfoot.checked) spiderfoot.checked = true;
    if (type === "phone" && available.phone === false) {
      help.textContent = "Телефон: модуль phonenumbers не установлен, останется только SpiderFoot.";
    }
    $("#tools-note").classList.toggle("hidden", isUsername);
    updateRunAvailability();
  }

  function enabledTools() {
    return $$("input[data-tool]").filter((input) => input.checked && !input.disabled);
  }

  function updateRunAvailability() {
    const enabled = enabledTools().length;
    const button = $("#run-button");
    button.disabled = state.busy || enabled === 0;
    button.title = enabled === 0 ? "Включи хотя бы один инструмент" : "";
  }

  function readTools() {
    const tools = {};
    $$('input[data-tool]').forEach((input) => {
      tools[input.dataset.tool] = input.checked;
    });
    return tools;
  }

  function payload() {
    const type = effectiveType();
    const tools = readTools();
    const available = state.toolsAvailable || {};
    Object.keys(tools).forEach((key) => {
      if (available[key] === false) tools[key] = false;
    });
    if (type !== "username") {
      tools.sherlock = false;
      tools.maigret = false;
    }
    if (type !== "username" && type !== "email") {
      tools.blackbird = false;
      tools.leaks = false;
    }
    if (type === "domain" || type === "phone") {
      tools.spiderfoot = true;
    }
    return {
      target: $("#target").value.trim(),
      type: $("#target-type").value,
      mode: state.mode,
      tools,
      timeout: Number($("#timeout").value) || 900,
      top_sites: Number($("#top-sites").value) || 500,
      exclude_nsfw: $("#exclude-nsfw").checked,
      account_notes: $("#account-notes").checked,
    };
  }

  function prefillForm(scan) {
    if (!scan) return;
    if (scan.target) $("#target").value = scan.target;
    const options = scan.options || {};
    if (options.type) $("#target-type").value = options.type;
    setMode(options.mode || "normal");
    if (options.tools) {
      $$('input[data-tool]').forEach((input) => {
        if (Object.prototype.hasOwnProperty.call(options.tools, input.dataset.tool)) {
          input.checked = !!options.tools[input.dataset.tool];
        }
      });
    }
    if (options.timeout) $("#timeout").value = options.timeout;
    if (options.top_sites) $("#top-sites").value = options.top_sites;
    if (typeof options.exclude_nsfw === "boolean") $("#exclude-nsfw").checked = options.exclude_nsfw;
    if (typeof options.account_notes === "boolean") $("#account-notes").checked = options.account_notes;
    updateTypeUI();
  }

  function setBusy(busy) {
    state.busy = busy;
    $$("#scan-form input, #scan-form select, #scan-form button").forEach((element) => {
      if (element.id === "cancel-button") return;
      element.disabled = busy;
    });
    $("#cancel-button").classList.toggle("hidden", !busy);
    $("#run-label").textContent = busy ? "Сканирование…" : "Запустить";
    updateTypeUI();
    if (!busy) updateRunAvailability();
  }

  // ------------------------------------------------------------------ instruments

  function instrument(key) {
    return document.querySelector(`.instrument[data-tool="${key}"]`);
  }

  function liveToolEnabled(key) {
    let type = state.scan?.target_type;
    if (!type || type === "auto") {
      type = state.scan?.target ? detectType(state.scan.target) : effectiveType();
    }
    const applicable = {
      sherlock: type === "username",
      maigret: type === "username",
      blackbird: type === "username" || type === "email",
      leaks: type === "username" || type === "email",
      spiderfoot: true,
    };
    if (!applicable[key]) return false;
    const tools = state.scan?.options?.tools;
    if (tools && Object.prototype.hasOwnProperty.call(tools, key)) return !!tools[key];
    return true;
  }

  function setInstrument(key, mode, options = {}) {
    const el = instrument(key);
    if (!el) return;
    el.dataset.state = mode;
    const stateEl = el.querySelector(".state");
    stateEl.textContent = options.label || STATE_LABELS[mode] || mode;
    el.querySelector(".elapsed").textContent = options.elapsed || "—";
    const found = options.found ?? 0;
    const checked = options.checked ?? 0;
    el.querySelector(".found").textContent = checked
      ? `${found} найдено · ${checked} проверено`
      : `${found} найдено`;
    if (options.elapsed) el.querySelector(".elapsed").textContent = options.elapsed;
  }

  function resetInstruments() {
    TOOL_KEYS.forEach((key) => {
      stopTimer(key);
      if (!liveToolEnabled(key)) {
        setInstrument(key, "off", { label: "отключён", elapsed: "—", found: 0 });
      } else {
        setInstrument(key, "queued", { label: STATE_LABELS.queued, elapsed: "—", found: 0 });
      }
    });
  }

  function startInstrument(key) {
    if (!liveToolEnabled(key)) return;
    stopTimer(key);
    setInstrument(key, "running", { label: STATE_LABELS.running, elapsed: "0 с", found: 0 });
    const started = Date.now();
    const tick = () => {
      const el = instrument(key);
      if (!el || el.dataset.state !== "running") return;
      el.querySelector(".elapsed").textContent = formatDuration((Date.now() - started) / 1000);
    };
    tick();
    state.timers.set(key, { started, id: window.setInterval(tick, 1000) });
  }

  function stopTimer(key) {
    const timer = state.timers.get(key);
    if (timer) {
      window.clearInterval(timer.id);
      state.timers.delete(key);
    }
  }

  function stopAllTimers() {
    Array.from(state.timers.keys()).forEach(stopTimer);
    if (state.globalTimer) {
      window.clearInterval(state.globalTimer);
      state.globalTimer = null;
    }
  }

  function finishInstrument(event) {
    const key = toolKey(event.tool);
    if (!liveToolEnabled(key)) return;
    stopTimer(key);
    const failed = event.status !== "ok";
    setInstrument(key, failed ? "error" : "done", {
      label: event.status === "timeout" ? "таймаут" : failed ? "ошибка" : STATE_LABELS.done,
      elapsed: formatDuration(event.duration),
      found: Number(event.findings) || 0,
      checked: Number(event.checked) || 0,
    });
  }

  function syncInstrumentsFromResult(data) {
    const tools = data.tools || [];
    TOOL_KEYS.forEach((key) => {
      stopTimer(key);
      const tool = tools.find((item) => toolKey(item.name) === key);
      if (!tool) {
        setInstrument(key, "off", { label: "отключён", elapsed: "—", found: 0 });
        return;
      }
      const failed = tool.status !== "ok";
      setInstrument(key, failed ? "error" : "done", {
        label: tool.status === "timeout" ? "таймаут" : failed ? "ошибка" : STATE_LABELS.done,
        elapsed: formatDuration(tool.duration_s),
        found: Number(tool.findings) || 0,
        checked: Number(tool.checked) || 0,
      });
    });
  }

  // ------------------------------------------------------------------ summary

  function resetSummary() {
    $("#sum-total").textContent = "—";
    $("#sum-verified").textContent = "—";
    $("#sum-duration").textContent = "—";
    $$("#sum-sources .matrix-cell").forEach((cell) => {
      cell.classList.remove("on");
      cell.title = `${cell.dataset.src} — 0`;
    });
  }

  function setSummary(total, verified, duration, counts = {}) {
    $("#sum-total").textContent = Number(total) || 0;
    $("#sum-verified").textContent = Number(verified) || 0;
    $("#sum-duration").textContent = duration ? formatDuration(duration) : "—";
    $$("#sum-sources .matrix-cell").forEach((cell) => {
      const source = { S: "Sherlock", M: "Maigret", B: "Blackbird", F: "SpiderFoot" }[cell.dataset.src] || "";
      const count = Number(counts[source]) || 0;
      cell.classList.toggle("on", count > 0);
      cell.title = `${source} — ${count}`;
    });
  }

  function summaryFromResult(data) {
    const findings = data.findings || [];
    const counts = {};
    findings.forEach((finding) => {
      (finding.sources || []).forEach((source) => {
        counts[source] = (counts[source] || 0) + 1;
      });
    });
    const verified = findings.filter(isVerified).length;
    const toolDurations = (data.tools || []).map((tool) => Number(tool.duration_s) || 0);
    const duration = Number(data.duration_s) || (toolDurations.length ? Math.max(...toolDurations) : 0);
    setSummary(findings.length, verified, duration, counts);
    return { total: findings.length, verified, by_source: counts, duration_s: duration };
  }

  // ------------------------------------------------------------------ intel

  function renderIntel(data) {
    const intel = data?.intel || {};
    const blocks = [];
    const tags = [];

    const phone = intel.phone;
    if (phone) {
      tags.push("телефон");
      const zones = phone.timezones || [];
      const zoneText = zones.length > 1 ? `${zones[0]} +${zones.length - 1}` : zones[0] || "—";
      const rows = [
        ["E.164", phone.e164 || phone.input || "—"],
        ["Страна", [phone.country, phone.region].filter(Boolean).join(" · ") || "—"],
        ...(phone.location ? [["Локация", phone.location]] : []),
        ["Оператор", phone.carrier || "не определён"],
        ["Тип линии", phone.line_type || "—"],
        ["Часовые пояса", zoneText],
      ];
      blocks.push(`<div class="intel-block">
        <div class="intel-block-head"><span class="intel-kicker">Номер</span><span class="intel-flag ${phone.valid ? "ok" : "warn"}">${phone.valid ? "валиден" : "проверь формат"}</span></div>
        <dl class="intel-list">${rows.map(([key, value]) => `<div><dt>${esc(key)}</dt><dd>${esc(value)}</dd></div>`).join("")}</dl>
        ${phone.error ? `<p class="intel-note">${esc(phone.error)}</p>` : ""}
      </div>`);
    }

    const leaks = intel.leaks;
    if (leaks) {
      tags.push("утечки");
      const stealer = leaks.stealer || {};
      const breaches = leaks.breaches || {};
      const hibp = leaks.hibp || {};
      const parts = [];

      if (stealer.status === "ok" && Number(stealer.found) > 0) {
        const items = (stealer.items || []).slice(0, 3).map((item) =>
          `<li>${esc(item.date || "—")} · ${esc(item.computer || "—")} · ${esc(item.family || item.os || "—")}</li>`
        ).join("");
        parts.push(`<div class="intel-line"><span class="intel-source">Hudson Rock</span><b>${Number(stealer.found)}</b><span>записей · ${Number(stealer.services) || 0} сервисов</span></div><ul class="intel-notes">${items}</ul>`);
      } else if (stealer.status === "ok") {
        parts.push(`<div class="intel-line"><span class="intel-source">Hudson Rock</span><span>записей не найдено</span></div>`);
      } else if (stealer.status === "error") {
        parts.push(`<div class="intel-line muted"><span class="intel-source">Hudson Rock</span><span>недоступно</span></div>`);
      }

      if (breaches.status === "ok" && Number(breaches.found) > 0) {
        const sources = (breaches.sources || []).slice(0, 5).map((source) =>
          `<span class="intel-chip">${esc(source.name || "—")}${source.date ? ` · ${esc(source.date)}` : ""}</span>`
        ).join("");
        parts.push(`<div class="intel-line"><span class="intel-source">LeakCheck</span><b>${Number(breaches.found)}</b><span>записей</span></div><div class="intel-chips">${sources}</div>`);
      } else if (breaches.status === "ok") {
        parts.push(`<div class="intel-line"><span class="intel-source">LeakCheck</span><span>совпадений нет</span></div>`);
      } else if (breaches.status === "error") {
        parts.push(`<div class="intel-line muted"><span class="intel-source">LeakCheck</span><span>недоступно</span></div>`);
      }

      if (hibp.status === "no_key") {
        parts.push(`<div class="intel-line muted"><span class="intel-source">HIBP</span><span>нужен API-ключ</span></div>`);
      } else if (hibp.status === "ok") {
        parts.push(`<div class="intel-line"><span class="intel-source">HIBP</span><b>${Number(hibp.found) || 0}</b><span>утечек</span></div>`);
      } else if (hibp.status === "error") {
        parts.push(`<div class="intel-line muted"><span class="intel-source">HIBP</span><span>недоступно</span></div>`);
      }

      blocks.push(`<div class="intel-block">
        <div class="intel-block-head"><span class="intel-kicker">Совпадения</span><span class="intel-flag warn">проверяй вручную</span></div>
        ${parts.join("") || `<p class="intel-note">Источники не ответили.</p>`}
        <p class="intel-note">Совпадение по нику или email может относиться к другому человеку.</p>
      </div>`);
    }

    const panel = $("#intel");
    if (!panel) return;
    if (!blocks.length) {
      panel.classList.add("hidden");
      $("#intel-body").innerHTML = "";
      $("#intel-tag").textContent = "";
      return;
    }
    $("#intel-tag").textContent = tags.join(" + ");
    $("#intel-body").innerHTML = blocks.join("");
    panel.classList.remove("hidden");
  }

  // ------------------------------------------------------------------ results table

  function sourceMatrix(sources, counts = null) {
    return `<span class="source-matrix" aria-label="Источники: ${esc((sources || []).join(", ") || "нет")}">` +
      TOOL_SOURCES.map((source) => {
        const letter = TOOL_LETTERS[source];
        const active = counts ? Number(counts[source]) > 0 : (sources || []).includes(source);
        const title = counts ? `${source} — ${Number(counts[source]) || 0}` : source;
        return `<span class="matrix-cell ${active ? "on" : "off"}" data-src="${letter}" title="${esc(title)}">${letter}</span>`;
      }).join("") +
      "</span>";
  }

  function filteredFindings() {
    const findings = state.result?.findings || [];
    const query = state.filters.q.trim().toLowerCase();
    return findings.filter((finding) => {
      if (state.filters.conf === "verified" && !isVerified(finding)) return false;
      if (state.filters.conf === "unverified" && isVerified(finding)) return false;
      if (state.filters.source !== "all" && !(finding.sources || []).includes(state.filters.source)) return false;
      if (!query) return true;
      const haystack = [
        finding.site,
        finding.url,
        finding.domain,
        (finding.category || []).join(" "),
        (finding.sources || []).join(" "),
        JSON.stringify(finding.ids || {}),
      ].join(" ").toLowerCase();
      return haystack.includes(query);
    });
  }

  function findingMeta(finding) {
    const details = finding.details || {};
    const sherlock = details.Sherlock || {};
    const status = finding.http_status ?? sherlock.http_status ?? null;
    const time = finding.response_time_s ?? sherlock.response_time_s ?? null;
    const mainUrl = finding.url_main || sherlock.url_main || "";
    return { status, time, mainUrl };
  }

  function renderRow(finding, index) {
    const url = safeUrl(finding.url);
    const confidence = finding.confidence || "unverified";
    const note = finding.account_note || "";
    const siteLabel = esc(finding.site || finding.domain || "—");
    const meta = findingMeta(finding);
    const statusLabel = meta.status != null && meta.status !== "" ? String(meta.status) : "—";
    const timeLabel = meta.time != null && meta.time !== ""
      ? `${Number(meta.time).toFixed(2)} с`
      : "—";
    const statusTone = Number(meta.status) >= 400 ? "warn" : "ok";
    const siteTitle = [
      finding.site,
      finding.url,
      meta.mainUrl ? `основная: ${meta.mainUrl}` : "",
    ].filter(Boolean).join(" · ");
    const siteNode = url
      ? `<a class="site-name" href="${esc(url)}" target="_blank" rel="noopener noreferrer" title="${esc(siteTitle)}">${siteLabel}</a>`
      : `<span class="site-name" title="${esc(siteTitle)}">${siteLabel}</span>`;
    const urlCell = url
      ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer" title="${esc(finding.url)}">${esc(displayUrl(finding.url))}<svg class="icon external" aria-hidden="true"><use href="#i-external"></use></svg></a>`
      : `<span title="${esc(finding.url)}">${esc(displayUrl(finding.url))}</span>`;
    const noteCell = note
      ? `<button class="row-action" type="button" data-note="${esc(note)}" title="Открыть заметку аккаунта" aria-label="Открыть заметку аккаунта"><svg class="icon" aria-hidden="true"><use href="#i-note"></use></svg></button>`
      : `<a class="row-action" href="${esc(url || "#")}" target="_blank" rel="noopener noreferrer" aria-label="Открыть профиль"><svg class="icon" aria-hidden="true"><use href="#i-external"></use></svg></a>`;

    return `<tr>
      <td class="col-index">${index + 1}</td>
      <td><span class="site-cell">${siteNode}${finding.nsfw ? `<span class="nsfw-tag">NSFW</span>` : ""}</span></td>
      <td class="url-cell">${urlCell}</td>
      <td class="col-http"><span class="mono status-code" data-tone="${statusTone}">${esc(statusLabel)}</span></td>
      <td class="col-time"><span class="mono">${esc(timeLabel)}</span></td>
      <td class="col-sources">${sourceMatrix(finding.sources || [])}</td>
      <td><span class="confidence" data-conf="${esc(confidence)}"><span class="conf-dot" aria-hidden="true"></span>${esc(CONF_LABELS[confidence] || confidence)}</span></td>
      <td class="col-note">${noteCell}</td>
    </tr>`;
  }

  function showEmpty(title, text, note = "") {
    $("#results-empty").classList.remove("hidden");
    $("#table-wrap").hidden = true;
    $("#empty-title").textContent = title;
    $("#empty-text").textContent = text;
    const noteEl = $(".empty-note");
    if (noteEl) {
      noteEl.innerHTML = note;
      noteEl.classList.toggle("hidden", !note);
    }
  }

  function renderTable() {
    const all = state.result?.findings || [];
    const visible = filteredFindings();
    const tbody = $("#results-body");
    tbody.innerHTML = visible.map(renderRow).join("");
    $("#results-count").textContent = state.result
      ? String(visible.length === all.length ? all.length : `${visible.length} / ${all.length}`)
      : "0";

    if (!state.result) {
      showEmpty(
        "Здесь появится сводка",
        "Введи цель в форме выше и нажми «Запустить». Sherlock, Maigret и Blackbird отвечают за минуту-две, SpiderFoot может идти около десяти, утечки проверяются параллельно.",
        "Готовые заметки складываются в <code>OSINT Hub/Targets</code> и открываются кнопкой сверху."
      );
      return;
    }

    if (all.length === 0) {
      const phone = state.result?.intel?.phone;
      const leaks = state.result?.intel?.leaks;
      const dossier = phone && leaks ? "телефон и утечки" : phone ? "паспорт номера" : "совпадения по утечкам";
      showEmpty(
        phone || leaks ? "Аккаунтов не найдено" : "Ничего не найдено",
        phone || leaks
          ? `Досье цели выше: ${dossier}. Отдельных аккаунтов инструменты не нашли.`
          : "Инструменты завершились без находок. Загляни в журнал событий: возможны блокировки, таймауты или смена разметки сайтов.",
        "Проверь <code>OSINT Hub/Runs</code>: там сохранены команды и логи."
      );
      return;
    }

    if (visible.length === 0) {
      showEmpty(
        "Под фильтры ничего не подходит",
        "Сбрось поиск или выбери «Все», чтобы увидеть полный список.",
        ""
      );
      return;
    }

    $("#results-empty").classList.add("hidden");
    $("#table-wrap").hidden = false;
  }

  // ------------------------------------------------------------------ sherlock

  function renderSherlockRows() {
    const rows = state.result?.sherlock?.rows || [];
    const query = state.sherlock.q.trim().toLowerCase();
    const visible = rows.filter((row) => {
      if (state.sherlock.status !== "all" && row.exists !== state.sherlock.status) return false;
      if (!query) return true;
      return `${row.site} ${row.url} ${row.url_main}`.toLowerCase().includes(query);
    });
    const body = $("#sherlock-body");
    if (!visible.length) {
      body.innerHTML = `<tr><td colspan="6" class="sherlock-empty">Под фильтры ничего не подходит.</td></tr>`;
      return;
    }
    body.innerHTML = visible.map((row) => {
      const url = safeUrl(row.url);
      const main = safeUrl(row.url_main);
      const status = row.exists || "—";
      const http = row.http_status != null && row.http_status !== "" ? String(row.http_status) : "—";
      const time = row.response_time_s != null && row.response_time_s !== ""
        ? `${Number(row.response_time_s).toFixed(2)} с`
        : "—";
      const profile = url
        ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer" title="${esc(row.url)}">${esc(displayUrl(row.url))}</a>`
        : "—";
      const mainLink = main
        ? `<a href="${esc(main)}" target="_blank" rel="noopener noreferrer" title="${esc(row.url_main)}">${esc(displayUrl(row.url_main))}</a>`
        : "—";
      return `<tr>
        <td><span class="site-name" title="${esc(row.site)}">${esc(row.site || "—")}</span></td>
        <td><span class="exists-badge" data-exists="${esc(status)}">${esc(status)}</span></td>
        <td class="col-http"><span class="mono">${esc(http)}</span></td>
        <td class="col-time"><span class="mono">${esc(time)}</span></td>
        <td class="url-cell">${profile}</td>
        <td class="url-cell">${mainLink}</td>
      </tr>`;
    }).join("");
  }

  function renderSherlock(data) {
    const section = $("#sherlock");
    const payload = data?.sherlock;
    const rows = payload?.rows || [];
    if (!section) return;
    if (!rows.length) {
      section.classList.add("hidden");
      $("#sherlock-body").innerHTML = "";
      $("#sherlock-stats").innerHTML = "";
      $("#sherlock-count").textContent = "0";
      return;
    }
    section.classList.remove("hidden");
    $("#sherlock-count").textContent = String(rows.length);
    const counts = payload.status_counts || {};
    const order = ["Claimed", "Available", "Unknown", "WAF", "Illegal"];
    $("#sherlock-stats").innerHTML = order
      .filter((name) => Number(counts[name]) > 0)
      .map((name) => `<span class="sherlock-stat" data-exists="${esc(name)}"><b>${Number(counts[name])}</b>${esc(name)}</span>`)
      .join("");
    renderSherlockRows();
  }

  function resetSherlock() {
    state.sherlock = { q: "", status: "all" };
    const section = $("#sherlock");
    if (!section) return;
    section.classList.add("hidden");
    $("#sherlock-body").innerHTML = "";
    $("#sherlock-stats").innerHTML = "";
    $("#sherlock-count").textContent = "0";
    $("#sherlock-search").value = "";
    $("#sherlock-status").value = "all";
  }

  function renderResult(data) {
    state.result = data;
    const target = data.target || state.scan?.target || "Прогон";
    $("#stage-target").textContent = target;
    $("#stage-subtitle").textContent = `Прогон ${formatDate(data.started)} · тип: ${TYPE_LABELS[data.target_type] || data.target_type || "ник"}`;
    syncInstrumentsFromResult(data);
    summaryFromResult(data);
    renderIntel(data);
    renderSherlock(data);
    renderTable();
    setFiltersEnabled(true);
    if (state.scan) {
      setOpenButtons(state.scan.note_path, state.scan.run_path);
    }
  }

  // ------------------------------------------------------------------ open actions

  function setOpenButtons(notePath, runPath) {
    const note = $("#open-note");
    const run = $("#open-run");
    note.disabled = !notePath;
    run.disabled = !runPath;
    note.dataset.path = notePath || "";
    run.dataset.path = runPath || "";
  }

  async function openKind(kind, path) {
    if (!path) return;
    try {
      await api("/api/open", { method: "POST", body: { kind, path } });
    } catch (error) {
      showAlert("Не удалось открыть", error.message);
    }
  }

  // ------------------------------------------------------------------ console

  function clearConsole() {
    state.eventCount = 0;
    $("#console-count").textContent = "0";
    $("#console-body").innerHTML = `<p class="console-empty">События появятся во время скана.</p>`;
  }

  function eventMessage(event) {
    switch (event.event) {
      case "spawned":
        return "процесс запущен";
      case "scan_start":
        return `скан ${event.target} · ${TYPE_LABELS[event.target_type] || event.target_type}`;
      case "tool_start":
        return `${event.tool}: старт`;
      case "tool_end": {
        const status = event.status === "ok" ? "готово" : event.status;
        const extra = event.error ? ` · ${event.error}` : "";
        const checked = Number(event.checked) || 0;
        const coverage = checked ? ` · ${checked} проверено` : "";
        return `${event.tool}: ${status} · ${formatDuration(event.duration)} · ${event.findings} найдено${coverage}${extra}`;
      }
      case "scan_done":
        return `готово: ${event.total} найдено · ${event.verified} подтверждено`;
      case "scan_cancelled":
        return "скан остановлен";
      case "scan_error":
        return `ошибка: ${event.message}`;
      case "process_exit":
        return `процесс завершился с кодом ${event.code}`;
      case "log":
        return event.message;
      default:
        return event.event;
    }
  }

  function appendConsole(event) {
    const body = $("#console-body");
    if (state.eventCount === 0) body.innerHTML = "";
    state.eventCount += 1;
    const line = document.createElement("div");
    line.className = "log-line";
    line.dataset.level = event.event === "log" ? (event.level || "info") : "event";
    const time = document.createElement("span");
    time.className = "log-time";
    time.textContent = formatTime();
    const message = document.createElement("span");
    message.className = "log-msg";
    message.textContent = eventMessage(event);
    line.append(time, message);
    body.appendChild(line);
    while (body.children.length > 300) body.firstElementChild.remove();
    $("#console-count").textContent = String(state.eventCount);
    if ($("#console").open) body.scrollTop = body.scrollHeight;
  }

  // ------------------------------------------------------------------ live scan

  function resetRunView() {
    state.result = null;
    clearConsole();
    resetSummary();
    resetInstruments();
    renderIntel(null);
    resetSherlock();
    $("#results-body").innerHTML = "";
    $("#results-count").textContent = "0";
    setFiltersEnabled(false);
    setOpenButtons("", "");
    resetFilters();
    showEmpty(
      "Идёт сканирование",
      "Инструменты работают. Ниже появятся объединённые находки, а готовые заметки появятся в Obsidian.",
      "Журнал событий внизу показывает старт и финиш каждого инструмента."
    );
  }

  function attachScan(scan) {
    if (!scan) return;
    closeStream();
    state.scan = scan;
    if (scan.target_type === "auto" || !scan.target_type) {
      scan.target_type = detectType(scan.target);
    }
    prefillForm(scan);
    resetRunView();
    setBusy(true);
    setServerState("работает", "running");
    $("#stage-target").textContent = scan.target || "Сканирование";
    $("#stage-subtitle").textContent = "Инструменты работают параллельно. Результаты появятся по завершении.";
    hideAlert();

    if (scan.started) {
      const elapsed = () => Math.max(0, (Date.now() / 1000) - Number(scan.started));
      if (state.globalTimer) window.clearInterval(state.globalTimer);
      state.globalTimer = window.setInterval(() => {
        if (state.busy) $("#sum-duration").textContent = formatDuration(elapsed());
      }, 1000);
      $("#sum-duration").textContent = formatDuration(elapsed());
    }

    const source = new EventSource(`/api/scan/${scan.id}/events`);
    state.es = source;
    source.onmessage = (message) => {
      let event;
      try {
        event = JSON.parse(message.data);
      } catch {
        return;
      }
      handleEvent(event);
    };
    source.onerror = () => {
      if (state.scan && !state.scan.done) {
        setServerState("связь", "running");
      }
    };
    source.onopen = () => {
      if (state.scan && !state.scan.done) setServerState("работает", "running");
    };
  }

  function closeStream() {
    if (state.es) {
      state.es.close();
      state.es = null;
    }
  }

  async function loadScanResult(id) {
    for (let attempt = 0; attempt < 4; attempt += 1) {
      try {
        return await api(`/api/scan/${id}/result`);
      } catch (error) {
        if (attempt === 3) throw error;
        await new Promise((resolve) => window.setTimeout(resolve, 400));
      }
    }
    return null;
  }

  async function finishScan(event) {
    if (!state.scan) return;
    state.scan.status = "done";
    state.scan.done = true;
    state.scan.note_path = event.note_path || state.scan.note_path || "";
    state.scan.run_path = event.run_path || state.scan.run_path || "";
    state.scan.summary = {
      total: event.total,
      verified: event.verified,
      by_source: event.by_source || {},
      duration_s: event.duration_s,
      wall_duration_s: event.wall_duration_s || 0,
      tools: event.tools || [],
    };
    stopAllTimers();
    closeStream();
    setBusy(false);
    setServerState("готово", "done");
    setOpenButtons(state.scan.note_path, state.scan.run_path);
    setSummary(
      event.total,
      event.verified,
      event.wall_duration_s || event.duration_s,
      event.by_source || {}
    );
    $("#stage-target").textContent = event.target || state.scan.target || "Готово";
    $("#stage-subtitle").textContent = `Прогон завершён · ${formatDate(event.started || state.scan.started)}`;
    hideAlert();

    try {
      const data = await loadScanResult(state.scan.id);
      if (data) {
        renderResult(data);
      }
    } catch (error) {
      showAlert("Скан завершён, но результат не загрузился", error.message);
    }
    scrollToStage();
  }

  function failScan(message, serverText = "ошибка", tone = "error", cancelled = false) {
    if (!state.scan || state.scan.done) return;
    state.scan.status = cancelled ? "cancelled" : "error";
    state.scan.done = true;
    stopAllTimers();
    closeStream();
    setBusy(false);
    setServerState(serverText, tone);
    const failedState = cancelled ? "cancelled" : "error";
    TOOL_KEYS.forEach((key) => {
      const el = instrument(key);
      if (!el) return;
      if (el.dataset.state === "running") {
        el.dataset.state = failedState;
        el.querySelector(".state").textContent = cancelled ? "остановлен" : "ошибка";
      } else if (el.dataset.state === "queued") {
        el.dataset.state = "off";
        el.querySelector(".state").textContent = "не запускался";
      }
    });
    resetSummary();
    renderIntel(null);
    resetSherlock();
    state.result = null;
    $("#results-body").innerHTML = "";
    $("#results-count").textContent = "0";
    setFiltersEnabled(false);
    setOpenButtons("", "");
    $("#stage-subtitle").textContent = cancelled
      ? "Скан остановлен до завершения."
      : "Скан завершился с ошибкой.";
    showEmpty(
      cancelled ? "Скан остановлен" : "Скан не завершён",
      cancelled
        ? "Инструменты прерваны, заметки не создавались. Цель осталась в форме, можно запустить снова."
        : "Подробности в журнале событий и логах инструментов. Попробуй ещё раз или выключи проблемный сканер."
    );
    showAlert(
      cancelled ? "Скан остановлен" : "Скан не завершён",
      cancelled
        ? "Инструменты прерваны до завершения. Заметки не создавались."
        : message || "Подробности в журнале событий и логах инструментов.",
      cancelled ? "warning" : "error"
    );
    scrollToStage();
  }

  function cancelScan() {
    if (!state.scan?.id) return;
    api(`/api/scan/${state.scan.id}/cancel`, { method: "POST" })
      .then(() => {
        if (state.scan && !state.scan.done) {
          appendConsole({ event: "scan_cancelled" });
          failScan("Скан остановлен пользователем.", "остановлен", "idle", true);
        }
      })
      .catch((error) => showAlert("Не удалось остановить", error.message));
  }

  function handleEvent(event) {
    appendConsole(event);
    switch (event.event) {
      case "scan_start":
        if (state.scan) {
          state.scan.target = event.target || state.scan.target;
          state.scan.target_type = event.target_type || state.scan.target_type;
          state.scan.run_id = event.run_id;
          state.scan.started = event.started || state.scan.started;
        }
        $("#stage-target").textContent = event.target || state.scan?.target || "Сканирование";
        $("#stage-subtitle").textContent = `Сканирую ${TYPE_LABELS[event.target_type] || "цель"} · ${MODE_LABELS[state.mode] || "обычный"} режим`;
        break;
      case "tool_start":
        if (state.scan && event.tool) state.scan.target_type = state.scan.target_type || effectiveType();
        startInstrument(toolKey(event.tool));
        break;
      case "tool_end":
        finishInstrument(event);
        break;
      case "scan_done":
        finishScan(event);
        break;
      case "scan_cancelled":
        failScan(event.message || "Скан остановлен.", "остановлен", "idle", true);
        break;
      case "scan_error":
        failScan(event.message || "Неизвестная ошибка.");
        break;
      case "process_exit":
        if (state.scan && !state.scan.done) {
          const details = [event.message, ...(event.stderr || []).slice(-3)].filter(Boolean).join("\n");
          failScan(details || `Процесс завершился с кодом ${event.code}.`);
        }
        break;
      default:
        break;
    }
  }

  // ------------------------------------------------------------------ filters

  function setFiltersEnabled(enabled) {
    $("#search").disabled = !enabled;
    $("#source-filter").disabled = !enabled;
    $$("#confidence-chips .chip").forEach((chip) => {
      chip.disabled = !enabled;
    });
  }

  function resetFilters() {
    state.filters = { q: "", conf: "all", source: "all" };
    $("#search").value = "";
    $("#source-filter").value = "all";
    $$("#confidence-chips .chip").forEach((chip) => {
      chip.classList.toggle("active", chip.dataset.conf === "all");
    });
  }

  function bindFilters() {
    $("#search").addEventListener("input", (event) => {
      state.filters.q = event.target.value;
      renderTable();
    });
    $("#source-filter").addEventListener("change", (event) => {
      state.filters.source = event.target.value;
      renderTable();
    });
    $("#confidence-chips").addEventListener("click", (event) => {
      const chip = event.target.closest(".chip");
      if (!chip) return;
      state.filters.conf = chip.dataset.conf;
      $$("#confidence-chips .chip").forEach((item) => item.classList.toggle("active", item === chip));
      renderTable();
    });
  }

  // ------------------------------------------------------------------ start scan

  async function startScan(event) {
    event.preventDefault();
    if (state.busy) return;
    const target = $("#target").value.trim();
    if (!target) {
      showAlert("Нужна цель", "Введи ник, email, домен или телефон и запусти сканирование.");
      $("#target").focus();
      return;
    }
    if (enabledTools().length === 0) {
      showAlert("Нет инструментов", "Включи хотя бы один сканер.");
      return;
    }
    hideAlert();
    setServerState("запуск", "running");
    try {
      const data = await api("/api/scan", { method: "POST", body: payload() });
      attachScan(data.scan);
    } catch (error) {
      setServerState("ошибка", "error");
      showAlert("Не удалось запустить скан", error.message);
    }
  }

  // ------------------------------------------------------------------ init

  function bind() {
    $("#scan-form").addEventListener("submit", startScan);
    $("#target").addEventListener("input", () => {
      updateTypeUI();
      hideAlert();
    });
    $("#target-type").addEventListener("change", updateTypeUI);
    $("#mode-group").addEventListener("click", (event) => {
      const button = event.target.closest("button[data-mode]");
      if (button) setMode(button.dataset.mode);
    });
    $$('input[data-tool]').forEach((input) => input.addEventListener("change", () => {
      updateRunAvailability();
    }));
    $("#clear-target").addEventListener("click", () => {
      $("#target").value = "";
      updateTypeUI();
      $("#target").focus();
    });
    $("#cancel-button").addEventListener("click", cancelScan);
    $("#open-note").addEventListener("click", () => openKind("note", $("#open-note").dataset.path));
    $("#open-run").addEventListener("click", () => openKind("run", $("#open-run").dataset.path));
    $("#open-vault").addEventListener("click", () => openKind("vault", state.config?.vault || ""));
    $("#alert-close").addEventListener("click", hideAlert);
    $("#console").addEventListener("toggle", () => {
      if ($("#console").open) $("#console-body").scrollTop = $("#console-body").scrollHeight;
    });
    $("#results-body").addEventListener("click", (event) => {
      const button = event.target.closest("[data-note]");
      if (button) openKind("account", button.dataset.note);
    });
    bindFilters();
    $("#sherlock-status").addEventListener("change", (event) => {
      state.sherlock.status = event.target.value;
      renderSherlockRows();
    });
    $("#sherlock-search").addEventListener("input", (event) => {
      state.sherlock.q = event.target.value;
      renderSherlockRows();
    });
    document.addEventListener("keydown", (event) => {
      const tag = (event.target.tagName || "").toLowerCase();
      const typing = tag === "input" || tag === "select" || tag === "textarea";
      if (event.key === "/" && !typing && state.result) {
        event.preventDefault();
        $("#search").focus();
      } else if (event.key === "Escape" && event.target === $("#search")) {
        $("#search").value = "";
        state.filters.q = "";
        renderTable();
        $("#search").blur();
      }
    });
  }

  async function init() {
    bind();
    setMode("normal");
    updateTypeUI();
    resetSummary();
    resetInstruments();
    renderTable();
    try {
      const config = await api("/api/config");
      state.config = config;
      state.toolsAvailable = config.tools_available || {};
      ["sherlock", "maigret", "spiderfoot"].forEach((key) => {
        const input = $(`input[data-tool="${key}"]`);
        if (input && state.toolsAvailable[key] === false) {
          input.checked = false;
          input.disabled = true;
          input.title = "Инструмент не установлен";
        }
      });
      updateTypeUI();
      if (config.active_scan) {
        attachScan(config.active_scan);
      } else {
        setServerState("готов", "idle");
        $("#target").focus();
      }
    } catch (error) {
      setServerState("ошибка", "error");
      showAlert("Сервер не отвечает", error.message);
    }
  }

  init();
})();
