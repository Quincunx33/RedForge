(function () {
  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  const screen = document.getElementById("screen");
  const form = document.getElementById("prompt");
  const line = document.getElementById("line");
  const complete = document.getElementById("complete");
  const chips = document.getElementById("chips");
  const drop = document.getElementById("drop");
  const picker = document.getElementById("picker");
  const phaseEl = document.getElementById("phase");
  const modeEl = document.getElementById("mode");
  const projectEl = document.getElementById("project");
  const countsEl = document.getElementById("counts");
  const linkEl = document.getElementById("link");
  const copyButton = document.getElementById("copy-log");
  const uploadStatus = document.getElementById("upload-status");
  const uploadProgress = document.getElementById("upload-progress");
  const inspector = document.getElementById("inspector");
  const inspectorToggle = document.getElementById("inspector-toggle");
  const workspace = document.getElementById("workspace");
  const inspectorSplitter = document.getElementById("inspector-splitter");
  const inspectorTabs = Array.from(document.querySelectorAll('[role="tablist"] [role="tab"]'));
  const eventPanels = {
    live: document.getElementById("panel-live"),
    source: document.getElementById("panel-source"),
    analysis: document.getElementById("panel-analysis"),
    browser: document.getElementById("panel-browser"),
    findings: document.getElementById("panel-findings"),
  };
  const panelEvents = { source: [], analysis: [], browser: [], findings: [] };
  const MAX_PANEL_EVENTS = 500;

  const term = new Terminal({
    cursorBlink: false,
    disableStdin: true,
    fontFamily: '"IBM Plex Mono", ui-monospace, Menlo, Consolas, monospace',
    fontSize: window.innerWidth < 800 ? 13 : 14,
    lineHeight: 1.35,
    theme: {
      background: "#0c0e11",
      foreground: "#e6e1d6",
      cursor: "#e0a045",
      selectionBackground: "#3a3328",
    },
    scrollback: 4000,
  });
  const fit = new FitAddon();
  term.loadAddon(fit);
  term.open(screen);
  let fitFrame = 0;
  function refitTerminal() {
    if (fitFrame) cancelAnimationFrame(fitFrame);
    fitFrame = requestAnimationFrame(function () {
      fitFrame = 0;
      if (screen.clientWidth <= 0 || screen.clientHeight <= 0) return;
      const buffer = term.buffer.active;
      const previousViewportY = buffer.viewportY;
      const wasAtBottom = previousViewportY >= buffer.baseY - 1;
      try { fit.fit(); } catch (error) { return; }
      if (wasAtBottom) term.scrollToBottom();
      else term.scrollToLine(Math.min(previousViewportY, term.buffer.active.baseY));
    });
  }
  function syncVisualViewport() {
    const viewport = window.visualViewport;
    const height = viewport && viewport.height ? viewport.height : window.innerHeight;
    const offsetTop = viewport ? viewport.offsetTop : 0;
    document.documentElement.style.setProperty("--visual-viewport-height", Math.max(1, height) + "px");
    document.documentElement.style.setProperty("--visual-viewport-offset-top", Math.max(0, offsetTop) + "px");
    refitTerminal();
  }
  syncVisualViewport();
  window.addEventListener("resize", syncVisualViewport, { passive: true });
  if (window.visualViewport) {
    window.visualViewport.addEventListener("resize", syncVisualViewport, { passive: true });
    window.visualViewport.addEventListener("scroll", syncVisualViewport, { passive: true });
  }

  if (typeof ResizeObserver !== "undefined") {
    const resizeObserver = new ResizeObserver(refitTerminal);
    resizeObserver.observe(workspace);
    resizeObserver.observe(screen);
  }

  function selectInspectorTab(tab) {
    inspectorTabs.forEach(function (item) {
      const selected = item === tab;
      item.setAttribute("aria-selected", selected ? "true" : "false");
      item.tabIndex = selected ? 0 : -1;
      document.getElementById(item.getAttribute("aria-controls")).hidden = !selected;
    });
    const activePanel = document.getElementById(tab.getAttribute("aria-controls"));
    requestAnimationFrame(function () {
      activePanel.scrollTop = activePanel.scrollHeight;
      if (activePanel.lastElementChild) activePanel.lastElementChild.scrollIntoView({ block: "end" });
    });
  }

  inspectorTabs.forEach(function (tab, index) {
    tab.addEventListener("click", function () { selectInspectorTab(tab); });
    tab.addEventListener("keydown", function (event) {
      let next = index;
      if (event.key === "ArrowRight") next = (index + 1) % inspectorTabs.length;
      else if (event.key === "ArrowLeft") next = (index - 1 + inspectorTabs.length) % inspectorTabs.length;
      else if (event.key === "Home") next = 0;
      else if (event.key === "End") next = inspectorTabs.length - 1;
      else return;
      event.preventDefault();
      inspectorTabs[next].focus();
      selectInspectorTab(inspectorTabs[next]);
    });
  });

  let inspectorWidth = 44;
  const desktopInspector = window.matchMedia("(min-width: 1001px)");
  function syncInspectorSplitter() {
    inspectorSplitter.hidden = inspector.hidden || !desktopInspector.matches;
    if (!inspectorSplitter.hidden) inspectorSplitter.setAttribute("aria-valuenow", String(Math.round(inspectorWidth)));
  }
  function setInspectorWidthFromPointer(clientX) {
    const bounds = workspace.getBoundingClientRect();
    if (!bounds.width) return;
    const percent = (bounds.right - clientX) / bounds.width * 100;
    inspectorWidth = Math.max(25, Math.min(65, percent));
    inspector.style.flexBasis = inspectorWidth.toFixed(2) + "%";
    inspectorSplitter.setAttribute("aria-valuenow", String(Math.round(inspectorWidth)));
    refitTerminal();
  }
  inspectorSplitter.addEventListener("pointerdown", function (event) {
    if (inspectorSplitter.hidden || event.button !== 0) return;
    inspectorSplitter.setPointerCapture(event.pointerId);
    setInspectorWidthFromPointer(event.clientX);
    event.preventDefault();
  });
  inspectorSplitter.addEventListener("pointermove", function (event) {
    if (inspectorSplitter.hasPointerCapture(event.pointerId)) setInspectorWidthFromPointer(event.clientX);
  });
  inspectorSplitter.addEventListener("pointerup", function (event) {
    if (inspectorSplitter.hasPointerCapture(event.pointerId)) inspectorSplitter.releasePointerCapture(event.pointerId);
  });
  inspectorSplitter.addEventListener("keydown", function (event) {
    let next = inspectorWidth;
    const step = event.shiftKey ? 5 : 2;
    if (event.key === "ArrowLeft") next += step;
    else if (event.key === "ArrowRight") next -= step;
    else if (event.key === "Home") next = 25;
    else if (event.key === "End") next = 65;
    else return;
    event.preventDefault();
    inspectorWidth = Math.max(25, Math.min(65, next));
    inspector.style.flexBasis = inspectorWidth.toFixed(2) + "%";
    inspectorSplitter.setAttribute("aria-valuenow", String(Math.round(inspectorWidth)));
    refitTerminal();
  });
  desktopInspector.addEventListener("change", syncInspectorSplitter);

  function setInspectorOpen(open) {
    inspector.hidden = !open;
    inspectorToggle.setAttribute("aria-expanded", open ? "true" : "false");
    inspectorToggle.textContent = open ? "hide inspector" : "show inspector";
    syncInspectorSplitter();
    refitTerminal();
  }
  inspectorToggle.addEventListener("click", function () { setInspectorOpen(inspector.hidden); });
  document.getElementById("inspector-close").addEventListener("click", function () {
    setInspectorOpen(false);
    inspectorToggle.focus();
  });

  function sendControl(op) {
    if (socket && socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify({ op: op }));
  }
  document.getElementById("pause-run").addEventListener("click", function () { sendControl("pause"); });
  document.getElementById("resume-run").addEventListener("click", function () { sendControl("resume"); });
  document.getElementById("cancel-run").addEventListener("click", function () { sendControl("cancel"); });

  const browserEventTypes = new Set([
    "BROWSER_LAUNCHING", "BROWSER_NAVIGATED", "PAGE_DISCOVERED", "DOM_INSPECTED",
    "FORM_INSPECTED", "FORM_INTERACTION_SKIPPED", "NETWORK_REQUEST", "API_RESPONSE",
    "API_REQUEST_OBSERVED", "API_RESPONSE_OBSERVED", "BROWSER_CONSOLE_ERROR",
    "STORAGE_INSPECTION", "SECURITY_HEADER_OBSERVED", "PAGE_DISCOVERY_FAILED",
    "BROWSER_INSPECTION_CANCELLED",
    "COOKIE_INSPECTION", "SECURITY_CHECK", "SCREENSHOT_CAPTURED", "BROWSER_UNAVAILABLE",
    "BROWSER_CLOSED", "BROWSER_RESPONSE", "NETWORK_REQUEST_BLOCKED", "NETWORK_REQUEST_FAILED",
    "HTTP_PROBE_REQUEST", "HTTP_PROBE_RESPONSE", "HTTP_PROBE_FAILED",
  ]);
  const sourceEventTypes = new Set([
    "FILE_OPENED", "CODE_RANGE_INSPECTED", "FILE_SKIPPED",
    "FILE_ANALYSIS_STARTED", "FILE_ANALYSIS_COMPLETED",
  ]);
  const findingEventTypes = new Set(["FINDING_DETECTED"]);

  function appendEventCard(panel, entry) {
    const followLatest = !panel.hidden && panel.scrollHeight - panel.scrollTop - panel.clientHeight < 96;
    const card = document.createElement("article");
    card.className = "event-card";
    const meta = document.createElement("div");
    meta.className = "event-meta";
    const kind = document.createElement("strong");
    kind.textContent = entry.type;
    const time = document.createElement("time");
    time.textContent = entry.time;
    meta.append(kind, time);
    card.appendChild(meta);

    if ((entry.type === "CODE_RANGE_INSPECTED" || entry.type === "SOURCE_SNIPPET") && entry.data && Array.isArray(entry.data.lines)) {
      const source = document.createElement("div");
      source.className = "source-lines";
      const findingLines = new Set(Array.isArray(entry.data.finding_lines) ? entry.data.finding_lines.map(Number) : []);
      entry.data.lines.forEach(function (lineData) {
        const row = document.createElement("div");
        const lineNo = Number(lineData && lineData.line);
        row.className = "source-line";
        if (Number(entry.data.current_line) === lineNo) row.classList.add("is-current");
        if (findingLines.has(lineNo)) row.classList.add("is-finding");
        const number = document.createElement("span");
        number.className = "source-line-number";
        number.textContent = Number.isFinite(lineNo) ? String(lineNo) : "";
        const text = document.createElement("span");
        text.className = "source-line-text";
        appendHighlightedCode(text, lineData && lineData.text != null ? String(lineData.text) : "");
        row.append(number, text);
        source.appendChild(row);
      });
      card.appendChild(source);
      const path = document.createElement("pre");
      path.className = "event-data";
      path.textContent = [entry.data.path, entry.data.language, entry.data.engine,
        entry.data.start_line != null ? "lines " + entry.data.start_line + "–" + entry.data.end_line : ""]
        .filter(Boolean).map(String).join(" · ");
      if (path.textContent) card.appendChild(path);
    } else {
      const payload = document.createElement("pre");
      payload.className = "event-data";
      try { payload.textContent = JSON.stringify(entry.data, null, 2); }
      catch (error) { payload.textContent = String(entry.data); }
      card.appendChild(payload);
      if (entry.type === "SCREENSHOT_CAPTURED" && typeof entry.data.url === "string") {
        try {
          const screenshotUrl = new URL(entry.data.url, window.location.origin);
          if (screenshotUrl.origin === window.location.origin && screenshotUrl.pathname.startsWith("/api/reports/")) {
            const image = document.createElement("img");
            image.className = "event-screenshot";
            image.alt = "Captured loopback preview screenshot";
            image.loading = "lazy";
            image.src = screenshotUrl.href;
            card.appendChild(image);
          }
        } catch (error) {}
      }
    }
    panel.appendChild(card);
    if (followLatest) {
      panel.scrollTop = panel.scrollHeight;
      card.scrollIntoView({ block: "end" });
    }
  }

  function appendHighlightedCode(container, sourceLine) {
    const tokenPattern = /(\/\/.*|#.*|\/\*.*?\*\/|<!--.*?-->|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|\b(?:async|await|class|const|def|elif|else|export|false|for|from|function|if|import|in|let|new|null|return|self|true|try|var|while|yield)\b|\b\d+(?:\.\d+)?\b)/g;
    let cursor = 0;
    let match;
    while ((match = tokenPattern.exec(sourceLine)) !== null) {
      if (match.index > cursor) container.appendChild(document.createTextNode(sourceLine.slice(cursor, match.index)));
      const token = document.createElement("span");
      token.textContent = match[0];
      token.className = /^(\/\/|#|\/\*|<!--)/.test(match[0]) ? "syntax-comment" :
        (/^["'`]/.test(match[0]) ? "syntax-string" :
          (/^\d/.test(match[0]) ? "syntax-number" : "syntax-keyword"));
      container.appendChild(token);
      cursor = match.index + match[0].length;
    }
    if (cursor < sourceLine.length) container.appendChild(document.createTextNode(sourceLine.slice(cursor)));
  }

  function receiveStructuredEvent(message) {
    if (!message || typeof message.type !== "string" || !message.data || typeof message.data !== "object") return;
    const type = message.type;
    const category = sourceEventTypes.has(type) ? "source" :
      (browserEventTypes.has(type) ? "browser" : (findingEventTypes.has(type) ? "findings" : "analysis"));
    const panel = eventPanels[category];
    const entries = panelEvents[category];
    const entry = { type: type, data: message.data, time: clock() };
    const empty = panel.querySelector(".empty-state");
    if (empty) empty.remove();
    entries.push(entry);
    if (entries.length > MAX_PANEL_EVENTS) {
      entries.shift();
      if (panel.firstElementChild) panel.firstElementChild.remove();
    }
    appendEventCard(panel, entry);
  }

  const commands = [
    "help", "version", "status", "limitations", "tools",
    "demo load harbor", "demo load ledger", "import",
    "project list", "project info", "project files", "project routes",
    "audit --full", "audit --sast", "audit --secrets", "audit --dependencies", "audit --configuration",
    "findings", "findings --severity critical", "findings --severity high",
    "mode passive", "mode active", "mode lab",
    "authorize I_AUTHORIZE_THIS_TARGET",
    "deploy --limbo", "deploy status", "deploy stop",
    "pentest --passive", "pentest --active",
    "pentest --category web", "pentest --category api", "pentest --category auth",
    "report --phase source --format html",
    "report --phase final --format json",
    "report --phase final --format pdf",
    "sessions", "cleanup", "clear", "cancel", "exit",
  ];
  ["help", "demo load harbor", "audit --full", "findings", "deploy --limbo", "pentest --passive", "report --phase final --format html"].forEach(function (command) {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = command;
    button.addEventListener("click", function () { submit(command); });
    chips.appendChild(button);
  });

  let history = [];
  let historyAt = -1;
  let socket = null;
  let progress = false;
  let selected = 0;
  let retryTimer = null;
  let uploadActive = false;
  let lastProgressMark = -10;
  let auditActive = false;
  let lastAuditPercent = 0;
  let lastAuditBucket = -10;
  let lastAuditStage = "";
  const transcript = [];
  const MAX_TRANSCRIPT_LINES = 4000;

  function stripAnsi(value) {
    return String(value).replace(/\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1B\\))/g, "");
  }

  function clock() {
    return new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function remember(text) {
    transcript.push(text);
    if (transcript.length > MAX_TRANSCRIPT_LINES) transcript.splice(0, transcript.length - MAX_TRANSCRIPT_LINES);
    copyButton.disabled = transcript.length === 0;
  }

  function write(text) {
    if (progress) {
      term.write("\r\n");
      progress = false;
    }
    term.write(String(text).replace(/\n/g, "\r\n"));
  }

  function appendLiveLog(text, stamp) {
    const panel = eventPanels.live;
    const empty = panel.querySelector(".empty-state");
    if (empty) empty.remove();
    const followLatest = !panel.hidden && panel.scrollHeight - panel.scrollTop - panel.clientHeight < 96;
    const card = document.createElement("article");
    card.className = "event-card live-log-card";
    const meta = document.createElement("div");
    meta.className = "event-meta";
    const label = document.createElement("strong");
    label.textContent = "LOG";
    const time = document.createElement("time");
    time.textContent = stamp;
    meta.append(label, time);
    const payload = document.createElement("pre");
    payload.className = "event-data";
    payload.textContent = text;
    card.append(meta, payload);
    panel.appendChild(card);
    while (panel.querySelectorAll(".live-log-card").length > MAX_PANEL_EVENTS) {
      const first = panel.querySelector(".live-log-card");
      if (!first) break;
      first.remove();
    }
    if (followLatest) {
      panel.scrollTop = panel.scrollHeight;
      card.scrollIntoView({ block: "end" });
    }
  }

  function outputLine(value) {
    const rawLines = String(value).replace(/\r/g, "").split("\n");
    rawLines.forEach(function (raw) {
      if (!raw) return;
      const stamp = clock();
      const clean = stripAnsi(raw);
      remember("[" + stamp + "] " + clean);
      appendLiveLog(clean, stamp);
      write("\x1b[38;2;141;136;124m[" + stamp + "]\x1b[0m " + raw + "\r\n");
    });
  }

  function clearTranscript() {
    transcript.length = 0;
    copyButton.disabled = true;
    eventPanels.live.replaceChildren();
    const empty = document.createElement("p");
    empty.className = "empty-state";
    empty.textContent = "No terminal output yet.";
    eventPanels.live.appendChild(empty);
  }

  function clearTerminal() {
    term.clear();
    progress = false;
    clearTranscript();
  }

  function renderProgress(percent, label, category) {
    let pct = Math.max(0, Math.min(100, Number(percent) || 0));
    const text = String(label || "working");
    if (category === "audit") {
      pct = Math.max(lastAuditPercent, pct);
      lastAuditPercent = pct;
      const complete = /audit complete/i.test(text);
      const match = text.match(/^(sast|secrets|dependencies|configuration|mobile|cloud|binary|database|server|wireless)\b/i);
      const stage = complete ? "complete" : (match ? match[1].toUpperCase() + " scan" : "Source scan");
      const fileMatch = text.match(/^(sast|secrets)\s+(.+)$/i);
      uploadProgress.hidden = false;
      uploadProgress.value = complete ? 100 : pct;
      if (complete) {
        if (progress) term.write("\r\n");
        progress = false;
        uploadProgress.hidden = true;
        auditActive = false;
        setUploadStatus("Audit complete · review findings in terminal", "ok");
        outputLine("Full source audit complete.");
        lastAuditPercent = 100;
        return;
      }
      if (fileMatch) {
        const safePath = fileMatch[2].replace(/[\u0000-\u001f\u007f-\u009f]/g, function (char) {
          return "\\x" + char.charCodeAt(0).toString(16).padStart(2, "0");
        });
        setUploadStatus("Audit " + pct + "% · " + stage + " · " + safePath);
        outputLine("Scanning file · " + stage + " · " + safePath);
        return;
      }
      setUploadStatus("Audit " + pct + "% · " + stage);
      const bucket = Math.floor(pct / 10) * 10;
      if (stage !== lastAuditStage || bucket >= lastAuditBucket + 10) {
        outputLine("Audit " + pct + "% · " + stage);
        lastAuditStage = stage;
        lastAuditBucket = bucket;
      }
      return;
    }
    const width = 24;
    const filled = Math.round((pct / 100) * width);
    const bar = "\u2588".repeat(filled) + "\u2591".repeat(width - filled);
    term.write("\r\x1b[2K\x1b[38;2;224;160;69m" + bar + " " + pct + "%  " + text + "\x1b[0m");
    progress = true;
    if (pct >= lastProgressMark + 10 || pct === 100) {
      remember("[" + clock() + "] " + (category ? category + " · " : "") + pct + "% · " + text);
      lastProgressMark = Math.floor(pct / 10) * 10;
    }
  }

  function setUploadStatus(text, tone) {
    uploadStatus.textContent = text;
    uploadStatus.style.color = tone === "error" ? "var(--crit)" : (tone === "ok" ? "var(--phosphor)" : "var(--muted)");
  }

  function openPicker() {
    if (uploadActive) return;
    picker.value = "";
    try {
      if (typeof picker.showPicker === "function") picker.showPicker();
      else picker.click();
    } catch (error) {
      picker.click();
    }
  }

  function connect() {
    const protocol = location.protocol === "https:" ? "wss" : "ws";
    socket = new WebSocket(protocol + "://" + location.host + "/ws");
    linkEl.textContent = "connecting";
    linkEl.dataset.state = "off";
    socket.addEventListener("open", function () {
      linkEl.textContent = "live";
      linkEl.dataset.state = "on";
      if (retryTimer) clearTimeout(retryTimer);
      retryTimer = null;
    });
    socket.addEventListener("close", function (event) {
      const atCapacity = event.code === 1013;
      linkEl.textContent = atCapacity ? "at capacity" : "reconnecting";
      linkEl.dataset.state = "off";
      const retryDelay = atCapacity ? 10000 : 2500;
      if (atCapacity) outputLine("Server is full; waiting 10 seconds before retrying.");
      else outputLine("Console connection closed; reconnecting…");
      if (!retryTimer) retryTimer = setTimeout(connect, retryDelay);
    });
    socket.addEventListener("error", function () {
      linkEl.textContent = "connection issue";
      linkEl.dataset.state = "off";
    });
    socket.addEventListener("message", function (event) {
      let message;
      try { message = JSON.parse(event.data); } catch (err) { return; }
      if (message.op === "event") {
        receiveStructuredEvent(message);
      } else if (message.op === "line") {
        outputLine(message.text);
        const clean = stripAnsi(message.text);
        if (/starting automatic full source audit|source audit started/i.test(clean)) {
          if (!auditActive) {
            lastAuditPercent = 0;
            lastAuditBucket = -10;
            lastAuditStage = "";
          }
          auditActive = true;
          setUploadStatus("Imported · automatic full audit running");
        } else if (/audit complete/i.test(clean)) {
          setUploadStatus("Audit complete · review findings in terminal", "ok");
          uploadProgress.hidden = true;
        } else if (/automatic full source audit failed|critical|failed|refused/i.test(clean)) {
          if (/automatic full source audit failed/i.test(clean)) {
            auditActive = false;
            uploadProgress.hidden = true;
            setUploadStatus("Automatic audit failed · see terminal", "error");
          }
        } else if (/imported .*file/i.test(clean)) {
          setUploadStatus("Imported safely · starting full audit");
        }
      } else if (message.op === "progress") {
        const label = message.label || "Working";
        if (/upload/i.test(label)) {
          uploadProgress.hidden = false;
          uploadProgress.value = Math.max(0, Math.min(100, Number(message.percent) || 0));
          renderProgress(message.percent, label, "upload");
        } else if (auditActive || /audit complete/i.test(label)) {
          renderProgress(message.percent, label, "audit");
        } else {
          renderProgress(message.percent, label, "progress");
        }
      } else if (message.op === "status") {
        phaseEl.textContent = message.phase || "idle";
        modeEl.textContent = message.mode || "passive";
        projectEl.textContent = message.project || "no project";
        const counts = message.counts || {};
        countsEl.textContent = "c" + (counts.critical || 0) + " h" + (counts.high || 0) + " m" + (counts.medium || 0) + " l" + (counts.low || 0);
      } else if (message.op === "clear") {
        clearTerminal();
      } else if (message.op === "import") {
        openPicker();
      } else if (message.op === "report" && message.url) {
        outputLine("Report ready: " + message.format + " · " + message.url);
        window.open(message.url, "_blank", "noopener");
      } else if (message.op === "bye") {
        outputLine("Session closed.");
      }
    });
  }

  function submit(command) {
    const text = command.trim();
    if (!text) return;
    hideComplete();
    history.unshift(text);
    history = history.slice(0, 80);
    historyAt = -1;
    line.value = "";
    outputLine("redforge> " + text);
    if (text === "import") {
      openPicker();
      return;
    }
    if (text === "clear") {
      if (socket && socket.readyState === 1) socket.send(JSON.stringify({ op: "command", line: text }));
      return;
    }
    if (!socket || socket.readyState !== 1) {
      outputLine("Not connected. Wait for the live indicator and try again.");
      return;
    }
    socket.send(JSON.stringify({ op: "command", line: text }));
  }

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    const chosen = complete.querySelector('[aria-selected="true"]');
    if (!complete.hidden && chosen) {
      line.value = chosen.dataset.command;
      hideComplete();
      return;
    }
    submit(line.value);
  });

  line.addEventListener("keydown", function (event) {
    if (event.key === "ArrowUp") {
      event.preventDefault();
      if (!history.length) return;
      historyAt = Math.min(history.length - 1, historyAt + 1);
      line.value = history[historyAt];
    } else if (event.key === "ArrowDown") {
      event.preventDefault();
      if (historyAt <= 0) {
        historyAt = -1;
        line.value = "";
        return;
      }
      historyAt -= 1;
      line.value = history[historyAt];
    } else if (event.key === "Tab") {
      event.preventDefault();
      const matches = matchesFor(line.value);
      if (matches.length === 1) {
        line.value = matches[0];
        hideComplete();
      } else showComplete(matches);
    } else if (event.key === "Escape") {
      hideComplete();
    } else if (event.key.toLowerCase() === "c" && event.ctrlKey) {
      event.preventDefault();
      if (socket && socket.readyState === 1) socket.send(JSON.stringify({ op: "cancel" }));
    }
  });

  line.addEventListener("input", function () {
    const matches = matchesFor(line.value);
    if (line.value && matches.length && matches[0] !== line.value) showComplete(matches.slice(0, 8));
    else hideComplete();
  });

  function matchesFor(value) {
    const text = value.toLowerCase();
    return commands.filter(function (command) { return command.startsWith(text); });
  }

  function showComplete(matches) {
    complete.replaceChildren();
    if (!matches.length) {
      complete.hidden = true;
      return;
    }
    selected = 0;
    matches.forEach(function (command, index) {
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = command;
      button.dataset.command = command;
      button.setAttribute("aria-selected", index === 0 ? "true" : "false");
      button.addEventListener("click", function () {
        line.value = command;
        hideComplete();
        line.focus();
      });
      complete.appendChild(button);
    });
    complete.hidden = false;
  }

  function hideComplete() {
    complete.hidden = true;
    complete.replaceChildren();
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
    return (bytes / (1024 * 1024)).toFixed(1) + " MB";
  }

  function upload(fileList) {
    const files = Array.from(fileList || []);
    if (!files.length) return;
    if (!socket || socket.readyState !== WebSocket.OPEN) {
      setUploadStatus("Console is connecting; wait for live status.", "error");
      outputLine("Upload not sent because the console is not connected.");
      return;
    }
    if (uploadActive) return;
    const totalBytes = files.reduce(function (sum, file) { return sum + file.size; }, 0);
    if (totalBytes > 32 * 1024 * 1024) {
      setUploadStatus("Upload limit is 32 MB; choose a smaller ZIP or fewer files.", "error");
      outputLine("Upload refused: total size exceeds 32 MB.");
      return;
    }

    const body = new FormData();
    files.forEach(function (file) {
      body.append("files", file, file.webkitRelativePath || file.name);
    });
    const rootName = (files[0].webkitRelativePath || files[0].name).split("/")[0];
    body.append("name", rootName.replace(/\.zip$/i, "") || "project");

    uploadActive = true;
    auditActive = false;
    lastAuditPercent = 0;
    lastAuditBucket = -10;
    lastAuditStage = "";
    picker.disabled = true;
    uploadProgress.hidden = false;
    uploadProgress.value = 0;
    lastProgressMark = -10;
    setUploadStatus("Uploading " + files.length + " file(s)…");
    outputLine("Upload started · " + files.length + " file(s) · " + formatBytes(totalBytes) + ".");
    outputLine("Safe import · server-side code stays stopped; passive Playwright may execute client assets in restricted Chromium with off-origin HTTP(S) blocked.");

    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/import", true);
    xhr.setRequestHeader("x-csrf-token", csrf);
    xhr.upload.addEventListener("progress", function (event) {
      if (!event.lengthComputable) return;
      const percent = Math.round(event.loaded / event.total * 100);
      uploadProgress.value = percent;
      setUploadStatus("Uploading " + percent + "%");
      renderProgress(percent, "upload", "upload");
    });
    xhr.addEventListener("load", function () {
      uploadActive = false;
      picker.disabled = false;
      let result = {};
      try { result = JSON.parse(xhr.responseText); } catch (error) { /* use generic status */ }
      if (xhr.status >= 200 && xhr.status < 300 && result.accepted) {
        uploadProgress.value = 100;
        setUploadStatus("Upload complete · importing, then full audit starts", "ok");
        outputLine("Upload received by RedForge. Safe import is starting; full source audit follows automatically.");
      } else {
        uploadProgress.hidden = true;
        const detail = result.error || ("Upload failed · HTTP " + xhr.status + ".");
        setUploadStatus(detail, "error");
        outputLine(detail);
      }
    });
    xhr.addEventListener("error", function () {
      uploadActive = false;
      picker.disabled = false;
      uploadProgress.hidden = true;
      setUploadStatus("Network error while uploading; check connection and retry.", "error");
      outputLine("Network error while uploading.");
    });
    xhr.addEventListener("abort", function () {
      uploadActive = false;
      picker.disabled = false;
      uploadProgress.hidden = true;
      setUploadStatus("Upload cancelled.", "error");
      outputLine("Upload cancelled.");
    });
    xhr.send(body);
  }

  async function copyLog() {
    if (!transcript.length) return;
    const text = transcript.join("\n");
    try {
      await navigator.clipboard.writeText(text);
    } catch (error) {
      const helper = document.createElement("textarea");
      helper.value = text;
      helper.setAttribute("readonly", "");
      helper.style.position = "fixed";
      helper.style.opacity = "0";
      document.body.appendChild(helper);
      helper.select();
      document.execCommand("copy");
      helper.remove();
    }
    const oldText = copyButton.textContent;
    copyButton.textContent = "copied";
    setTimeout(function () { copyButton.textContent = oldText; }, 1300);
  }

  copyButton.addEventListener("click", copyLog);
  picker.addEventListener("change", function () {
    if (picker.files && picker.files.length) upload(picker.files);
    picker.value = "";
  });

  ["dragenter", "dragover"].forEach(function (name) {
    window.addEventListener(name, function (event) {
      event.preventDefault();
      drop.hidden = false;
    });
  });
  window.addEventListener("dragleave", function (event) {
    if (event.target === drop || event.target === document.documentElement) drop.hidden = true;
  });
  window.addEventListener("drop", function (event) {
    event.preventDefault();
    drop.hidden = true;
    if (event.dataTransfer && event.dataTransfer.files) upload(event.dataTransfer.files);
  });

  setInterval(function () {
    if (socket && socket.readyState === 1) socket.send(JSON.stringify({ op: "ping" }));
  }, 25000);

  screen.addEventListener("click", function () { line.focus(); });
  connect();
  line.focus();
})();
