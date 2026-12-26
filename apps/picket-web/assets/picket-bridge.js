// Picket Browser Terminal (TerminalWsFrame 0x00/0x01/0x02), SFTP Upload & Asciinema v2 Replay Bridge
(function () {
  if (window.PicketBridge) return;

  const sessions = new Map();
  const textEnc = new TextEncoder();
  const textDec = new TextDecoder("utf-8", { fatal: false });

  function buildWsUrl(path) {
    if (path.startsWith("ws://") || path.startsWith("wss://")) return path;
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    return `${proto}//${window.location.host}${path}`;
  }

  function encodeDataFrame(str) {
    const payload = textEnc.encode(str);
    const frame = new Uint8Array(1 + payload.length);
    frame[0] = 0x00;
    frame.set(payload, 1);
    return frame.buffer;
  }

  function encodeResizeFrame(cols, rows) {
    const buf = new ArrayBuffer(5);
    const view = new DataView(buf);
    view.setUint8(0, 0x01);
    view.setUint16(1, Math.max(20, Math.min(400, cols)), false);
    view.setUint16(3, Math.max(5, Math.min(200, rows)), false);
    return buf;
  }

  function stripAnsi(s) {
    return s.replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "").replace(/\x1b\][^\x07]*\x07/g, "");
  }

  function emitControl(containerId, signal) {
    window.dispatchEvent(
      new CustomEvent("picket-terminal-control", {
        detail: { containerId, signal },
      })
    );
  }

  function mountTerminal(containerId, wsPath, readOnly) {
    unmountTerminal(containerId);
    const el = document.getElementById(containerId);
    if (!el) return;
    el.innerHTML = "";

    const ws = new WebSocket(buildWsUrl(wsPath));
    ws.binaryType = "arraybuffer";

    let writer = null;
    let cleanup = () => {};

    if (typeof window.Terminal === "function") {
      const term = new window.Terminal({
        cursorBlink: !readOnly,
        disableStdin: !!readOnly,
        fontFamily: '"JetBrains Mono", "Fira Code", monospace',
        fontSize: 13,
        theme: {
          background: "#05080f",
          foreground: "#e2e8f0",
          cursor: "#10b981",
          selectionBackground: "rgba(16, 185, 129, 0.3)",
        },
      });
      let fitAddon = null;
      if (window.FitAddon && typeof window.FitAddon.FitAddon === "function") {
        fitAddon = new window.FitAddon.FitAddon();
        term.loadAddon(fitAddon);
      }
      term.open(el);
      if (fitAddon) {
        try { fitAddon.fit(); } catch (_) {}
      }

      if (!readOnly) {
        term.onData((data) => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(encodeDataFrame(data));
          }
        });
        term.onResize(({ cols, rows }) => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(encodeResizeFrame(cols, rows));
          }
        });
      }

      const ro = new ResizeObserver(() => {
        if (fitAddon) {
          try { fitAddon.fit(); } catch (_) {}
        }
      });
      ro.observe(el);

      writer = (chunk) => term.write(chunk);
      cleanup = () => {
        ro.disconnect();
        term.dispose();
      };
    } else {
      // Zero-dependency fallback terminal renderer (works 100% air-gapped without CDN)
      const pre = document.createElement("pre");
      pre.className = "pk-term-fallback-out";
      el.appendChild(pre);

      if (!readOnly) {
        const bar = document.createElement("div");
        bar.className = "pk-term-fallback-bar";
        const input = document.createElement("input");
        input.className = "pk-input pk-mono";
        input.placeholder = "Type command and press Enter (binary WebSocket 0x00)...";
        const sendBtn = document.createElement("button");
        sendBtn.className = "pk-btn pk-btn-primary pk-btn-sm";
        sendBtn.textContent = "Send";

        const sendLine = () => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(encodeDataFrame(input.value + "\r"));
            input.value = "";
          }
        };
        input.addEventListener("keydown", (e) => {
          if (e.key === "Enter") {
            e.preventDefault();
            sendLine();
          }
        });
        sendBtn.addEventListener("click", sendLine);
        bar.appendChild(input);
        bar.appendChild(sendBtn);
        el.appendChild(bar);
      }

      writer = (chunk) => {
        const str = typeof chunk === "string" ? chunk : textDec.decode(chunk, { stream: true });
        pre.textContent += stripAnsi(str);
        pre.scrollTop = pre.scrollHeight;
      };
      cleanup = () => {
        el.innerHTML = "";
      };
    }

    ws.onopen = () => {
      if (!readOnly) {
        ws.send(encodeResizeFrame(120, 36));
      }
    };

    ws.onmessage = (ev) => {
      if (ev.data instanceof ArrayBuffer) {
        const bytes = new Uint8Array(ev.data);
        if (bytes.length === 0) return;
        const tag = bytes[0];
        const body = bytes.subarray(1);
        if (tag === 0x00) {
          writer(body);
        } else if (tag === 0x02) {
          try {
            const sig = JSON.parse(textDec.decode(body));
            emitControl(containerId, sig);
            if (sig.type === "session_terminated") {
              writer(`\r\n\x1b[1;31m[PICKET] Disconnected: ${sig.reason || "terminated"}\x1b[0m\r\n`);
            } else if (sig.type === "error") {
              writer(`\r\n\x1b[1;31m[PICKET ERROR] ${sig.message || "error"}\x1b[0m\r\n`);
            }
          } catch (_) {}
        }
      } else if (typeof ev.data === "string") {
        writer(ev.data);
      }
    };

    ws.onclose = () => {
      writer("\r\n[Connection closed]\r\n");
    };

    sessions.set(containerId, { ws, cleanup });
  }

  function unmountTerminal(containerId) {
    const existing = sessions.get(containerId);
    if (!existing) return;
    try { existing.ws.close(); } catch (_) {}
    try { existing.cleanup(); } catch (_) {}
    sessions.delete(containerId);
  }

  async function apiRequest(method, url, jsonBody) {
    const opts = {
      method,
      credentials: "include",
      headers: {},
    };
    if (jsonBody !== null && jsonBody !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = typeof jsonBody === "string" ? jsonBody : JSON.stringify(jsonBody);
    }
    const resp = await fetch(url, opts);
    const text = await resp.text();
    let parsed = null;
    try { parsed = text ? JSON.parse(text) : null; } catch (_) {}
    return {
      ok: resp.ok,
      status: resp.status,
      text,
      json: parsed,
    };
  }

  async function uploadSftpFile(assetId, accountId, dirPath, inputId) {
    const input = document.getElementById(inputId);
    if (!input || !input.files || input.files.length === 0) {
      return { ok: false, error: "Please select a file first" };
    }
    const fd = new FormData();
    for (const file of input.files) {
      fd.append("file", file, file.name);
    }
    const url = `/api/v1/sftp/${assetId}/${accountId}/upload?path=${encodeURIComponent(dirPath)}`;
    const resp = await fetch(url, {
      method: "POST",
      credentials: "include",
      body: fd,
    });
    const text = await resp.text();
    input.value = "";
    return { ok: resp.ok, status: resp.status, text };
  }

  function renderCastAtTime(containerId, castText, uptoSec) {
    const el = document.getElementById(containerId);
    if (!el) return 0;
    const lines = (castText || "").split("\n").filter((l) => l.trim().length > 0);
    if (lines.length === 0) {
      el.textContent = "(Empty recording)";
      return 0;
    }
    let maxSec = 0;
    let out = "";
    for (let i = 1; i < lines.length; i++) {
      try {
        const ev = JSON.parse(lines[i]);
        if (Array.isArray(ev) && ev.length >= 3) {
          const ts = Number(ev[0]) || 0;
          if (ts > maxSec) maxSec = ts;
          if (ev[1] === "o" && ts <= uptoSec) {
            out += String(ev[2]);
          }
        }
      } catch (_) {}
    }
    el.textContent = stripAnsi(out);
    el.scrollTop = el.scrollHeight;
    return maxSec;
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (_) {
      return false;
    }
  }

  window.PicketBridge = {
    mountTerminal,
    unmountTerminal,
    apiRequest,
    uploadSftpFile,
    renderCastAtTime,
    copyText,
  };
})();
