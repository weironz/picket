// Picket Offline xterm.js + TerminalWsFrame (0x00/0x01/0x02) + SFTP Upload + Asciinema v2 Truecolor Replay Bridge
(function () {
  if (window.PicketBridge) return;

  const sessions = new Map();
  const replayTerms = new Map();
  const textEnc = new TextEncoder();
  const textDec = new TextDecoder("utf-8", { fatal: false });

  const XTERM_THEME_DARK = {
    background: "#05080f",
    foreground: "#e2e8f0",
    cursor: "#10b981",
    cursorAccent: "#05080f",
    selectionBackground: "rgba(16, 185, 129, 0.32)",
    black: "#0f172a",
    red: "#f87171",
    green: "#34d399",
    yellow: "#fbbf24",
    blue: "#60a5fa",
    magenta: "#c084fc",
    cyan: "#22d3ee",
    white: "#e2e8f0",
    brightBlack: "#475569",
    brightRed: "#fca5a5",
    brightGreen: "#6ee7b7",
    brightYellow: "#fde047",
    brightBlue: "#93c5fd",
    brightMagenta: "#d8b4fe",
    brightCyan: "#67e8f9",
    brightWhite: "#f8fafc",
  };

  const XTERM_THEME_LIGHT = {
    background: "#f8fafc",
    foreground: "#0f172a",
    cursor: "#059669",
    cursorAccent: "#f8fafc",
    selectionBackground: "rgba(5, 150, 105, 0.22)",
    black: "#0f172a",
    red: "#dc2626",
    green: "#059669",
    yellow: "#b45309",
    blue: "#0284c7",
    magenta: "#7c3aed",
    cyan: "#0e7490",
    white: "#cbd5e1",
    brightBlack: "#475569",
    brightRed: "#ef4444",
    brightGreen: "#10b981",
    brightYellow: "#d97706",
    brightBlue: "#2563eb",
    brightMagenta: "#9333ea",
    brightCyan: "#0891b2",
    brightWhite: "#334155",
  };

  const THEME_STORAGE_KEY = "picket_theme";
  const DENSITY_STORAGE_KEY = "picket_density";

  function getStoredTheme() {
    try {
      const v = window.localStorage.getItem(THEME_STORAGE_KEY);
      if (v === "light" || v === "dark" || v === "system") return v;
    } catch (_) {}
    return "light";
  }

  function resolveTheme(mode) {
    if (mode === "system") {
      try {
        return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
      } catch (_) {
        return "light";
      }
    }
    return mode === "dark" ? "dark" : "light";
  }

  function getXtermTheme() {
    return resolveTheme(getStoredTheme()) === "dark" ? XTERM_THEME_DARK : XTERM_THEME_LIGHT;
  }

  function getStoredDensity() {
    try {
      const v = window.localStorage.getItem(DENSITY_STORAGE_KEY);
      if (v === "compact" || v === "comfortable") return v;
    } catch (_) {}
    return "comfortable";
  }

  function syncLiveTerminalThemes(xtermTheme) {
    sessions.forEach((s) => {
      if (s && s.term && s.term.options) {
        s.term.options.theme = xtermTheme;
      }
    });
    replayTerms.forEach((entry) => {
      if (entry && entry.term && entry.term.options) {
        entry.term.options.theme = xtermTheme;
      }
    });
  }

  function applyTheme(modeOverride) {
    const mode = modeOverride || getStoredTheme();
    const resolved = resolveTheme(mode);
    document.documentElement.setAttribute("data-theme", resolved);
    document.documentElement.setAttribute("data-density", getStoredDensity());
    syncLiveTerminalThemes(resolved === "dark" ? XTERM_THEME_DARK : XTERM_THEME_LIGHT);
    return resolved;
  }

  function setTheme(mode) {
    const valid = mode === "dark" || mode === "system" ? mode : "light";
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, valid);
    } catch (_) {}
    return applyTheme(valid);
  }

  function setDensity(density) {
    const valid = density === "compact" ? "compact" : "comfortable";
    try {
      window.localStorage.setItem(DENSITY_STORAGE_KEY, valid);
    } catch (_) {}
    document.documentElement.setAttribute("data-density", valid);
    return valid;
  }

  try {
    const mql = window.matchMedia("(prefers-color-scheme: dark)");
    if (mql && typeof mql.addEventListener === "function") {
      mql.addEventListener("change", () => {
        if (getStoredTheme() === "system") applyTheme("system");
      });
    }
  } catch (_) {}

  window.PicketTheme = {
    get: getStoredTheme,
    resolved: () => resolveTheme(getStoredTheme()),
    set: setTheme,
    apply: applyTheme,
    getDensity: getStoredDensity,
    setDensity,
  };
  applyTheme();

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

  async function waitForXterm(maxMs) {
    const deadline = Date.now() + (maxMs || 1500);
    while (typeof window.Terminal !== "function" && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 40));
    }
    return typeof window.Terminal === "function";
  }

  async function mountTerminal(containerId, wsPath, readOnly) {
    unmountTerminal(containerId);
    const el = document.getElementById(containerId);
    if (!el) return;
    el.innerHTML = "";

    const hasXterm = await waitForXterm(1500);
    const ws = new WebSocket(buildWsUrl(wsPath));
    ws.binaryType = "arraybuffer";

    let writer = null;
    let cleanup = () => {};
    let getSize = () => ({ cols: 120, rows: 36 });

    let termInstance = null;
    if (hasXterm) {
      const term = new window.Terminal({
        cursorBlink: !readOnly,
        disableStdin: !!readOnly,
        scrollback: 10000,
        convertEol: false,
        fontFamily: '"JetBrains Mono", "Fira Code", ui-monospace, SFMono-Regular, Menlo, monospace',
        fontSize: 13.5,
        lineHeight: 1.25,
        theme: getXtermTheme(),
      });
      termInstance = term;

      let fitAddon = null;
      if (window.FitAddon && typeof window.FitAddon.FitAddon === "function") {
        fitAddon = new window.FitAddon.FitAddon();
        term.loadAddon(fitAddon);
      }

      term.open(el);
      const doFit = () => {
        if (fitAddon) {
          try {
            fitAddon.fit();
          } catch (_) {}
        }
      };
      doFit();
      setTimeout(doFit, 60);

      if (!readOnly) {
        term.focus();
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
        doFit();
      });
      ro.observe(el);

      getSize = () => ({ cols: term.cols || 120, rows: term.rows || 36 });
      writer = (chunk) => term.write(chunk);
      cleanup = () => {
        ro.disconnect();
        term.dispose();
      };
    } else {
      const pre = document.createElement("pre");
      pre.className = "pk-term-fallback-out";
      el.appendChild(pre);

      if (!readOnly) {
        const bar = document.createElement("div");
        bar.className = "pk-term-fallback-bar";
        const input = document.createElement("input");
        input.className = "pk-input pk-mono";
        input.placeholder = "输入命令并按回车发送...";
        const sendBtn = document.createElement("button");
        sendBtn.className = "pk-btn pk-btn-primary pk-btn-sm";
        sendBtn.textContent = "发送";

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
        const { cols, rows } = getSize();
        ws.send(encodeResizeFrame(cols, rows));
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
              writer(`\r\n\x1b[1;31m[PICKET] 会话已断开：${sig.reason || "已终止"}\x1b[0m\r\n`);
            } else if (sig.type === "error") {
              writer(`\r\n\x1b[1;31m[PICKET 错误] ${sig.message || "连接异常"}\x1b[0m\r\n`);
            }
          } catch (_) {}
        }
      } else if (typeof ev.data === "string") {
        writer(ev.data);
      }
    };

    ws.onclose = () => {
      writer("\r\n\x1b[2m[连接已关闭]\x1b[0m\r\n");
    };

    sessions.set(containerId, { ws, cleanup, term: termInstance });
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
      return { ok: false, error: "请先选择要上传的文件" };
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
      el.textContent = "（录像内容为空）";
      return 0;
    }

    let maxSec = 0;
    let out = "";
    let cols = 120;
    let rows = 32;
    try {
      const hdr = JSON.parse(lines[0]);
      if (hdr && hdr.width) cols = Number(hdr.width) || 120;
      if (hdr && hdr.height) rows = Number(hdr.height) || 32;
    } catch (_) {}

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

    if (typeof window.Terminal === "function") {
      let entry = replayTerms.get(containerId);
      if (!entry || entry.el !== el) {
        if (entry) {
          try { entry.term.dispose(); } catch (_) {}
        }
        el.innerHTML = "";
        const term = new window.Terminal({
          cols,
          rows,
          disableStdin: true,
          cursorBlink: false,
          convertEol: false,
          fontFamily: '"JetBrains Mono", "Fira Code", ui-monospace, monospace',
          fontSize: 13,
          theme: getXtermTheme(),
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
        entry = { el, term };
        replayTerms.set(containerId, entry);
      }
      entry.term.reset();
      if (out) entry.term.write(out);
    } else {
      el.textContent = stripAnsi(out);
      el.scrollTop = el.scrollHeight;
    }

    return maxSec;
  }

  function unmountReplay(containerId) {
    const entry = replayTerms.get(containerId);
    if (!entry) return;
    try { entry.term.dispose(); } catch (_) {}
    replayTerms.delete(containerId);
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (_) {
      return false;
    }
  }

  function b64urlToBytes(b64url) {
    const pad = "=".repeat((4 - (b64url.length % 4)) % 4);
    const b64 = (b64url + pad).replace(/-/g, "+").replace(/_/g, "/");
    const raw = atob(b64);
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
    return out;
  }

  function bytesToB64url(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  async function registerPasskey(label) {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      return { ok: false, error: "当前浏览器或非 HTTPS 环境不支持 WebAuthn Passkey" };
    }
    try {
      const start = await apiRequest("POST", "/api/v1/auth/passkey/register/start", {});
      if (!start.ok || !start.json) {
        return { ok: false, error: (start.json && start.json.error) || start.text || "初始化失败" };
      }
      const opts = start.json;
      const cred = await navigator.credentials.create({
        publicKey: {
          challenge: b64urlToBytes(opts.challenge),
          rp: { id: opts.rp_id, name: opts.rp_name },
          user: {
            id: b64urlToBytes(opts.user_id_b64),
            name: opts.username,
            displayName: opts.username,
          },
          pubKeyCredParams: [
            { type: "public-key", alg: -7 },
            { type: "public-key", alg: -8 },
          ],
          excludeCredentials: (opts.exclude_credential_ids || []).map((id) => ({
            type: "public-key",
            id: b64urlToBytes(id),
          })),
          authenticatorSelection: { userVerification: "preferred" },
          timeout: 60000,
        },
      });
      const resp = cred.response;
      const spki = typeof resp.getPublicKey === "function" ? resp.getPublicKey() : null;
      const authData = typeof resp.getAuthenticatorData === "function" ? resp.getAuthenticatorData() : null;
      const alg = typeof resp.getPublicKeyAlgorithm === "function" ? resp.getPublicKeyAlgorithm() : -7;
      if (!spki || !authData) {
        return { ok: false, error: "浏览器未暴露 WebAuthn SPKI 公钥接口（请使用现代 Chrome/Safari/Edge）" };
      }
      const finish = await apiRequest("POST", "/api/v1/auth/passkey/register/finish", {
        label: label || "安全密钥",
        credential_id_b64: bytesToB64url(cred.rawId),
        client_data_json_b64: bytesToB64url(resp.clientDataJSON),
        authenticator_data_b64: bytesToB64url(authData),
        public_key_spki_b64: bytesToB64url(spki),
        public_key_alg: alg,
      });
      if (!finish.ok) {
        return { ok: false, error: (finish.json && finish.json.error) || finish.text || "注册失败" };
      }
      return { ok: true, data: finish.json };
    } catch (err) {
      return { ok: false, error: String(err && err.message ? err.message : err) };
    }
  }

  async function loginPasskey(username) {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      return { ok: false, error: "当前浏览器或非 HTTPS 环境不支持 WebAuthn Passkey" };
    }
    try {
      const start = await apiRequest("POST", "/api/v1/auth/passkey/login/start", {
        username: username || null,
      });
      if (!start.ok || !start.json) {
        return { ok: false, error: (start.json && start.json.error) || start.text || "初始化失败" };
      }
      const opts = start.json;
      const assertion = await navigator.credentials.get({
        publicKey: {
          challenge: b64urlToBytes(opts.challenge),
          rpId: opts.rp_id,
          allowCredentials: (opts.allow_credential_ids || []).map((id) => ({
            type: "public-key",
            id: b64urlToBytes(id),
          })),
          userVerification: "preferred",
          timeout: 60000,
        },
      });
      const resp = assertion.response;
      const finish = await apiRequest("POST", "/api/v1/auth/passkey/login/finish", {
        credential_id_b64: bytesToB64url(assertion.rawId),
        client_data_json_b64: bytesToB64url(resp.clientDataJSON),
        authenticator_data_b64: bytesToB64url(resp.authenticatorData),
        signature_b64: bytesToB64url(resp.signature),
      });
      if (!finish.ok) {
        return { ok: false, error: (finish.json && finish.json.error) || finish.text || "Passkey 登录失败" };
      }
      return { ok: true, data: finish.json };
    } catch (err) {
      return { ok: false, error: String(err && err.message ? err.message : err) };
    }
  }

  window.PicketBridge = {
    mountTerminal,
    unmountTerminal,
    apiRequest,
    uploadSftpFile,
    renderCastAtTime,
    unmountReplay,
    copyText,
    registerPasskey,
    loginPasskey,
  };
})();
