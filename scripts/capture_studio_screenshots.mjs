#!/usr/bin/env node
// M463: Headless Brave visual audit of Arena v4 Unified Studio (Create + Arena modes).
// Zero-dependency: pure CDP over Node 22+ native WebSocket. NO playwright.
// Usage: node scripts/capture_studio_screenshots.mjs [outDir]

import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import os from 'node:os';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------
const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function findArenaBinary() {
  for (const p of ['arena/target/release/fuzzerllm-arena', 'arena/target/debug/fuzzerllm-arena']) {
    const abs = path.resolve(REPO_ROOT, p);
    if (fs.existsSync(abs)) return abs;
  }
  throw new Error('fuzzerllm-arena binary not found in arena/target/{release,debug}');
}

function findBrowserExecutable() {
  for (const p of ['/usr/bin/brave', '/usr/bin/brave-browser', '/usr/bin/chromium', '/usr/bin/google-chrome']) {
    if (fs.existsSync(p)) return p;
  }
  throw new Error('No Brave/Chromium executable found');
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

async function waitForHealth(port, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/api/v1/health`);
      if (res.status === 200) return await res.json();
    } catch {
      /* server not up yet */
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Server did not become healthy on port ${port} within ${timeoutMs}ms`);
}

async function waitFor(fn, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      if (await fn()) return;
    } catch {
      /* retry */
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`Timed out waiting for: ${label}`);
}

// ---------------------------------------------------------------------------
// Minimal CDP client over native WebSocket (Node 22+)
// ---------------------------------------------------------------------------
class CDPClient {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 0;
    this.pending = new Map();
    this.listeners = new Map();

    ws.addEventListener('message', (event) => {
      let msg;
      try {
        msg = JSON.parse(event.data);
      } catch {
        return;
      }
      if (msg.id !== undefined) {
        const entry = this.pending.get(msg.id);
        if (!entry) return;
        this.pending.delete(msg.id);
        if (msg.error) entry.reject(new Error(`${msg.error.message} (${msg.error.code})`));
        else entry.resolve(msg.result);
      } else if (msg.method) {
        const fns = this.listeners.get(msg.method);
        if (fns) for (const fn of fns) fn(msg.params);
      }
    });
  }

  static connect(url, timeoutMs = 15_000) {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(url);
      const timer = setTimeout(() => {
        try { ws.close(); } catch { /* ignore */ }
        reject(new Error(`CDP connect timeout: ${url}`));
      }, timeoutMs);
      ws.addEventListener('open', () => {
        clearTimeout(timer);
        resolve(new CDPClient(ws));
      });
      ws.addEventListener('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });
  }

  send(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = ++this.nextId;
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(fn);
  }

  close() {
    try { this.ws.close(); } catch { /* ignore */ }
  }
}

async function getPageWebSocketUrl(cdpPort, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${cdpPort}/json/list`);
      if (res.ok) {
        const targets = await res.json();
        const page = targets.find((t) => t.type === 'page');
        if (page) return page.webSocketDebuggerUrl;
      }
    } catch {
      /* devtools endpoint not up yet */
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`No page target found on CDP port ${cdpPort}`);
}

// ---------------------------------------------------------------------------
// Main audit
// ---------------------------------------------------------------------------
async function main() {
  const outDir = path.resolve(process.argv[2] || '/tmp/arena_studio_audit');
  fs.mkdirSync(outDir, { recursive: true });

  const port = await freePort();
  const cdpPort = await freePort();
  const binary = findArenaBinary();
  const browserExe = findBrowserExecutable();
  const tmpProfile = fs.mkdtempSync(path.join(os.tmpdir(), 'arena-studio-cdp-'));

  const screenshots = [];
  const console_errors = [];
  const page_errors = [];
  const overflow_warnings = [];
  let safety_banner_visible = false;
  let health = null;

  let server = null;
  let browser = null;
  let cdp = null;

  const evaluate = async (expression) => {
    const res = await cdp.send('Runtime.evaluate', {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    if (res.exceptionDetails) {
      throw new Error(`Runtime.evaluate failed: ${JSON.stringify(res.exceptionDetails.exception?.description || res.exceptionDetails.text)}`);
    }
    return res.result.value;
  };

  const clickButtonByText = async (text) => {
    const found = await evaluate(`(() => {
      const els = Array.from(document.querySelectorAll('button, a, [role="button"], [role="tab"]'));
      const el = els.find((e) => e.textContent.trim().toLowerCase() === ${JSON.stringify(text.toLowerCase())});
      if (!el) return false;
      el.click();
      return true;
    })()`);
    if (!found) throw new Error(`Button not found: ${text}`);
  };

  const capture = async (name) => {
    const overflow = await evaluate('document.documentElement.scrollWidth > window.innerWidth + 2');
    if (overflow) overflow_warnings.push(name);
    const shot = await cdp.send('Page.captureScreenshot', { format: 'png' });
    const file = path.join(outDir, name);
    fs.writeFileSync(file, Buffer.from(shot.data, 'base64'));
    screenshots.push(name);
  };

  try {
    // -- NO --dangerously-execute-created-code flag: safety must stay locked.
    server = spawn(binary, [
      '--studio', '--mode', 'create',
      '--host', '127.0.0.1', '--port', String(port),
    ], { stdio: ['ignore', 'pipe', 'pipe'] });
    let serverLog = '';
    server.stderr.on('data', (d) => { serverLog += d; });
    server.stdout.on('data', (d) => { serverLog += d; });

    health = await waitForHealth(port);
    if (health.mode !== 'studio' || health.exec_enabled !== false) {
      throw new Error(`Health assertion failed: expected mode='studio', exec_enabled=false; got ${JSON.stringify(health)}`);
    }

    browser = spawn(browserExe, [
      '--headless=new',
      '--no-sandbox',
      '--disable-gpu',
      '--window-size=1440,900',
      `--remote-debugging-port=${cdpPort}`,
      `--user-data-dir=${tmpProfile}`,
      'about:blank',
    ], { stdio: ['ignore', 'pipe', 'pipe'] });
    browser.stderr.on('data', () => { /* swallow chromium noise */ });

    const wsUrl = await getPageWebSocketUrl(cdpPort);
    cdp = await CDPClient.connect(wsUrl);

    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Console.enable');
    await cdp.send('Emulation.setDeviceMetricsOverride', {
      width: 1440,
      height: 900,
      deviceScaleFactor: 1,
      mobile: false,
    });

    cdp.on('Runtime.exceptionThrown', (params) => {
      page_errors.push(params.exceptionDetails?.exception?.description
        || params.exceptionDetails?.text
        || 'unknown exception');
    });
    cdp.on('Console.messageAdded', (params) => {
      if (params.message?.level === 'error') {
        console_errors.push(params.message.text || 'console error');
      }
    });
    cdp.on('Runtime.consoleAPICalled', (params) => {
      if (params.type === 'error') {
        const text = (params.args || [])
          .map((a) => a.value ?? a.description ?? '')
          .join(' ');
        console_errors.push(text || 'console.error');
      }
    });

    await cdp.send('Page.navigate', { url: `http://127.0.0.1:${port}/` });
    await waitFor(async () => evaluate(
      'document.readyState === "complete" && !!document.getElementById("root") && document.getElementById("root").children.length > 0',
    ), 20_000, 'React root hydration');
    await new Promise((r) => setTimeout(r, 500));

    // 1) Create -> Studio (default landing)
    await capture('01_create_studio.png');

    // 2) Ranking nav
    await clickButtonByText('Ranking');
    await new Promise((r) => setTimeout(r, 400));
    await capture('02_create_ranking.png');

    // 3) Workbench nav
    await clickButtonByText('Workbench');
    await new Promise((r) => setTimeout(r, 400));
    await capture('03_create_workbench.png');

    // 4) OSS-Fuzz nav
    await clickButtonByText('OSS-Fuzz');
    await new Promise((r) => setTimeout(r, 400));
    await capture('04_create_ossfuzz.png');

    // 5) Arena mode switcher -> SafetyLockBanner must be visible
    await clickButtonByText('Arena');
    await new Promise((r) => setTimeout(r, 500));
    safety_banner_visible = await evaluate(`(() => {
      const body = document.body.innerText.toLowerCase();
      if (body.includes('safety') || body.includes('locked') || body.includes('execution disabled')) return true;
      const el = document.querySelector('[data-testid="safety-lock-banner"], [class*="safety"], [class*="lock"]');
      return !!el;
    })()`);
    await capture('05_arena_safety_lock.png');

    if (!safety_banner_visible) {
      page_errors.push('Safety lock banner not visible after switching to Arena mode');
    }
  } catch (err) {
    page_errors.push(`audit error: ${err.message}`);
  } finally {
    if (cdp) cdp.close();
    if (browser) {
      browser.kill('SIGTERM');
      await new Promise((r) => setTimeout(r, 500));
      if (browser.exitCode === null) browser.kill('SIGKILL');
    }
    if (server) {
      server.kill('SIGTERM');
      await new Promise((r) => setTimeout(r, 500));
      if (server.exitCode === null) server.kill('SIGKILL');
    }
    fs.rmSync(tmpProfile, { recursive: true, force: true });
  }

  const ok = console_errors.length === 0
    && page_errors.length === 0
    && overflow_warnings.length === 0
    && safety_banner_visible === true;

  const summary = {
    screenshots,
    console_errors,
    page_errors,
    overflow_warnings,
    safety_banner_visible,
    health,
    ok,
  };
  fs.writeFileSync(path.join(outDir, 'audit_summary.json'), JSON.stringify(summary, null, 2));
  console.log(JSON.stringify(summary, null, 2));
  process.exit(ok ? 0 : 1);
}

main().catch((err) => {
  console.error('Audit failed:', err);
  process.exit(1);
});