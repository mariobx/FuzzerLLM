#!/usr/bin/env node
// M555: Extended 1440x900 Headless Brave Visual Audit across ALL Arena tabs.
// Zero-dependency: pure CDP over Node 22+ native WebSocket. NO playwright.
// Usage: node scripts/capture_all_arena_views.mjs [outDir]

import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import os from 'node:os';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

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
    } catch { /* server not up yet */ }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Server did not become healthy on port ${port} within ${timeoutMs}ms`);
}

async function waitFor(fn, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try { if (await fn()) return; } catch { /* retry */ }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`Timed out waiting for: ${label}`);
}

class CDPClient {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 0;
    this.pending = new Map();
    this.listeners = new Map();

    ws.addEventListener('message', (event) => {
      let msg;
      try { msg = JSON.parse(event.data); } catch { return; }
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
      ws.addEventListener('open', () => { clearTimeout(timer); resolve(new CDPClient(ws)); });
      ws.addEventListener('error', (err) => { clearTimeout(timer); reject(err); });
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

  close() { try { this.ws.close(); } catch { /* ignore */ } }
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
    } catch { /* devtools endpoint not up yet */ }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`No page target found on CDP port ${cdpPort}`);
}

const ARENA_TABS = [
  ['01_overview.png', 'Overview'],
  ['02_queue.png', 'Queue'],
  ['03_coverage.png', 'Coverage'],
  ['04_crashes.png', 'Crashes'],
  ['05_corpus.png', 'Corpus'],
  ['06_synthesis.png', 'Seed Synthesis'],
  ['07_compare.png', 'Compare'],
  ['08_nodes.png', 'Nodes'],
];

async function main() {
  const outDir = path.resolve(process.argv[2] || '/tmp/fuzzerllm-arena-all-views');
  fs.mkdirSync(outDir, { recursive: true });

  const port = await freePort();
  const cdpPort = await freePort();
  const binary = findArenaBinary();
  const browserExe = findBrowserExecutable();
  const tmpProfile = fs.mkdtempSync(path.join(os.tmpdir(), 'arena-allviews-cdp-'));

  const screenshots = [];
  const console_errors = [];
  const page_errors = [];
  const overflow_warnings = [];
  let health = null;
  let server = null;
  let browser = null;
  let cdp = null;

  const evaluate = async (expression) => {
    const res = await cdp.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
    if (res.exceptionDetails) {
      throw new Error(`Runtime.evaluate failed: ${JSON.stringify(res.exceptionDetails.exception?.description || res.exceptionDetails.text)}`);
    }
    return res.result.value;
  };

  const clickButtonByText = async (text) => {
    const found = await evaluate(`(() => {
      const els = Array.from(document.querySelectorAll('button, a, [role="button"], [role="tab"]'));
      const want = ${JSON.stringify(text.toLowerCase())}; const el = els.find((e) => { const t = e.textContent.trim().toLowerCase().replace(/\\s*\\d+$/, ''); return t === want || e.textContent.trim().toLowerCase() === want; });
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
    fs.writeFileSync(path.join(outDir, name), Buffer.from(shot.data, 'base64'));
    screenshots.push(name);
  };

  try {
    // --mode studio is Create-safe (no exec flag): safety stays locked.
    server = spawn(binary, process.env.ARENA_REPLAY_DB
      ? ['--replay', process.env.ARENA_REPLAY_DB,
         '--host', '127.0.0.1',
         '--port', String(port)]
      : ['--studio', '--mode', 'studio',
      '--host', '127.0.0.1', '--port', String(port),
    ], { stdio: ['ignore', 'pipe', 'pipe'] });
    server.stderr.on('data', () => { /* swallow server noise */ });
    server.stdout.on('data', () => { /* swallow server noise */ });

    health = await waitForHealth(port);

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
      width: 1440, height: 900, deviceScaleFactor: 1, mobile: false,
    });

    cdp.on('Runtime.exceptionThrown', (params) => {
      page_errors.push(params.exceptionDetails?.exception?.description
        || params.exceptionDetails?.text || 'unknown exception');
    });
    cdp.on('Console.messageAdded', (params) => {
      if (params.message?.level === 'error') console_errors.push(params.message.text || 'console error');
    });
    cdp.on('Runtime.consoleAPICalled', (params) => {
      if (params.type === 'error') {
        const text = (params.args || []).map((a) => a.value ?? a.description ?? '').join(' ');
        console_errors.push(text || 'console.error');
      }
    });

    await cdp.send('Page.navigate', { url: `http://127.0.0.1:${port}/` });
    await waitFor(async () => evaluate(
      'document.readyState === "complete" && !!document.getElementById("root") && document.getElementById("root").children.length > 0',
    ), 20_000, 'React root hydration');
    await new Promise((r) => setTimeout(r, 500));

    // Switch TopHeader mode button to Arena
        if (!process.env.ARENA_REPLAY_DB) {
      await clickButtonByText('Arena');
    }
    // Wait for WebSocket replay snapshots to populate charts
    await new Promise(r => setTimeout(r, 800));
    await new Promise((r) => setTimeout(r, 600));

    // Click through and capture all 8 Arena tabs
    for (const [file, tab] of ARENA_TABS) {
      await clickButtonByText(tab);
      await new Promise((r) => setTimeout(r, 500));
      await capture(file);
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
    && screenshots.length >= 8;

  const summary = {
    screenshots,
    console_errors,
    page_errors,
    overflow_warnings,
    ok,
  };
  console.log(JSON.stringify(summary, null, 2));
  process.exit(ok ? 0 : 1);
}

main().catch((err) => {
  console.error('Audit failed:', err);
  process.exit(1);
});