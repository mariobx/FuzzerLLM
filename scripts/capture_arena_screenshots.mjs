#!/usr/bin/env node
/**
 * M401: Headless Brave CDP 1440x900 Screenshot Capture Harness
 *
 * Pure Node.js ES module (Node 22+) using built-in http, child_process, fs, path
 * and native WebSocket. Zero external npm dependencies.
 *
 * Usage:
 *   node scripts/capture_arena_screenshots.mjs \
 *     --url http://127.0.0.1:8787 \
 *     --out /tmp/arena-v2-screenshots \
 *     --browser /usr/bin/brave
 */

import http from 'node:http';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';

// ---------------------------------------------------------------------------
// CLI parsing
// ---------------------------------------------------------------------------

function parseArgs(argv) {
  const args = {
    url: 'http://127.0.0.1:8787',
    out: '/tmp/arena-v2-screenshots',
    browser: process.env.ARENA_BROWSER || '/usr/bin/brave',
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--url' && argv[i + 1]) {
      args.url = argv[++i];
    } else if (a === '--out' && argv[i + 1]) {
      args.out = argv[++i];
    } else if (a === '--browser' && argv[i + 1]) {
      args.browser = argv[++i];
    } else if (a === '--help' || a === '-h') {
      console.log(
        'Usage: capture_arena_screenshots.mjs [--url <url>] [--out <dir>] [--browser <path>]'
      );
      process.exit(0);
    }
  }
  return args;
}

// ---------------------------------------------------------------------------
// Utilities
// ---------------------------------------------------------------------------

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function findFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

function resolveBrowser(preferred) {
  const candidates = [preferred, 'brave', 'brave-browser', 'chromium', 'chromium-browser', 'google-chrome', 'google-chrome-stable'];
  for (const c of candidates) {
    if (!c) continue;
    if (c.includes('/')) {
      try {
        fs.accessSync(c, fs.constants.X_OK);
        return c;
      } catch {
        /* keep looking */
      }
    } else {
      const dirs = (process.env.PATH || '').split(path.delimiter);
      for (const d of dirs) {
        const full = path.join(d, c);
        try {
          fs.accessSync(full, fs.constants.X_OK);
          return full;
        } catch {
          /* keep looking */
        }
      }
    }
  }
  return null;
}

function httpGetJson(url) {
  return new Promise((resolve, reject) => {
    const req = http.get(url, (res) => {
      let data = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => (data += chunk));
      res.on('end', () => {
        try {
          resolve(JSON.parse(data));
        } catch (err) {
          reject(new Error(`Invalid JSON from ${url}: ${err.message}`));
        }
      });
    });
    req.on('error', reject);
    req.setTimeout(5000, () => {
      req.destroy(new Error(`Timeout fetching ${url}`));
    });
  });
}

async function waitForDevTools(port, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const version = await httpGetJson(`http://127.0.0.1:${port}/json/version`);
      if (version && version.webSocketDebuggerUrl) {
        return version;
      }
    } catch (err) {
      lastErr = err;
    }
    await sleep(200);
  }
  throw new Error(
    `DevTools endpoint on port ${port} did not become ready: ${lastErr ? lastErr.message : 'timeout'}`
  );
}

async function getPageTarget(port, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const list = await httpGetJson(`http://127.0.0.1:${port}/json/list`);
      if (Array.isArray(list)) {
        const page = list.find((t) => t.type === 'page' && t.webSocketDebuggerUrl);
        if (page) return page;
      }
    } catch {
      /* retry */
    }
    await sleep(200);
  }
  throw new Error('No page target available from DevTools');
}

// ---------------------------------------------------------------------------
// Minimal CDP client over native WebSocket
// ---------------------------------------------------------------------------

class CDPClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.ws = null;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
    this.closed = false;
  }

  connect() {
    return new Promise((resolve, reject) => {
      let settled = false;
      const ws = new WebSocket(this.wsUrl);
      this.ws = ws;

      ws.addEventListener('open', () => {
        if (settled) return;
        settled = true;
        resolve();
      });

      ws.addEventListener('error', (ev) => {
        if (settled) return;
        settled = true;
        reject(new Error(`WebSocket error: ${ev && ev.message ? ev.message : 'unknown'}`));
      });

      ws.addEventListener('close', () => {
        this.closed = true;
        for (const [, { reject: rej }] of this.pending) {
          rej(new Error('CDP connection closed'));
        }
        this.pending.clear();
      });

      ws.addEventListener('message', (ev) => {
        let msg;
        try {
          msg = JSON.parse(typeof ev.data === 'string' ? ev.data : String(ev.data));
        } catch {
          return;
        }
        if (typeof msg.id === 'number') {
          const entry = this.pending.get(msg.id);
          if (entry) {
            this.pending.delete(msg.id);
            if (msg.error) {
              entry.reject(new Error(`${entry.method}: ${msg.error.message || 'CDP error'}`));
            } else {
              entry.resolve(msg.result || {});
            }
          }
        } else if (msg.method) {
          const handlers = this.listeners.get(msg.method);
          if (handlers) {
            for (const h of handlers) {
              try {
                h(msg.params || {});
              } catch {
                /* ignore listener errors */
              }
            }
          }
        }
      });
    });
  }

  on(method, handler) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(handler);
  }

  send(method, params = {}) {
    if (this.closed) return Promise.reject(new Error('CDP connection closed'));
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject, method });
      try {
        this.ws.send(JSON.stringify({ id, method, params }));
      } catch (err) {
        this.pending.delete(id);
        reject(err);
      }
    });
  }

  close() {
    if (this.ws && !this.closed) {
      try {
        this.ws.close();
      } catch {
        /* ignore */
      }
    }
    this.closed = true;
  }
}

// ---------------------------------------------------------------------------
// Page helpers
// ---------------------------------------------------------------------------

async function evaluate(cdp, expression, { awaitPromise = true, returnByValue = true } = {}) {
  const res = await cdp.send('Runtime.evaluate', {
    expression,
    awaitPromise,
    returnByValue,
    userGesture: true,
  });
  if (res.exceptionDetails) {
    const desc =
      res.exceptionDetails.exception && res.exceptionDetails.exception.description
        ? res.exceptionDetails.exception.description
        : res.exceptionDetails.text || 'evaluation exception';
    throw new Error(`Runtime.evaluate failed: ${desc}`);
  }
  return res.result ? res.result.value : undefined;
}

async function pressKey(cdp, key, code, keyCode) {
  const base = {
    key,
    code: code || key,
    windowsVirtualKeyCode: keyCode || 0,
    nativeVirtualKeyCode: keyCode || 0,
  };
  await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', ...base });
  await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', ...base });
}

async function pressEscape(cdp) {
  await pressKey(cdp, 'Escape', 'Escape', 27);
}

async function pressQuestionMark(cdp) {
  // '?' is Shift+/ on US layouts
  await cdp.send('Input.dispatchKeyEvent', {
    type: 'keyDown',
    key: '?',
    code: 'Slash',
    text: '?',
    unmodifiedText: '?',
    windowsVirtualKeyCode: 191,
    nativeVirtualKeyCode: 191,
    modifiers: 8, // Shift
  });
  await cdp.send('Input.dispatchKeyEvent', {
    type: 'keyUp',
    key: '?',
    code: 'Slash',
    windowsVirtualKeyCode: 191,
    nativeVirtualKeyCode: 191,
    modifiers: 8,
  });
}

async function pressDigit(cdp, digit) {
  const keyCode = 48 + Number(digit);
  await pressKey(cdp, String(digit), `Digit${digit}`, keyCode);
}

async function pressLetter(cdp, letter) {
  const upper = letter.toUpperCase();
  const keyCode = upper.charCodeAt(0);
  await cdp.send('Input.dispatchKeyEvent', {
    type: 'keyDown',
    key: letter,
    code: `Key${upper}`,
    text: letter,
    unmodifiedText: letter,
    windowsVirtualKeyCode: keyCode,
    nativeVirtualKeyCode: keyCode,
  });
  await cdp.send('Input.dispatchKeyEvent', {
    type: 'keyUp',
    key: letter,
    code: `Key${upper}`,
    windowsVirtualKeyCode: keyCode,
    nativeVirtualKeyCode: keyCode,
  });
}

/**
 * Click an element by matching visible text (case-insensitive substring) or aria-label/title.
 * Returns true if an element was clicked.
 */
async function clickByText(cdp, text, { selector = 'button, [role="button"], a, [data-testid], [aria-label]' } = {}) {
  const expr = `(() => {
    const needle = ${JSON.stringify(String(text).toLowerCase())};
    const nodes = Array.from(document.querySelectorAll(${JSON.stringify(selector)}));
    const visible = (el) => {
      const r = el.getBoundingClientRect();
      if (r.width <= 0 || r.height <= 0) return false;
      const style = window.getComputedStyle(el);
      if (style.visibility === 'hidden' || style.display === 'none' || style.opacity === '0') return false;
      return true;
    };
    const matches = (el) => {
      const t = (el.innerText || el.textContent || '').trim().toLowerCase();
      const aria = (el.getAttribute('aria-label') || '').toLowerCase();
      const title = (el.getAttribute('title') || '').toLowerCase();
      return t.includes(needle) || aria.includes(needle) || title.includes(needle);
    };
    const candidates = nodes.filter((el) => visible(el) && matches(el));
    if (candidates.length === 0) return false;
    // Prefer the smallest matching element (most specific)
    candidates.sort((a, b) => {
      const ra = a.getBoundingClientRect();
      const rb = b.getBoundingClientRect();
      return ra.width * ra.height - rb.width * rb.height;
    });
    const el = candidates[0];
    el.scrollIntoView({ block: 'center', inline: 'center' });
    el.click();
    return true;
  })()`;
  return Boolean(await evaluate(cdp, expr));
}

async function captureScreenshot(cdp, outPath) {
  const res = await cdp.send('Page.captureScreenshot', {
    format: 'png',
    captureBeyondViewport: false,
    fromSurface: true,
  });
  if (!res || !res.data) {
    throw new Error(`Page.captureScreenshot returned no data for ${outPath}`);
  }
  fs.writeFileSync(outPath, Buffer.from(res.data, 'base64'));
}

async function checkOverflow(cdp, label, overflowWarnings) {
  try {
    const info = await evaluate(
      cdp,
      `(() => ({
        scrollWidth: document.documentElement.scrollWidth,
        innerWidth: window.innerWidth,
        bodyScrollWidth: document.body ? document.body.scrollWidth : 0
      }))()`
    );
    if (info && typeof info.scrollWidth === 'number' && typeof info.innerWidth === 'number') {
      if (info.scrollWidth > info.innerWidth + 2) {
        overflowWarnings.push({
          label,
          scrollWidth: info.scrollWidth,
          innerWidth: info.innerWidth,
          delta: info.scrollWidth - info.innerWidth,
        });
      }
    }
  } catch (err) {
    overflowWarnings.push({ label, error: err.message });
  }
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const outDir = path.resolve(args.out);
  fs.mkdirSync(outDir, { recursive: true });

  const browserPath = resolveBrowser(args.browser);
  if (!browserPath) {
    throw new Error(
      `No browser executable found (tried ${args.browser}, brave, chromium, google-chrome). Set --browser or ARENA_BROWSER.`
    );
  }

  const port = await findFreePort();
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'arena-cdp-profile-'));

  const browserArgs = [
    '--headless=new',
    `--remote-debugging-port=${port}`,
    '--window-size=1440,900',
    '--no-sandbox',
    '--disable-gpu',
    '--hide-scrollbars',
    '--disable-dev-shm-usage',
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-background-networking',
    '--disable-extensions',
    '--disable-sync',
    '--metrics-recording-only',
    '--mute-audio',
    `--user-data-dir=${userDataDir}`,
    'about:blank',
  ];

  let browserProc = null;
  let cdp = null;

  const report = {
    url: args.url,
    captured: [],
    console_errors: [],
    page_exceptions: [],
    overflow_warnings: [],
  };

  const captured = report.captured;
  const consoleErrors = report.console_errors;
  const pageExceptions = report.page_exceptions;
  const overflowWarnings = report.overflow_warnings;

  try {
    browserProc = spawn(browserPath, browserArgs, {
      stdio: ['ignore', 'ignore', 'pipe'],
      detached: false,
    });

    let stderrBuf = '';
    browserProc.stderr.on('data', (d) => {
      stderrBuf += d.toString();
      if (stderrBuf.length > 20000) stderrBuf = stderrBuf.slice(-20000);
    });

    browserProc.on('exit', (code, signal) => {
      if (code !== 0 && code !== null && !cdp) {
        // Only surface if we never connected
        console.error(`Browser exited early (code=${code}, signal=${signal})`);
        if (stderrBuf) console.error(stderrBuf.slice(-2000));
      }
    });

    await waitForDevTools(port, 25000);
    const target = await getPageTarget(port, 15000);

    cdp = new CDPClient(target.webSocketDebuggerUrl);
    await cdp.connect();

    // Event listeners
    cdp.on('Runtime.exceptionThrown', (params) => {
      const details = params.exceptionDetails || {};
      const desc =
        (details.exception && (details.exception.description || details.exception.value)) ||
        details.text ||
        'Unknown exception';
      pageExceptions.push({
        text: String(desc),
        url: details.url || '',
        lineNumber: details.lineNumber,
        columnNumber: details.columnNumber,
        timestamp: Date.now(),
      });
    });

    cdp.on('Runtime.consoleAPICalled', (params) => {
      if (params.type === 'error') {
        const text = (params.args || [])
          .map((a) => {
            if (a.value !== undefined) return String(a.value);
            if (a.description) return a.description;
            if (a.unserializableValue) return a.unserializableValue;
            return a.type || '';
          })
          .join(' ');
        consoleErrors.push({ text, timestamp: Date.now() });
      }
    });

    cdp.on('Log.entryAdded', (params) => {
      const entry = params.entry || {};
      if (entry.level === 'error') {
        consoleErrors.push({
          text: entry.text || '',
          url: entry.url || '',
          source: entry.source || '',
          timestamp: Date.now(),
        });
      }
    });

    // Enable domains
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Log.enable');
    await cdp.send('Network.enable').catch(() => {});

    // Fixed 1440x900 viewport
    await cdp.send('Emulation.setDeviceMetricsOverride', {
      width: 1440,
      height: 900,
      deviceScaleFactor: 1,
      mobile: false,
      screenWidth: 1440,
      screenHeight: 900,
    });
    await cdp.send('Emulation.setVisibleSize', { width: 1440, height: 900 }).catch(() => {});

    // Navigate
    const navResult = await cdp.send('Page.navigate', { url: args.url });
    if (navResult && navResult.errorText) {
      throw new Error(`Navigation failed: ${navResult.errorText}`);
    }

    // Wait for load event or fallback timeout
    await new Promise((resolve) => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        resolve();
      };
      cdp.on('Page.loadEventFired', finish);
      setTimeout(finish, 15000);
    });

    // Give the app a moment to hydrate
    await sleep(1200);

    // Helper to capture
    const shot = async (filename, label) => {
      const full = path.join(outDir, filename);
      await captureScreenshot(cdp, full);
      captured.push(filename);
      await checkOverflow(cdp, label || filename, overflowWarnings);
      return full;
    };

    // 1. Overview (Glass) — default
    await sleep(1500);
    await shot('01_overview_glass.png', 'overview_glass');

    // 2. Queue (key 2)
    await pressDigit(cdp, '2');
    await sleep(800);
    await shot('02_queue_glass.png', 'queue_glass');

    // 3. Add Folder modal
    const clickedAddFolder = await clickByText(cdp, 'Add Folder');
    if (clickedAddFolder) {
      await sleep(600);
    } else {
      // Fallback: try "Add" button
      await clickByText(cdp, 'Add');
      await sleep(600);
    }
    await shot('03_queue_add_folder_modal.png', 'queue_add_folder_modal');
    await pressEscape(cdp);
    await sleep(300);

    // 4. Coverage (key 3)
    await pressDigit(cdp, '3');
    await sleep(800);
    await shot('04_coverage_glass.png', 'coverage_glass');

    // 5. Crashes (key 4)
    await pressDigit(cdp, '4');
    await sleep(800);
    await shot('05_crashes_glass.png', 'crashes_glass');

    // 6. Corpus (key 5)
    await pressDigit(cdp, '5');
    await sleep(800);
    await shot('06_corpus_glass.png', 'corpus_glass');

    // 7. Synthesis (key 6)
    await pressDigit(cdp, '6');
    await sleep(800);
    await shot('07_synthesis_glass.png', 'synthesis_glass');

    // 8. Synthesis BYOK modal
    await clickByText(cdp, 'LLM G2FUZZ');
    await sleep(300);
    const clickedByok = await clickByText(cdp, 'Manage BYOK Providers');
    if (clickedByok) {
      await sleep(600);
    } else {
      await sleep(300);
    }
    await shot('08_synthesis_byok_modal.png', 'synthesis_byok_modal');
    await pressEscape(cdp);
    await sleep(300);

    // 9. Compare (key 7)
    await pressDigit(cdp, '7');
    await sleep(800);
    await shot('09_compare_glass.png', 'compare_glass');

    // 10. Nodes (key 8)
    await pressDigit(cdp, '8');
    await sleep(800);
    await shot('10_nodes_glass.png', 'nodes_glass');

    // 11. Glossary modal (press '?')
    await pressQuestionMark(cdp);
    await sleep(500);
    await shot('11_glossary_modal.png', 'glossary_modal');
    await pressEscape(cdp);
    await sleep(300);

    // 12. Overview Solid OLED
    // Try clicking a Solid OLED toggle first, else set dataset directly
    const clickedSolid = await clickByText(cdp, 'Solid OLED');
    if (!clickedSolid) {
      await evaluate(
        cdp,
        `(() => { document.documentElement.dataset.surface = 'solid'; return true; })()`
      );
    }
    await pressDigit(cdp, '1');
    await sleep(700);
    await shot('12_overview_solid_oled.png', 'overview_solid_oled');

    // 13. Logs drawer (press 'l')
    await pressLetter(cdp, 'l');
    await sleep(500);
    await shot('13_logs_drawer_open.png', 'logs_drawer_open');

    // Write report
    const reportPath = path.join(outDir, 'report.json');
    fs.writeFileSync(reportPath, JSON.stringify(report, null, 2));

    const summary = {
      url: report.url,
      out: outDir,
      captured_count: captured.length,
      captured,
      console_errors_count: consoleErrors.length,
      page_exceptions_count: pageExceptions.length,
      overflow_warnings_count: overflowWarnings.length,
      report: reportPath,
    };
    console.log(JSON.stringify(summary, null, 2));

    if (pageExceptions.length > 0) {
      console.error(`\nPage exceptions detected (${pageExceptions.length}):`);
      for (const ex of pageExceptions) {
        console.error(`  - ${ex.text}${ex.url ? ` @ ${ex.url}` : ''}`);
      }
      process.exitCode = 1;
    } else {
      process.exitCode = 0;
    }
  } catch (err) {
    console.error(`Fatal error: ${err && err.stack ? err.stack : err}`);
    // Still attempt to write a partial report
    try {
      const reportPath = path.join(outDir, 'report.json');
      fs.writeFileSync(reportPath, JSON.stringify(report, null, 2));
    } catch {
      /* ignore */
    }
    process.exitCode = 1;
  } finally {
    if (cdp) {
      try {
        cdp.close();
      } catch {
        /* ignore */
      }
    }
    if (browserProc && !browserProc.killed) {
      try {
        browserProc.kill('SIGTERM');
      } catch {
        /* ignore */
      }
      // Give it a moment, then force kill
      await sleep(500);
      if (!browserProc.killed) {
        try {
          browserProc.kill('SIGKILL');
        } catch {
          /* ignore */
        }
      }
    }
    // Remove temp profile
    try {
      fs.rmSync(userDataDir, { recursive: true, force: true });
    } catch {
      /* ignore */
    }
  }
}

main().catch((err) => {
  console.error(`Unhandled error: ${err && err.stack ? err.stack : err}`);
  process.exit(1);
});
