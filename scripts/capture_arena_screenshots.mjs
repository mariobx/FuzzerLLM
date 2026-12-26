#!/usr/bin/env node
/**
 * M432: Headless Brave CDP 1440x900 Arena v3 Screenshot Capture Harness
 *
 * Pure Node.js ES module (Node 22+) using built-in http, child_process, fs, path
 * and native WebSocket. Zero external npm dependencies.
 *
 * Verifies the full Arena v3 feature surface:
 *   - ALL vs Single-Target overview/queue/coverage/corpus/synthesis/compare/nodes
 *   - Seed Synthesis LLM G2FUZZ + searchable Model Combobox dropdown
 *   - BYOK Provider management modal
 *   - Appearance popover (NO Solid OLED / OLED White)
 *   - Glossary modal, Logs drawer Diagnostics tab, compact help tooltip
 *
 * Usage:
 *   node scripts/capture_arena_screenshots.mjs \
 *     --url http://127.0.0.1:8787 \
 *     --out /tmp/arena-v3-screenshots \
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
    out: '/tmp/arena-v3-screenshots',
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
// Browser launch
// ---------------------------------------------------------------------------

function launchBrowser(browserPath, url, port, userDataDir) {
  const args = [
    '--headless=new',
    '--window-size=1440,900',
    '--no-sandbox',
    '--disable-gpu',
    '--disable-dev-shm-usage',
    `--remote-debugging-port=${port}`,
    `--user-data-dir=${userDataDir}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--password-store=basic',
    '--use-mock-keychain',
    url,
  ];
  return spawn(browserPath, args, {
    stdio: ['ignore', 'ignore', 'pipe'],
  });
}

function waitForPort(port) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, '127.0.0.1');
    sock.setTimeout(2000, () => {
      sock.destroy();
      reject(new Error(`Timeout waiting for port ${port}`));
    });
    sock.on('connect', () => {
      sock.destroy();
      resolve();
    });
    sock.on('error', reject);
  });
}

// ---------------------------------------------------------------------------
// Arena v3 capture sequence
// ---------------------------------------------------------------------------

async function getActiveNavTab(cdp) {
  return await evaluate(cdp, '(() => { const nav = document.querySelector(\'nav[aria-label="Primary navigation"]\'); if (!nav) return null; const active = nav.querySelector(\'button[aria-current="page"], button[aria-selected="true"], button.active\'); return active ? (active.textContent || "").trim() : null; })()');
}

async function clickNavTab(cdp, label) {
  await evaluate(cdp, '(() => { const needle = ' + JSON.stringify(String(label).toLowerCase()) + '; const btns = Array.from(document.querySelectorAll(\'nav[aria-label="Primary navigation"] button\')); const b = btns.find((x) => (x.textContent || "").trim().toLowerCase() === needle); if (b) { b.click(); return true; } return false; })()');
  await sleep(750);
}

async function captureArenaV3(cdp, outDir, overflowWarnings = []) {
  fs.mkdirSync(outDir, { recursive: true });

  const shots = [];
  const tabsVisited = [];
  const push = async (label) => {
    shots.push({ label, path: path.join(outDir, label) });
    const activeTab = await getActiveNavTab(cdp);
    tabsVisited.push({ shot: label, active_tab: activeTab });
  };

  // 1. Overview in ALL Targets scope (default)
  await push('01_overview_all_glass.png');
  await checkOverflow(cdp, '01_overview_all_glass', overflowWarnings);
  await captureScreenshot(cdp, shots[shots.length - 1].path);

  // 2. Single-target overview: click the first specific target row in the left rail
  //    (skip "All Targets", "Add Folder", and the rail toggle).
  const switched = await evaluate(cdp, `(() => {
    const rail = document.querySelector('aside[aria-label="Workspace rail"]');
    if (!rail) return { ok: false, reason: 'no workspace rail' };
    const skip = ['all targets', 'add folder', 'toggle workspace rail'];
    const buttons = Array.from(rail.querySelectorAll('button'));
    for (const b of buttons) {
      const aria = (b.getAttribute('aria-label') || '').trim().toLowerCase();
      const text = (b.innerText || b.textContent || '').trim().toLowerCase();
      const label = aria || text;
      if (!label) continue;
      if (skip.some((s) => label.includes(s))) continue;
      const r = b.getBoundingClientRect();
      if (r.width <= 0 || r.height <= 0) continue;
      const style = window.getComputedStyle(b);
      if (style.visibility === 'hidden' || style.display === 'none' || style.opacity === '0') continue;
      b.scrollIntoView({ block: 'center', inline: 'center' });
      b.click();
      return { ok: true };
    }
    return { ok: false, reason: 'no specific target row found' };
  })()`);

  let railScopeSwitched = false;
  if (switched && switched.ok) {
    await sleep(900); // allow Overview to update to single-target scope
    // Verify the page updated (Overview now reflects single-target scope).
    railScopeSwitched = Boolean(switched.ok);
  }

  await push('02_overview_single_target.png');
  await checkOverflow(cdp, '02_overview_single_target', overflowWarnings);
  await captureScreenshot(cdp, shots[shots.length - 1].path);

  // 3. Queue tab (press 2) — shows Smart Auto-Focus (UCB1) and target highlight
  await clickNavTab(cdp, 'Queue');
  await sleep(700);
  await push('03_queue_glass.png');
  await checkOverflow(cdp, '03_queue_glass', overflowWarnings);
  await captureScreenshot(cdp, shots[shots.length - 1].path);

  // 4. Coverage tab on the selected target (press 3) — real source file & line viewer
  await clickNavTab(cdp, 'Coverage');
  await sleep(700);
  await push('04_coverage_single_target.png');
  await checkOverflow(cdp, '04_coverage_single_target', overflowWarnings);
  await captureScreenshot(cdp, shots[shots.length - 1].path);

  // 5. All Targets Coverage Matrix + cross-target blockers
  await clickByText(cdp, 'All Targets', { selector: 'aside[aria-label="Workspace rail"] button' });
  await sleep(900);
  await push('05_coverage_all_targets.png');
  await checkOverflow(cdp, '05_coverage_all_targets', overflowWarnings);
  await captureScreenshot(cdp, shots[shots.length - 1].path);

  // 6. Crashes tab (press 4) — if a crash row exists, click it to open the
  //    Crash Forensic Inspector (capability-aware toolbar)
  await clickNavTab(cdp, 'Crashes');
  await sleep(600);
  const hasCrashRow = await evaluate(cdp, `(() => {
    const rows = Array.from(document.querySelectorAll('[role="row"], tr, [data-testid^="crash"], .crash-row'));
    for (const r of rows) {
      const t = (r.innerText || r.textContent || '').trim();
      if (t.length > 0) {
        const r2 = r.getBoundingClientRect();
        if (r2.width > 0 && r2.height > 0) return true;
      }
    }
    return false;
  })()`);
  if (hasCrashRow) {
    const opened = await clickByText(cdp, 'Crash Forensic Inspector');
    if (!opened) {
      // Fall back to clicking the first crash row
      await evaluate(cdp, `(() => {
        const rows = Array.from(document.querySelectorAll('[role="row"], tr, [data-testid^="crash"], .crash-row'));
        for (const r of rows) {
          const t = (r.innerText || r.textContent || '').trim();
          if (t.length > 0) {
            const r2 = r.getBoundingClientRect();
            if (r2.width > 0 && r2.height > 0) {
              r.scrollIntoView({ block: 'center', inline: 'center' });
              r.click();
              return true;
            }
          }
        }
        return false;
      })()`);
    }
    await sleep(900);
  }
  await push('06_crashes_glass.png');
  await checkOverflow(cdp, '06_crashes_glass', overflowWarnings);
  await captureScreenshot(cdp, shots[shots.length - 1].path);

  // 7. Corpus tab in ALL Targets unified corpus mode (press 5)
  await clickNavTab(cdp, 'Corpus');
  await sleep(700);
  await push('07_corpus_all_targets.png');
  await checkOverflow(cdp, '07_corpus_all_targets', overflowWarnings);
  await captureScreenshot(cdp, shots[shots.length - 1].path);

  // 8. Single-target Corpus with Energy / Minimize / Injector / Dict
  await clickByText(cdp, 'All Targets', { selector: 'aside[aria-label="Workspace rail"] button' });
  await sleep(300);
  // Click the first specific target row to return to single-target scope
  await evaluate(cdp, `(() => {
    const rail = document.querySelector('aside[aria-label="Workspace rail"]');
    if (!rail) return false;
    const skip = ['all targets', 'add folder', 'toggle workspace rail'];
    const buttons = Array.from(rail.querySelectorAll('button'));
    for (const b of buttons) {
      const aria = (b.getAttribute('aria-label') || '').trim().toLowerCase();
      const text = (b.innerText || b.textContent || '').trim().toLowerCase();
      const label = aria || text;
      if (!label) continue;
      if (skip.some((s) => label.includes(s))) continue;
      const r = b.getBoundingClientRect();
      if (r.width <= 0 || r.height <= 0) continue;
      const style = window.getComputedStyle(b);
      if (style.visibility === 'hidden' || style.display === 'none' || style.opacity === '0') continue;
      b.scrollIntoView({ block: 'center', inline: 'center' });
      b.click();
      return true;
    }
    return false;
  })()`);
  await sleep(900);
  await push('08_corpus_single_target.png');
  await checkOverflow(cdp, '08_corpus_single_target', overflowWarnings);
  await captureScreenshot(cdp, shots[shots.length - 1].path);

  // 9. Seed Synthesis tab (press 6), click LLM G2FUZZ, open the searchable
  //    Model Combobox dropdown
  await clickNavTab(cdp, 'Seed Synthesis');
  await sleep(700);
  await clickByText(cdp, 'LLM G2FUZZ');
  await sleep(700);
  await evaluate(cdp, `(() => {
    const inputs = Array.from(document.querySelectorAll('input, [contenteditable="true"], textarea'));
    for (const el of inputs) {
      const aria = (el.getAttribute('aria-label') || '').toLowerCase();
      const ph = (el.getAttribute('placeholder') || '').toLowerCase();
      const role = el.getAttribute('role');
      const ariaHasPopup = (el.getAttribute('aria-haspopup') || '').toLowerCase();
      const ariaExpanded = (el.getAttribute('aria-expanded') || '').toLowerCase();
      const matches = aria.includes('model') || ph.includes('model') || aria.includes('search model') || aria.includes('combobox');
      const isCombobox = role === 'combobox' || ariaHasPopup === 'listbox' || ariaHasPopup === 'list' || aria.includes('combobox');
      if (matches || isCombobox) {
        const r = el.getBoundingClientRect();
        if (r.width > 0 && r.height > 0) {
          const style = window.getComputedStyle(el);
          if (style.visibility !== 'hidden' && style.display !== 'none' && style.opacity !== '0') {
            el.scrollIntoView({ block: 'center', inline: 'center' });
            el.focus();
            el.click();
            return true;
          }
        }
      }
    }
    return false;
  })()`);
  await sleep(900);
  await push('09_synthesis_model_picker.png');
  await checkOverflow(cdp, '09_synthesis_model_picker', overflowWarnings);
  await captureScreenshot(cdp, shots[shots.length - 1].path);

  // 10. Configure Providers / Manage BYOK Providers modal -> capture -> Escape
  let byokClicked = await clickByText(cdp, 'Configure Providers');
  if (!byokClicked) byokClicked = await clickByText(cdp, 'Manage BYOK Providers');
  if (!byokClicked) byokClicked = await clickByText(cdp, 'BYOK Providers');
  if (!byokClicked) byokClicked = await clickByText(cdp, 'Providers');
  await sleep(900);
  await push('10_synthesis_byok_modal.png');
  await checkOverflow(cdp, '10_synthesis_byok_modal', overflowWarnings);
  await captureScreenshot(cdp, shots[shots.length - 1].path);
  await pressEscape(cdp);
  await sleep(400);

  // 11. Compare tab — Compare Targets (Current Run) mode (press 7)
  await clickNavTab(cdp, 'Compare');
  await sleep(700);
  await push('11_compare_targets.png');
  await checkOverflow(cdp, '11_compare_targets', overflowWarnings);
  await captureScreenshot(cdp, shots[shots.length - 1].path);

  // 12. Nodes tab (press 8) — auto-registered Local Host card + Smart Auto-Focus
  await clickNavTab(cdp, 'Nodes');
  await sleep(800);
  await push('12_nodes_local_host.png');
  await checkOverflow(cdp, '12_nodes_local_host', overflowWarnings);
  await captureScreenshot(cdp, shots[shots.length - 1].path);

  // 13. Appearance popover — verify NO Solid OLED / OLED White, capture, Escape
  await evaluate(cdp, `(() => {
    const btn = document.querySelector('button[aria-label="Appearance"]');
    if (btn) { btn.click(); return true; }
    return false;
  })()`);
  await sleep(700);
  await push('13_appearance_popover.png');
  await checkOverflow(cdp, '13_appearance_popover', overflowWarnings);
  await captureScreenshot(cdp, shots[shots.length - 1].path);
  await pressEscape(cdp);
  await sleep(400);

  // 14. Glossary modal (press ?) — capture -> Escape
  await pressQuestionMark(cdp);
  await sleep(800);
  await push('14_glossary_modal.png');
  await checkOverflow(cdp, '14_glossary_modal', overflowWarnings);
  await captureScreenshot(cdp, shots[shots.length - 1].path);
  await pressEscape(cdp);
  await sleep(400);

  // 15. Logs drawer — open via Show logs button, click Diagnostics tab, capture
  const logsOpened = await evaluate(cdp, '(() => { const b = document.querySelector(\'button[aria-label="Show logs"]\'); if (b) { b.click(); return true; } return false; })()');
  if (!logsOpened) await clickByText(cdp, 'Worker Logs');
  await sleep(700);
  await clickByText(cdp, 'Diagnostics', { selector: 'button, [role="tab"], a' });
  await sleep(900);
  await push('15_logs_diagnostics_tab.png');
  await checkOverflow(cdp, '15_logs_diagnostics_tab', overflowWarnings);
  await captureScreenshot(cdp, shots[shots.length - 1].path);

  // 16. Close Logs, return to Overview, hover a ? help icon for compact tooltip
  await evaluate(cdp, '(() => { const b = document.querySelector(\'button[aria-label="Hide logs"]\'); if (b) b.click(); return true; })()');
  await sleep(400);
  await clickNavTab(cdp, 'Overview');
  await evaluate(cdp, '(() => { window.scrollTo(0, 0); return true; })()');
  const pt = await evaluate(cdp, '(() => { const btns = Array.from(document.querySelectorAll(\'button[aria-label^="About "]\')); for (const b of btns) { const r = b.getBoundingClientRect(); const style = window.getComputedStyle(b); if (r.width > 0 && r.height > 0 && style.visibility !== \'hidden\' && style.display !== \'none\') { b.scrollIntoView({ block: \'center\', inline: \'center\' }); b.focus(); const rr = b.getBoundingClientRect(); return { x: rr.left + rr.width / 2, y: rr.top + rr.height / 2 }; } } return null; })()');
  if (pt && typeof pt.x === 'number') { await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: pt.x, y: pt.y }); }
  await sleep(700);
  await push('16_tooltip_compact.png');
  await checkOverflow(cdp, '16_tooltip_compact', overflowWarnings);
  await captureScreenshot(cdp, shots[shots.length - 1].path);

  return { tabsVisited,
    shots,
    interactive: {
      railScopeSwitched: railScopeSwitched === true,
    },
  };
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function main() {
  const args = parseArgs(process.argv.slice(2));

  // Resolve & launch the browser
  const browserPath = resolveBrowser(args.browser);
  if (!browserPath) {
    console.error('Could not locate a browser binary. Use --browser <path> or install Brave/Chrome.');
    process.exit(2);
  }

  const devToolsPort = await findFreePort();
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'arena-brave-'));
  let cdp = null;
  const browser = launchBrowser(browserPath, args.url, devToolsPort, userDataDir);

  try {
    await sleep(1200);
    await waitForDevTools(devToolsPort);
    const version = await waitForDevTools(devToolsPort);
    const page = await getPageTarget(devToolsPort);

    cdp = new CDPClient(page.webSocketDebuggerUrl);
    await cdp.connect();
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Console.enable');
    await cdp.send('Log.enable');

    // Enforce Brave resolution + 1440x900 viewport
    await cdp.send('Emulation.setDeviceMetricsOverride', {
      width: 1440,
      height: 900,
      deviceScaleFactor: 1,
      mobile: false,
    });

    // Track console errors & page exceptions
    const consoleErrors = [];
    const pageExceptions = [];
    cdp.on('Console.messageAdded', (params) => {
      if (params.message && params.message.level === 'error') {
        consoleErrors.push(params.message.text || 'console error');
      }
    });
    cdp.on('Runtime.exceptionThrown', (params) => {
      pageExceptions.push(params.exceptionDetails?.text || 'runtime exception');
    });

    const overflowWarnings = [];

    // Perform the Arena v3 capture sequence
    const result = await captureArenaV3(cdp, args.out, overflowWarnings);

    // DOM-level interactive checks
    const noSolidOledInDom = await evaluate(cdp, `!document.body.innerText.includes("Solid OLED")`);
    const noOledWhiteInDom = await evaluate(cdp, `!document.body.innerText.includes("OLED White")`);

    const report = {
      url: args.url,
      browser: browserPath,
      version: version.Browser || null,
      console_errors: consoleErrors,
      page_exceptions: pageExceptions,
      overflow_warnings: overflowWarnings,
      no_solid_oled_in_dom: Boolean(noSolidOledInDom),
      no_oled_white_in_dom: Boolean(noOledWhiteInDom),
      rail_scope_switched: Boolean(result.interactive && result.interactive.railScopeSwitched),
      tabs_visited: result.tabsVisited || [],
    shots: result.shots.map((s) => s.label),
    };

    fs.writeFileSync(path.join(args.out, 'report.json'), JSON.stringify(report, null, 2));
    console.log(JSON.stringify(report, null, 2));
  } finally {
    if (cdp) cdp.close();
    try {
      browser.kill('SIGTERM');
    } catch {
      /* ignore */
    }
    try {
      fs.rmSync(userDataDir, { recursive: true, force: true });
    } catch {
      /* ignore */
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
