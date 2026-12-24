// FuzzerLLM visualizer — DOM renderers (no innerHTML, modular <400 lines).
(function (global) {
  "use strict";

  var LANGUAGES = ["all", "python", "c", "cpp", "rust", "go", "js", "ts"];
  var LANG_LABELS = { all: "All", python: "Python", c: "C", cpp: "C++", rust: "Rust", go: "Go", js: "JS", ts: "TS" };

  function $(id) { return document.getElementById(id); }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) { if (node) node.textContent = ""; }

  function safeNum(value, fallback) {
    var n = Number(value);
    return Number.isFinite(n) ? n : fallback;
  }

  function copyText(text, btn) {
    if (!navigator.clipboard || !navigator.clipboard.writeText) return;
    navigator.clipboard.writeText(String(text || "")).then(function () {
      var prev = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(function () {
        btn.textContent = prev;
      }, 1200);
    });
  }

  function renderLangPills(activeLang, onSelect) {
    var bar = $("lang-filter-bar");
    if (!bar) return;
    clear(bar);
    LANGUAGES.forEach(function (lang) {
      var btn = el("button", "lang-pill", LANG_LABELS[lang]);
      btn.type = "button";
      btn.dataset.lang = lang;
      if (lang === activeLang) btn.classList.add("active");
      btn.addEventListener("click", function () {
        onSelect(lang);
      });
      bar.appendChild(btn);
    });
  }

  function renderTabs(tabs, activeTab, activeLang, onSelectTab) {
    var bar = $("tab-bar");
    if (!bar) return;
    clear(bar);
    var filtered = tabs.filter(function (tab) {
      if (!activeLang || activeLang === "all") return true;
      return String(tab.language || "python").toLowerCase() === activeLang;
    });
    filtered.forEach(function (tab, i) {
      var idx = safeNum(tab.index !== undefined ? tab.index : i + 1, i + 1);
      var btn = el("button", "tab-btn");
      btn.type = "button";
      btn.dataset.tabIndex = String(idx);
      btn.appendChild(el("span", "tab-num", "#" + idx));
      var lang = String(tab.language || "").toUpperCase();
      if (lang) btn.appendChild(el("span", "lang-tag", lang));
      var tier = String(tab.quality_tier || tab.tier || "").toUpperCase();
      if (tier) btn.appendChild(el("span", "tier-badge tier-" + tier, tier));
      if (idx === activeTab) btn.classList.add("tab-active");
      btn.addEventListener("click", function () {
        onSelectTab(idx);
      });
      bar.appendChild(btn);
    });
  }

  function renderStageStrip(data) {
    var strip = $("stage-strip");
    if (!strip) return;
    var progress = (data && (data.stages || data.progress)) || {};
    strip.querySelectorAll("[data-stage]").forEach(function (node) {
      var key = node.getAttribute("data-stage");
      var info = progress[key] || {};
      var status = info.status || (progress[key] === true ? "done" : "");
      node.classList.remove("stage-done", "stage-active", "stage-pending");
      if (status === "done") node.classList.add("stage-done");
      else if (status === "active" || status === "running") node.classList.add("stage-active");
      else node.classList.add("stage-pending");
      node.title = info.detail || info.message || "";
    });
  }

  function renderKeyValueRows(node, pairs, rowClass, keyClass, valClass, emptyMsg) {
    if (!node) return;
    clear(node);
    var any = false;
    pairs.forEach(function (pair) {
      if (pair[1] === undefined || pair[1] === null || pair[1] === "") return;
      any = true;
      var row = el("div", rowClass);
      row.appendChild(el("span", keyClass, pair[0]));
      row.appendChild(el("span", valClass, typeof pair[1] === "object" ? JSON.stringify(pair[1]) : pair[1]));
      node.appendChild(row);
    });
    if (!any && emptyMsg) node.appendChild(el("div", "muted", emptyMsg));
  }

  function renderMeta(data) {
    var summary = (data && data.summary) || {};
    var meta = (data && (data.target_meta || data.target)) || summary;
    renderKeyValueRows(
      $("target-meta"),
      [
        ["target_id", meta.target_id || meta.id || meta.name || ""],
        ["language", summary.language || meta.language || ""],
        ["strategy", summary.strategy || meta.strategy || ""],
        ["priority_score", summary.priority_score !== undefined ? summary.priority_score : meta.score],
        ["score_breakdown", summary.score_breakdown],
        ["static_status", summary.static_status],
      ],
      "meta-row",
      "meta-key",
      "meta-val",
      "No target metadata."
    );
  }

  function renderTierReasons(data) {
    var node = $("tier-reasons");
    if (!node) return;
    clear(node);
    var reasons = (data && data.tier_reasons) || (data && data.trajectory && data.trajectory.tier_reasons) || [];
    if (!Array.isArray(reasons)) reasons = reasons ? [reasons] : [];
    if (!reasons.length) {
      node.appendChild(el("div", "muted", "No tier reasons."));
      return;
    }
    var list = el("ul", "reason-list");
    reasons.forEach(function (reason) {
      var item = el("li", "reason-item");
      item.textContent = typeof reason === "string" ? reason : reason.text || reason.reason || JSON.stringify(reason);
      list.appendChild(item);
    });
    node.appendChild(list);
  }

  function renderCostSummary(data) {
    var cost = (data && (data.cost || data.cost_summary)) || {};
    renderKeyValueRows(
      $("cost-summary"),
      [
        ["tokens_prompt", cost.tokens_prompt !== undefined ? cost.tokens_prompt : cost.prompt_tokens],
        ["tokens_completion", cost.tokens_completion !== undefined ? cost.tokens_completion : cost.completion_tokens],
        ["tokens_total", cost.tokens_total !== undefined ? cost.tokens_total : cost.total_tokens],
        ["cost_usd", cost.cost_usd !== undefined ? cost.cost_usd : cost.usd],
        ["model", cost.model],
      ],
      "cost-row",
      "cost-key",
      "cost-val",
      "No cost data."
    );
  }

  function renderStaticChecks(data) {
    var node = $("static-checks-matrix");
    if (!node) return;
    clear(node);
    var report = (data && data.static_checks) || {};
    var steps = Array.isArray(report.steps) ? report.steps : [];
    if (!steps.length) {
      node.appendChild(el("div", "muted", "No static checks recorded."));
      return;
    }
    var table = el("table", "data-table");
    var thead = el("thead");
    var hrow = el("tr");
    ["Step", "Tool", "Status", "Note"].forEach(function (h) {
      hrow.appendChild(el("th", "", h));
    });
    thead.appendChild(hrow);
    table.appendChild(thead);
    var tbody = el("tbody");
    steps.forEach(function (step) {
      var tr = el("tr");
      tr.appendChild(el("td", "", step.name || ""));
      tr.appendChild(el("td", "", step.tool_used || ""));
      var statusCell = el("td", "status-" + (step.status || ""), step.status || "");
      tr.appendChild(statusCell);
      var note = step.note || (Array.isArray(step.issues) && step.issues.length ? step.issues[0].message : "");
      tr.appendChild(el("td", "", note));
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    node.appendChild(table);
  }

  function renderUsageSnippets(data) {
    var node = $("usage-snippets");
    if (!node) return;
    clear(node);
    var snippets = (data && data.usage_snippets) || [];
    if (!Array.isArray(snippets) || !snippets.length) {
      node.appendChild(el("div", "muted", "No caller/test usage snippets."));
      return;
    }
    snippets.forEach(function (snip) {
      var card = el("div", "snippet-card");
      card.appendChild(el("div", "snippet-meta", (snip.source_file || "") + ":" + (snip.line || "")));
      var pre = el("pre", "harness-pre");
      pre.textContent = snip.code || String(snip);
      card.appendChild(pre);
      node.appendChild(card);
    });
  }

  function renderHarnessTabs(data, activeCodeTab, onSwitchCodeTab) {
    var node = $("harness-code");
    if (!node) return;
    clear(node);
    var tabs = [
      ["harness", "Harness", (data && (data.harness_code || data.harness)) || ""],
      ["build_sh", "build.sh", (data && data.build_sh) || ""],
      ["run_sh", "run.sh", (data && data.run_sh) || ""],
    ];
    var bar = el("div", "code-tab-bar");
    var active = tabs[0];
    tabs.forEach(function (t) {
      if (t[0] === activeCodeTab) active = t;
      var btn = el("button", "code-tab-btn", t[1]);
      btn.type = "button";
      if (t[0] === active[0]) btn.classList.add("active");
      btn.addEventListener("click", function () {
        onSwitchCodeTab(t[0]);
      });
      bar.appendChild(btn);
    });
    var copyBtn = el("button", "copy-btn", "Copy");
    copyBtn.type = "button";
    copyBtn.addEventListener("click", function () {
      copyText(active[2], copyBtn);
    });
    bar.appendChild(copyBtn);
    node.appendChild(bar);
    var pre = el("pre", "harness-pre");
    pre.textContent = active[2] || "Not generated.";
    node.appendChild(pre);
  }

  function renderRepairStepper(attempts, repairIndex) {
    var indicator = $("repair-indicator");
    var details = $("repair-details");
    clear(details);
    if (!attempts.length) {
      if (details) details.appendChild(el("div", "muted", "No repair attempts."));
      if (indicator) indicator.textContent = "";
      return;
    }
    var attempt = attempts[repairIndex % attempts.length];
    if (indicator) indicator.textContent = "Attempt " + (repairIndex + 1) + " / " + attempts.length;
    renderKeyValueRows(
      details,
      [
        ["status", attempt.status || attempt.result || ""],
        ["iteration", attempt.iteration],
        ["patch_summary", attempt.patch_summary || attempt.summary || ""],
        ["diagnostic", attempt.diagnostic || attempt.stdout_tail || ""],
      ],
      "repair-row",
      "repair-key",
      "repair-val",
      ""
    );
  }

  function renderFuzzStats(data) {
    var fuzz = (data && (data.fuzz_stats || data.fuzzing)) || {};
    renderKeyValueRows(
      $("fuzz-stats"),
      [
        ["static_status", (data && data.summary && data.summary.static_status) || fuzz.static_status],
        ["runs", fuzz.runs],
        ["cov_edges", fuzz.cov_edges],
        ["corpus_size", fuzz.corpus_size],
      ],
      "fuzz-row",
      "fuzz-key",
      "fuzz-val",
      "Static-only mode (no target execution)."
    );
  }

  function renderCrashes(data) {
    var tbody = $("crash-tbody");
    if (!tbody) return;
    clear(tbody);
    var crashes = (data && (data.crashes || data.crash_artifacts)) || [];
    if (!Array.isArray(crashes) || !crashes.length) {
      tbody.appendChild(el("div", "muted", "No crash artifacts (static-only run)."));
      return;
    }
    crashes.forEach(function (crash) {
      tbody.appendChild(
        el("div", "meta-row", (crash.artifact_path || "") + " — " + (crash.classification || ""))
      );
    });
  }

  function renderRankingTable(items, sortKey, sortAsc, activeLang, onSort) {
    var container = $("ranking-table");
    if (!container) return;
    clear(container);
    var rows = items.filter(function (row) {
      if (!activeLang || activeLang === "all") return true;
      return String(row.language || "").toLowerCase() === activeLang;
    });
    rows.sort(function (a, b) {
      var av = a[sortKey];
      var bv = b[sortKey];
      var cmp = typeof av === "number" && typeof bv === "number"
        ? av - bv
        : String(av || "").localeCompare(String(bv || ""));
      return sortAsc ? cmp : -cmp;
    });
    if (!rows.length) {
      container.appendChild(el("div", "muted", "No target_ranking.json entries."));
      return;
    }
    var table = el("table", "data-table");
    var thead = el("thead");
    var hrow = el("tr");
    [["target_id", "Target"], ["language", "Language"], ["priority_score", "Priority Score"], ["complexity", "Complexity"]].forEach(function (col) {
      var th = el("th", "sortable", col[1]);
      th.addEventListener("click", function () { onSort(col[0]); });
      hrow.appendChild(th);
    });
    thead.appendChild(hrow);
    table.appendChild(thead);
    var tbody = el("tbody");
    rows.forEach(function (row) {
      var tr = el("tr");
      [row.target_id, row.language, row.priority_score, row.complexity].forEach(function (v) {
        tr.appendChild(el("td", "", v !== undefined ? v : ""));
      });
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    container.appendChild(table);
  }

  function renderFiltered(data, page, pageSize) {
    var list = $("filtered-list");
    var pageInfo = $("filtered-page");
    if (!list) return;
    clear(list);
    var items = Array.isArray(data.items) ? data.items : [];
    var total = safeNum(data.total, items.length);
    var pages = Math.max(1, Math.ceil(total / pageSize));
    if (pageInfo) pageInfo.textContent = "Page " + page + " of " + pages;
    var prev = $("filtered-prev");
    var next = $("filtered-next");
    if (prev) prev.disabled = page <= 1;
    if (next) next.disabled = page >= pages;
    if (!items.length) {
      list.appendChild(el("div", "muted", "No matching entries."));
      return;
    }
    items.forEach(function (item) {
      var row = el("li", "filtered-item");
      row.appendChild(el("span", "filtered-title", item.target_id || item.name || ""));
      if (item.reason) row.appendChild(el("span", "filtered-sub", " — " + item.reason));
      list.appendChild(row);
    });
  }

  global.FuzzerRenderers = {
    $: $, el: el, safeNum: safeNum,
    renderLangPills: renderLangPills, renderTabs: renderTabs,
    renderStageStrip: renderStageStrip, renderMeta: renderMeta,
    renderTierReasons: renderTierReasons, renderCostSummary: renderCostSummary,
    renderStaticChecks: renderStaticChecks, renderUsageSnippets: renderUsageSnippets,
    renderHarnessTabs: renderHarnessTabs, renderRepairStepper: renderRepairStepper,
    renderFuzzStats: renderFuzzStats, renderCrashes: renderCrashes,
    renderRankingTable: renderRankingTable, renderFiltered: renderFiltered,
  };
})(window);
