// FuzzerLLM visualizer — DOM renderers (no innerHTML, modular <400 lines).
(function (global) {
  "use strict";

  var LANGUAGES = ["all", "python", "c", "cpp", "rust", "go", "js", "ts", "kotlin", "swift"];
  var LANG_LABELS = {
    all: "All",
    python: "Python",
    c: "C",
    cpp: "C++",
    rust: "Rust",
    go: "Go",
    js: "JS",
    ts: "TS",
    kotlin: "Kotlin",
    swift: "Swift",
  };

  function $(id) { return document.getElementById(id); }

  function panelBody(idOrEl) {
    var node = typeof idOrEl === "string" ? $(idOrEl) : idOrEl;
    if (!node) return null;
    return node.querySelector(".panel-body") || node;
  }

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
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-selected", idx === activeTab ? "true" : "false");
      btn.dataset.tabIndex = String(idx);
      if (tab.target_id || tab.slug) btn.title = String(tab.target_id || tab.slug);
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
      var info = progress[key];
      var status = "";
      var detail = "";
      if (info && typeof info === "object") {
        status = String(info.status || "").toLowerCase();
        detail = info.detail || info.message || "";
      } else if (info === true) {
        status = "done";
      } else if (typeof info === "string") {
        status = info.toLowerCase();
      }
      node.classList.remove("done", "active", "error", "pending");
      if (status === "done" || status === "completed" || status === "passed") {
        node.classList.add("done");
        node.dataset.status = "done";
      } else if (status === "active" || status === "running") {
        node.classList.add("active");
        node.dataset.status = "running";
      } else if (status === "error" || status === "failed" || status === "harness_defect") {
        node.classList.add("error");
        node.dataset.status = "error";
      } else {
        node.classList.add("pending");
        node.dataset.status = "pending";
      }
      node.title = detail;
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
      panelBody("target-meta"),
      [
        ["target_id", meta.target_id || meta.id || meta.name || ""],
        ["slug", summary.slug || meta.slug || ""],
        ["language", summary.language || meta.language || ""],
        ["strategy", summary.strategy || meta.strategy || ""],
        ["priority_score", summary.priority_score !== undefined ? summary.priority_score : meta.score],
        ["score_breakdown", summary.score_breakdown],
        ["static_status", summary.static_status],
        ["quality_tier", summary.quality_tier || meta.quality_tier || ""],
      ],
      "meta-row",
      "meta-key",
      "meta-val",
      "No target metadata."
    );
  }

  function renderTierReasons(data) {
    var node = panelBody("tier-reasons");
    if (!node) return;
    clear(node);
    var reasons =
      (data && data.tier_reasons) ||
      (data && data.summary && data.summary.tier_reasons) ||
      (data && data.trajectory && data.trajectory.tier_reasons) ||
      [];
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
    var cost =
      (data && (data.cost_summary || data.cost)) ||
      (data && data.trajectory && data.trajectory.cost_summary) ||
      {};
    var usd = cost.cost_usd !== undefined ? cost.cost_usd : cost.usd;
    renderKeyValueRows(
      panelBody("cost-summary"),
      [
        ["calls", cost.calls],
        ["tokens_prompt", cost.prompt_tokens !== undefined ? cost.prompt_tokens : cost.tokens_prompt],
        ["tokens_completion", cost.completion_tokens !== undefined ? cost.completion_tokens : cost.tokens_completion],
        ["tokens_total", cost.total_tokens !== undefined ? cost.total_tokens : cost.tokens_total],
        ["cost_usd", typeof usd === "number" ? "$" + usd.toFixed(4) : usd],
        ["model", cost.model],
      ],
      "cost-row",
      "cost-key",
      "cost-val",
      "No cost data."
    );
  }

  function renderStaticChecks(data) {
    var node = panelBody("static-checks-matrix");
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
      var statusText = String(step.status || "");
      var statusCell = el("td", "status-" + statusText.toLowerCase(), statusText);
      tr.appendChild(statusCell);
      var note = step.note || (Array.isArray(step.issues) && step.issues.length ? step.issues[0].message : "");
      tr.appendChild(el("td", "", note));
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    node.appendChild(table);
  }

  function renderUsageSnippets(data) {
    var node = panelBody("usage-snippets");
    if (!node) return;
    clear(node);
    var snippets = (data && data.usage_snippets) || [];
    if (!Array.isArray(snippets) || !snippets.length) {
      node.appendChild(el("div", "muted", "No caller/test usage snippets."));
      return;
    }
    snippets.forEach(function (snip) {
      var card = el("div", "snippet-card");
      var metaParts = [];
      if (snip.source_file) metaParts.push(snip.source_file + (snip.line ? ":" + snip.line : ""));
      if (snip.caller_name) metaParts.push("(" + snip.caller_name + ")");
      if (snip.is_from_test) metaParts.push("[test]");
      card.appendChild(el("div", "snippet-meta", metaParts.join(" ") || "snippet"));
      var pre = el("pre", "harness-pre");
      pre.textContent = typeof snip === "string" ? snip : snip.snippet || snip.code || "";
      card.appendChild(pre);
      node.appendChild(card);
    });
  }

  function renderHarnessTabs(data, activeCodeTab, onSwitchCodeTab) {
    var node = panelBody("harness-code");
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
    });
    tabs.forEach(function (t) {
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
    if (!Array.isArray(attempts) || !attempts.length) {
      if (details) details.appendChild(el("div", "muted", "No repair attempts."));
      if (indicator) indicator.textContent = "";
      return;
    }
    var idx = ((repairIndex % attempts.length) + attempts.length) % attempts.length;
    var attempt = attempts[idx];
    if (indicator) indicator.textContent = "Attempt " + (idx + 1) + " / " + attempts.length;
    var errorsTransition =
      attempt.errors_before !== undefined || attempt.errors_after !== undefined
        ? String(attempt.errors_before !== undefined ? attempt.errors_before : "?") +
          " → " +
          String(attempt.errors_after !== undefined ? attempt.errors_after : "?")
        : "";
    var regressions =
      Array.isArray(attempt.regression_violations) && attempt.regression_violations.length
        ? attempt.regression_violations.join("; ")
        : "";
    renderKeyValueRows(
      details,
      [
        ["attempt", attempt.attempt !== undefined ? attempt.attempt : attempt.iteration],
        ["stage", attempt.stage],
        ["status", attempt.status || attempt.result || ""],
        ["errors", errorsTransition],
        ["warnings_after", attempt.warnings_after],
        ["cycle_detected", attempt.cycle_detected !== undefined ? String(attempt.cycle_detected) : ""],
        ["regressions", regressions],
        ["patch_summary", attempt.patch_summary || attempt.summary || ""],
        ["error", attempt.error],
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
    var sc = (data && data.static_checks) || {};
    var traj = (data && data.trajectory) || {};
    renderKeyValueRows(
      panelBody("fuzz-stats"),
      [
        ["static_status", (data && data.summary && data.summary.static_status) || sc.overall_status || fuzz.static_status],
        ["error_count", sc.error_count !== undefined ? sc.error_count : traj.error_count],
        ["warning_count", sc.warning_count !== undefined ? sc.warning_count : traj.warning_count],
        ["skipped_count", sc.skipped_count !== undefined ? sc.skipped_count : traj.skipped_count],
        ["runs", fuzz.runs],
        ["cov_edges", fuzz.cov_edges !== undefined ? fuzz.cov_edges : (data && data.summary && data.summary.cov_edges)],
        ["corpus_size", fuzz.corpus_size],
      ],
      "fuzz-row",
      "fuzz-key",
      "fuzz-val",
      "Static-only mode (no target execution)."
    );
  }

  function renderCrashes(data) {
    var container = panelBody("crash-tbody");
    if (!container) return;
    clear(container);
    var crashes = (data && (data.crashes || data.crash_artifacts)) || [];
    if (!Array.isArray(crashes) || !crashes.length) {
      var triage = data && data.triage_report;
      if (triage && typeof triage === "object" && Object.keys(triage).length) {
        var pre = el("pre", "harness-pre");
        pre.textContent = JSON.stringify(triage, null, 2);
        container.appendChild(pre);
        return;
      }
      container.appendChild(el("div", "muted", "No crash artifacts (static-only run)."));
      return;
    }
    crashes.forEach(function (crash) {
      container.appendChild(
        el("div", "meta-row", (crash.artifact_path || "") + " — " + (crash.classification || ""))
      );
    });
  }

  function rowSortValue(row, key) {
    if (key === "complexity") {
      return row.complexity_proxy !== undefined && row.complexity_proxy !== null
        ? row.complexity_proxy
        : row.complexity;
    }
    return row[key];
  }

  function renderRankingTable(items, sortKey, sortAsc, activeLang, onSort) {
    var container = panelBody("ranking-table");
    if (!container) return;
    clear(container);
    var rows = items.filter(function (row) {
      if (!activeLang || activeLang === "all") return true;
      return String(row.language || "").toLowerCase() === activeLang;
    });
    rows.sort(function (a, b) {
      var av = rowSortValue(a, sortKey);
      var bv = rowSortValue(b, sortKey);
      var cmp = typeof av === "number" && typeof bv === "number"
        ? av - bv
        : String(av !== undefined && av !== null ? av : "").localeCompare(
            String(bv !== undefined && bv !== null ? bv : "")
          );
      return sortAsc ? cmp : -cmp;
    });
    if (!rows.length) {
      container.appendChild(el("div", "muted", "No target_ranking.json entries."));
      return;
    }
    var table = el("table", "data-table");
    var thead = el("thead");
    var hrow = el("tr");
    [
      ["target_id", "Target"],
      ["language", "Language"],
      ["priority_score", "Priority Score"],
      ["complexity", "Complexity"],
    ].forEach(function (col) {
      var label = col[1] + (sortKey === col[0] ? (sortAsc ? " ▲" : " ▼") : "");
      var th = el("th", "sortable", label);
      th.addEventListener("click", function () { onSort(col[0]); });
      hrow.appendChild(th);
    });
    thead.appendChild(hrow);
    table.appendChild(thead);
    var tbody = el("tbody");
    rows.forEach(function (row) {
      var tr = el("tr");
      var complexity =
        row.complexity_proxy !== undefined && row.complexity_proxy !== null
          ? row.complexity_proxy
          : row.complexity;
      [row.target_id, row.language, row.priority_score, complexity].forEach(function (v) {
        tr.appendChild(el("td", "", v !== undefined && v !== null ? v : ""));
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
