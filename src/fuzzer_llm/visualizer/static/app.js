// Atheris-LLM visualizer — vanilla JS, no innerHTML, relative API paths only.
(function () {
  "use strict";

  var PAGE_SIZE = 100;
  var FILTER_DEBOUNCE_MS = 300;

  var state = {
    tabs: [],
    activeTab: 0,
    tabData: null,
    repairAttempt: 0,
    filtered: {
      open: false,
      page: 1,
      query: "",
      debounceTimer: null,
    },
    sse: null,
  };

  function $(id) {
    return document.getElementById(id);
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function clear(node) {
    if (node) {
      node.textContent = "";
    }
  }

  function safeNum(value, fallback) {
    var n = Number(value);
    return Number.isFinite(n) ? n : fallback;
  }

  // --- Header / SSE status ---

  function setSseStatus(text, connected) {
    var node = $("sse-status");
    if (!node) return;
    node.textContent = text;
    node.classList.toggle("sse-connected", !!connected);
    node.classList.toggle("sse-disconnected", !connected);
  }

  // --- Tab bar ---

  function renderTabs(tabs) {
    var bar = $("tab-bar");
    if (!bar) return;
    clear(bar);
    state.tabs = Array.isArray(tabs) ? tabs : [];
    state.tabs.forEach(function (tab, i) {
      var idx = safeNum(tab.index !== undefined ? tab.index : i + 1, i + 1);
      var btn = el("button", "tab-btn");
      btn.type = "button";
      btn.dataset.tabIndex = String(idx);
      var num = el("span", "tab-num", "#" + idx);
      btn.appendChild(num);
      var tier = String(tab.quality_tier || tab.tier || tab.tier_name || "").toUpperCase();
      if (tier) {
        btn.appendChild(el("span", "tier-badge tier-" + tier, tier));
      }
      if (idx === state.activeTab) {
        btn.classList.add("tab-active");
      }
      btn.addEventListener("click", function () {
        selectTab(idx);
      });
      bar.appendChild(btn);
    });
    markActiveTabButton();
  }

  function markActiveTabButton() {
    var bar = $("tab-bar");
    if (!bar) return;
    var buttons = bar.querySelectorAll(".tab-btn");
    buttons.forEach(function (btn) {
      var idx = Number(btn.dataset.tabIndex);
      btn.classList.toggle("tab-active", idx === state.activeTab);
    });
  }

  // --- Stage strip ---

  function renderStageStrip(data) {
    var strip = $("stage-strip");
    if (!strip) return;
    var stages = strip.querySelectorAll("[data-stage]");
    var progress = (data && data.stages) || (data && data.progress) || {};
    stages.forEach(function (node) {
      var key = node.getAttribute("data-stage");
      var info = progress[key] || {};
      var status = info.status || (progress[key] === true ? "done" : "");
      node.classList.remove("stage-done", "stage-active", "stage-pending");
      if (status === "done") {
        node.classList.add("stage-done");
      } else if (status === "active" || status === "running") {
        node.classList.add("stage-active");
      } else {
        node.classList.add("stage-pending");
      }
      var detail = info.detail || info.message || "";
      node.title = detail ? String(detail) : "";
    });
  }

  // --- Target panels ---

  function renderMeta(data) {
    var node = $("target-meta");
    if (!node) return;
    clear(node);
    var meta = (data && data.target_meta) || (data && data.target) || {};
    var rows = [
      ["id", meta.id || meta.name || ""],
      ["module", meta.module || ""],
      ["function", meta.function || meta.func || ""],
      ["file", meta.file || meta.path || ""],
      ["lines", meta.lines || meta.line_range || ""],
      ["score", meta.score !== undefined ? meta.score : ""],
    ];
    rows.forEach(function (pair) {
      if (pair[1] === "" || pair[1] === undefined) return;
      var row = el("div", "meta-row");
      row.appendChild(el("span", "meta-key", pair[0]));
      row.appendChild(el("span", "meta-val", pair[1]));
      node.appendChild(row);
    });
  }

  function renderTierReasons(data) {
    var node = $("tier-reasons");
    if (!node) return;
    clear(node);
    var reasons = (data && data.tier_reasons) || [];
    if (!Array.isArray(reasons)) {
      reasons = reasons ? [reasons] : [];
    }
    if (!reasons.length) {
      node.appendChild(el("div", "muted", "No tier reasons."));
      return;
    }
    var list = el("ul", "reason-list");
    reasons.forEach(function (reason) {
      var item = el("li", "reason-item");
      if (typeof reason === "string") {
        item.textContent = reason;
      } else {
        item.appendChild(el("span", "reason-tier", reason.tier || ""));
        item.appendChild(el("span", "reason-text", reason.text || reason.reason || ""));
      }
      list.appendChild(item);
    });
    node.appendChild(list);
  }

  function renderCostSummary(data) {
    var node = $("cost-summary");
    if (!node) return;
    clear(node);
    var cost = (data && data.cost) || (data && data.cost_summary) || {};
    var fields = [
      ["tokens_prompt", cost.tokens_prompt !== undefined ? cost.tokens_prompt : cost.prompt_tokens],
      ["tokens_completion", cost.tokens_completion !== undefined ? cost.tokens_completion : cost.completion_tokens],
      ["tokens_total", cost.tokens_total !== undefined ? cost.tokens_total : cost.total_tokens],
      ["cost_usd", cost.cost_usd !== undefined ? cost.cost_usd : cost.usd],
      ["model", cost.model],
    ];
    fields.forEach(function (pair) {
      if (pair[1] === undefined || pair[1] === null || pair[1] === "") return;
      var row = el("div", "cost-row");
      row.appendChild(el("span", "cost-key", pair[0]));
      row.appendChild(el("span", "cost-val", pair[1]));
      node.appendChild(row);
    });
  }

  // --- Repair stepper ---

  function getAttempts() {
    var tr = (state.tabData && state.tabData.trajectory &&
      state.tabData.trajectory.repair_result) || {};
    var attempts = tr.attempts;
    return Array.isArray(attempts) ? attempts : [];
  }

  function renderRepairStepper() {
    var attempts = getAttempts();
    var prev = $("repair-prev");
    var next = $("repair-next");
    var indicator = $("repair-indicator");
    var details = $("repair-details");
    if (!attempts.length) {
      clear(details);
      if (details) details.appendChild(el("div", "muted", "No repair attempts."));
      if (indicator) indicator.textContent = "";
      return;
    }
    if (state.repairAttempt >= attempts.length) state.repairAttempt = 0;
    if (state.repairAttempt < 0) state.repairAttempt = attempts.length - 1;
    var attempt = attempts[state.repairAttempt];
    if (indicator) {
      indicator.textContent = "Attempt " + (state.repairAttempt + 1) + " / " + attempts.length;
    }
    clear(details);
    var fields = [
      ["status", attempt.status || attempt.result || ""],
      ["iteration", attempt.iteration !== undefined ? attempt.iteration : ""],
      ["patch_summary", attempt.patch_summary || attempt.summary || ""],
      ["stdout_tail", attempt.stdout_tail || attempt.output_tail || ""],
    ];
    fields.forEach(function (pair) {
      if (pair[1] === "" || pair[1] === undefined) return;
      var row = el("div", "repair-row");
      row.appendChild(el("span", "repair-key", pair[0]));
      row.appendChild(el("span", "repair-val", pair[1]));
      details.appendChild(row);
    });
    if (prev) prev.disabled = false;
    if (next) next.disabled = false;
  }

  function stepRepair(delta) {
    var attempts = getAttempts();
    if (!attempts.length) return;
    state.repairAttempt = (state.repairAttempt + delta + attempts.length) % attempts.length;
    renderRepairStepper();
  }

  // --- Harness code ---

  function renderHarness(data) {
    var node = $("harness-code");
    if (!node) return;
    clear(node);
    var code = (data && data.harness_code) ||
      (data && data.trajectory && data.trajectory.harness_code) || "";
    var pre = el("pre", "harness-pre");
    pre.textContent = typeof code === "string" ? code : JSON.stringify(code, null, 2);
    node.appendChild(pre);
  }

  // --- Fuzz stats ---

  function renderFuzzStats(data) {
    var node = $("fuzz-stats");
    if (!node) return;
    clear(node);
    var fuzz = (data && data.fuzz_stats) || (data && data.fuzzing) || {};
    var fields = [
      ["runs", fuzz.runs],
      ["exec_per_sec", fuzz.exec_per_sec],
      ["cov_edges", fuzz.cov_edges],
      ["features", fuzz.features],
      ["corpus_size", fuzz.corpus_size],
    ];
    var any = false;
    fields.forEach(function (pair) {
      if (pair[1] === undefined || pair[1] === null) return;
      any = true;
      var row = el("div", "fuzz-row");
      row.appendChild(el("span", "fuzz-key", pair[0]));
      row.appendChild(el("span", "fuzz-val", pair[1]));
      node.appendChild(row);
    });
    if (!any) {
      node.appendChild(el("div", "muted", "No fuzz stats."));
    }
  }

  // --- Crash triage table ---

  function renderCrashes(data) {
    var tbody = $("crash-tbody");
    if (!tbody) return;
    clear(tbody);
    var crashes = (data && data.crashes) || (data && data.crash_artifacts) || [];
    if (!Array.isArray(crashes) || !crashes.length) {
      var emptyRow = document.createElement("tr");
      var td = document.createElement("td");
      td.colSpan = 4;
      td.className = "muted";
      td.textContent = "No crash artifacts.";
      emptyRow.appendChild(td);
      tbody.appendChild(emptyRow);
      return;
    }
    crashes.forEach(function (crash) {
      var tr = document.createElement("tr");
      var cells = [
        crash.artifact_path || crash.path || "",
        crash.classification || "",
        crash.exception_type || "",
        crash.reproduced === undefined ? "" : String(crash.reproduced),
      ];
      cells.forEach(function (text) {
        var td = document.createElement("td");
        td.textContent = String(text);
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
  }

  // --- Tab selection / rendering ---

  function renderTab(data) {
    state.tabData = data || {};
    state.repairAttempt = 0;
    renderMeta(state.tabData);
    renderTierReasons(state.tabData);
    renderCostSummary(state.tabData);
    renderStageStrip(state.tabData);
    renderRepairStepper();
    renderHarness(state.tabData);
    renderFuzzStats(state.tabData);
    renderCrashes(state.tabData);
  }

  function selectTab(idx) {
    state.activeTab = idx;
    markActiveTabButton();
    fetch("api/tab/" + encodeURIComponent(idx))
      .then(function (res) {
        if (!res.ok) throw new Error("HTTP " + res.status);
        return res.json();
      })
      .then(renderTab)
      .catch(function (err) {
        console.error("Failed to load tab", idx, err);
        var node = $("run-summary");
        if (node) node.textContent = "Failed to load tab " + (idx + 1);
      });
  }

  // --- Filtered drawer ---

  function setFilteredOpen(open) {
    state.filtered.open = !!open;
    var drawer = $("filtered-drawer");
    if (!drawer) return;
    drawer.hidden = !state.filtered.open;
    drawer.classList.toggle("open", state.filtered.open);
    if (state.filtered.open && !$("filtered-list").hasChildNodes()) {
      loadFiltered();
    }
  }

  function loadFiltered() {
    var url = "api/filtered?page=" + state.filtered.page +
      "&page_size=" + PAGE_SIZE +
      "&q=" + encodeURIComponent(state.filtered.query);
    fetch(url)
      .then(function (res) {
        if (!res.ok) throw new Error("HTTP " + res.status);
        return res.json();
      })
      .then(function (data) {
        renderFiltered(data || {});
      })
      .catch(function (err) {
        console.error("Failed to load filtered list", err);
        var list = $("filtered-list");
        if (list) list.appendChild(el("div", "muted", "Failed to load results."));
      });
  }

  function renderFiltered(data) {
    var list = $("filtered-list");
    var pageInfo = $("filtered-page");
    if (!list) return;
    clear(list);
    var items = Array.isArray(data.items) ? data.items :
      (Array.isArray(data.results) ? data.results : []);
    var total = safeNum(data.total, items.length);
    var pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
    if (pageInfo) {
      pageInfo.textContent = "Page " + state.filtered.page + " of " + pages;
    }
    var prev = $("filtered-prev");
    var next = $("filtered-next");
    if (prev) prev.disabled = state.filtered.page <= 1;
    if (next) next.disabled = state.filtered.page >= pages;
    if (!items.length) {
      list.appendChild(el("div", "muted", "No matching entries."));
      return;
    }
    items.forEach(function (item) {
      var row = el("div", "filtered-item");
      var title = item.title || item.name || item.id || item.path || "";
      row.appendChild(el("span", "filtered-title", title));
      var sub = item.reason || item.summary || item.detail || "";
      if (sub) row.appendChild(el("span", "filtered-sub", sub));
      list.appendChild(row);
    });
  }

  function filteredSearch(value) {
    state.filtered.query = value || "";
    state.filtered.page = 1;
    if (state.filtered.debounceTimer) {
      clearTimeout(state.filtered.debounceTimer);
    }
    state.filtered.debounceTimer = setTimeout(function () {
      state.filtered.debounceTimer = null;
      if (state.filtered.open) loadFiltered();
    }, FILTER_DEBOUNCE_MS);
  }

  // --- SSE ---

  function connectSse() {
    if (typeof EventSource === "undefined") {
      setSseStatus("Offline", false);
      return;
    }
    var source;
    try {
      source = new EventSource("api/events");
    } catch (err) {
      setSseStatus("Offline", false);
      return;
    }
    state.sse = source;
    source.onopen = function () {
      setSseStatus("Connected", true);
    };
    source.onerror = function () {
      setSseStatus("Reconnecting", false);
      if (source.readyState === EventSource.CLOSED) {
        setTimeout(connectSse, 5000);
      }
    };
    source.onmessage = function (event) {
      var payload = null;
      try {
        payload = JSON.parse(event.data);
      } catch (err) {
        payload = null;
      }
      var summary = (payload && (payload.summary || payload.run_summary)) || null;
      var summaryNode = $("run-summary");
      if (summaryNode && summary) {
        summaryNode.textContent = typeof summary === "string"
          ? summary
          : JSON.stringify(summary);
      }
      refreshTabs();
      if (payload && (payload.tab_changed || payload.tabs_dirty)) {
        selectTab(state.activeTab);
      }
    };
  }

  function refreshTabs() {
    fetch("api/tabs")
      .then(function (res) {
        if (!res.ok) throw new Error("HTTP " + res.status);
        return res.json();
      })
      .then(function (data) {
        var tabs = Array.isArray(data) ? data : (data && data.tabs) || [];
        renderTabs(tabs);
        var summary = $("run-summary");
        if (summary && data && !Array.isArray(data) && data.summary) {
          summary.textContent = typeof data.summary === "string"
            ? data.summary : JSON.stringify(data.summary);
        }
      })
      .catch(function (err) {
        console.error("Failed to load tabs", err);
      });
  }

  // --- Wiring ---

  function init() {
    var toggle = $("btn-toggle-filtered");
    if (toggle) {
      toggle.addEventListener("click", function () {
        setFilteredOpen(!state.filtered.open);
      });
    }
    var search = $("filtered-search");
    if (search) {
      search.addEventListener("input", function (e) {
        filteredSearch(e.target.value);
      });
    }
    var fPrev = $("filtered-prev");
    var fNext = $("filtered-next");
    if (fPrev) {
      fPrev.addEventListener("click", function () {
        if (state.filtered.page > 1) {
          state.filtered.page -= 1;
          loadFiltered();
        }
      });
    }
    if (fNext) {
      fNext.addEventListener("click", function () {
        state.filtered.page += 1;
        loadFiltered();
      });
    }
    var rPrev = $("repair-prev");
    var rNext = $("repair-next");
    if (rPrev) {
      rPrev.addEventListener("click", function () {
        stepRepair(-1);
      });
    }
    if (rNext) {
      rNext.addEventListener("click", function () {
        stepRepair(1);
      });
    }
    var csvLink = document.querySelector("a[href='api/csv']");
    if (csvLink) {
      csvLink.setAttribute("href", "api/csv");
    }
    fetch("api/tabs")
      .then(function (res) {
        if (!res.ok) throw new Error("HTTP " + res.status);
        return res.json();
      })
      .then(function (data) {
        var tabs = Array.isArray(data) ? data : (data && data.tabs) || [];
        renderTabs(tabs);
        if (tabs.length) {
          var firstIdx = safeNum(tabs[0].index !== undefined ? tabs[0].index : 0, 0);
          selectTab(firstIdx);
        }
      })
      .catch(function (err) {
        console.error("Failed to load tabs", err);
        var node = $("run-summary");
        if (node) node.textContent = "Failed to load tabs.";
      });
    connectSse();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();