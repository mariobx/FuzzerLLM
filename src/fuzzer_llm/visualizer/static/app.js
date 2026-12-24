// FuzzerLLM visualizer — state & event wiring (requires api.js and renderers.js).
(function () {
  "use strict";

  var api = window.FuzzerApi;
  var ui = window.FuzzerRenderers;
  var PAGE_SIZE = 100;
  var FILTER_DEBOUNCE_MS = 300;

  var SSE_REFRESH_DEBOUNCE_MS = 250;
  var REFRESH_EVENTS = {
    stage_done: true,
    target_started: true,
    target_done: true,
    target_completed: true,
    run_done: true,
    batch_done: true,
  };

  var state = {
    tabs: [],
    ranking: [],
    activeLang: "all",
    activeTab: 0,
    activeCodeTab: "harness",
    tabData: null,
    repairAttempt: 0,
    sortKey: "priority_score",
    sortAsc: false,
    sseRefreshTimer: null,
    sseReloadActiveTab: false,
    sseHandle: null,
    filtered: {
      open: false,
      page: 1,
      query: "",
      debounceTimer: null,
    },
  };

  function setSseStatus(text, connected) {
    var node = ui.$("sse-status");
    if (!node) return;
    node.textContent = text;
    node.classList.toggle("sse-connected", !!connected);
    node.classList.toggle("sse-disconnected", !connected);
  }

  function getAttempts() {
    if (!state.tabData) return [];
    if (Array.isArray(state.tabData.repair_history) && state.tabData.repair_history.length) {
      return state.tabData.repair_history;
    }
    var rr = state.tabData.repair_result;
    if (rr && Array.isArray(rr.attempts) && rr.attempts.length) {
      return rr.attempts;
    }
    var tr =
      (state.tabData.trajectory && state.tabData.trajectory.repair_result) || {};
    return Array.isArray(tr.attempts) ? tr.attempts : [];
  }

  function rerenderHarness() {
    ui.renderHarnessTabs(state.tabData, state.activeCodeTab, function (tabKey) {
      state.activeCodeTab = tabKey;
      rerenderHarness();
    });
  }

  function rerenderTabs() {
    ui.renderLangPills(state.activeLang, function (lang) {
      state.activeLang = lang;
      rerenderTabs();
      rerenderRanking();
    });
    ui.renderTabs(state.tabs, state.activeTab, state.activeLang, selectTab);
  }

  function rerenderRanking() {
    ui.renderRankingTable(
      state.ranking,
      state.sortKey,
      state.sortAsc,
      state.activeLang,
      function (key) {
        if (state.sortKey === key) state.sortAsc = !state.sortAsc;
        else {
          state.sortKey = key;
          state.sortAsc = key === "target_id" || key === "language";
        }
        rerenderRanking();
      }
    );
  }

  function renderTab(data) {
    state.tabData = data || {};
    state.repairAttempt = 0;
    ui.renderMeta(state.tabData);
    ui.renderTierReasons(state.tabData);
    ui.renderCostSummary(state.tabData);
    ui.renderStageStrip(state.tabData);
    ui.renderStaticChecks(state.tabData);
    if (window.FuzzerQuality) {
      window.FuzzerQuality.renderQualityPanel(state.tabData);
      window.FuzzerQuality.renderBundleExtras(state.tabData);
    }
    ui.renderUsageSnippets(state.tabData);
    ui.renderRepairStepper(getAttempts(), state.repairAttempt);
    rerenderHarness();
    ui.renderFuzzStats(state.tabData);
    ui.renderCrashes(state.tabData);
  }

  function selectTab(idx) {
    state.activeTab = idx;
    rerenderTabs();
    api
      .fetchTab(idx)
      .then(renderTab)
      .catch(function (err) {
        console.error("Failed to load tab", idx, err);
        setSseStatus("Tab load failed", false);
      });
  }

  function loadFiltered() {
    api
      .fetchFiltered(state.filtered.page, PAGE_SIZE, state.filtered.query)
      .then(function (data) {
        ui.renderFiltered(data || {}, state.filtered.page, PAGE_SIZE);
      })
      .catch(function (err) {
        console.error("Failed to load filtered list", err);
      });
  }

  function setFilteredOpen(open) {
    state.filtered.open = !!open;
    var toggle = ui.$("btn-toggle-filtered");
    if (toggle) toggle.setAttribute("aria-expanded", state.filtered.open ? "true" : "false");
    var drawer = ui.$("filtered-drawer");
    if (!drawer) return;
    drawer.hidden = !state.filtered.open;
    drawer.classList.toggle("open", state.filtered.open);
    if (state.filtered.open && !ui.$("filtered-list").hasChildNodes()) {
      loadFiltered();
    }
  }

  function scheduleSseRefresh(reloadActiveTab) {
    if (reloadActiveTab) state.sseReloadActiveTab = true;
    if (state.sseRefreshTimer) return;
    state.sseRefreshTimer = setTimeout(function () {
      var shouldReloadTab = state.sseReloadActiveTab;
      state.sseRefreshTimer = null;
      state.sseReloadActiveTab = false;
      refreshAll();
      if (window.FuzzerInsights && typeof window.FuzzerInsights.initInsights === "function") {
        window.FuzzerInsights.initInsights();
      }
      if (shouldReloadTab && state.activeTab) {
        selectTab(state.activeTab);
      }
    }, SSE_REFRESH_DEBOUNCE_MS);
  }

  function handleSseEvent(payload) {
    if (!payload || typeof payload !== "object") return;
    var eventType = String(payload.event_type || payload.type || "").toLowerCase();
    var summary = payload.summary || payload.run_summary;
    if (summary && typeof summary === "string" && !window.FuzzerInsights) {
      var summaryNode = ui.$("run-summary");
      if (summaryNode) summaryNode.textContent = summary;
    }
    var shouldReload =
      Boolean(payload.tab_changed || payload.tabs_dirty) ||
      Boolean(REFRESH_EVENTS[eventType]);
    if (shouldReload) {
      scheduleSseRefresh(true);
    }
  }

  function refreshAll() {
    api
      .fetchTabs()
      .then(function (data) {
        state.tabs = Array.isArray(data) ? data : (data && data.tabs) || [];
        var hasActive = state.tabs.some(function (t, i) {
          return ui.safeNum(t.index !== undefined ? t.index : i + 1, i + 1) === state.activeTab;
        });
        if (state.tabs.length && !hasActive) {
          selectTab(ui.safeNum(state.tabs[0].index, 1));
          return;
        }
        rerenderTabs();
      })
      .catch(function (err) {
        console.error("Failed to load tabs", err);
      });
    api
      .fetchRanking()
      .then(function (data) {
        state.ranking = data && Array.isArray(data.targets) ? data.targets : [];
        rerenderRanking();
      })
      .catch(function () {
        state.ranking = [];
        rerenderRanking();
      });
  }

  function init() {
    var toggle = ui.$("btn-toggle-filtered");
    if (toggle) toggle.addEventListener("click", function () { setFilteredOpen(!state.filtered.open); });

    var search = ui.$("filtered-search");
    if (search) {
      search.addEventListener("input", function (e) {
        state.filtered.query = e.target.value || "";
        state.filtered.page = 1;
        if (state.filtered.debounceTimer) clearTimeout(state.filtered.debounceTimer);
        state.filtered.debounceTimer = setTimeout(function () {
          state.filtered.debounceTimer = null;
          if (state.filtered.open) loadFiltered();
        }, FILTER_DEBOUNCE_MS);
      });
    }

    var fPrev = ui.$("filtered-prev");
    var fNext = ui.$("filtered-next");
    if (fPrev) fPrev.addEventListener("click", function () { if (state.filtered.page > 1) { state.filtered.page -= 1; loadFiltered(); } });
    if (fNext) fNext.addEventListener("click", function () { state.filtered.page += 1; loadFiltered(); });

    var rPrev = ui.$("repair-prev");
    var rNext = ui.$("repair-next");
    if (rPrev) rPrev.addEventListener("click", function () {
      var a = getAttempts();
      if (!a.length) return;
      state.repairAttempt = (state.repairAttempt - 1 + a.length) % a.length;
      ui.renderRepairStepper(a, state.repairAttempt);
    });
    if (rNext) rNext.addEventListener("click", function () {
      var a = getAttempts();
      if (!a.length) return;
      state.repairAttempt = (state.repairAttempt + 1) % a.length;
      ui.renderRepairStepper(a, state.repairAttempt);
    });

    refreshAll();
    state.sseHandle = api.connectEventStream({
      onStatus: setSseStatus,
      onMessage: handleSseEvent,
    });
    window.addEventListener("beforeunload", function () {
      if (state.sseHandle && typeof state.sseHandle.close === "function") {
        state.sseHandle.close();
      }
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
