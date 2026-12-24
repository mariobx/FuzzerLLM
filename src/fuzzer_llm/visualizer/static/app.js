// FuzzerLLM visualizer — state & event wiring (requires api.js and renderers.js).
(function () {
  "use strict";

  var api = window.FuzzerApi;
  var ui = window.FuzzerRenderers;
  var PAGE_SIZE = 100;
  var FILTER_DEBOUNCE_MS = 300;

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
    var tr =
      (state.tabData &&
        state.tabData.trajectory &&
        state.tabData.trajectory.repair_result) ||
      {};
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
        var node = ui.$("run-summary");
        if (node) node.textContent = "Failed to load tab " + idx;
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
    var drawer = ui.$("filtered-drawer");
    if (!drawer) return;
    drawer.hidden = !state.filtered.open;
    drawer.classList.toggle("open", state.filtered.open);
    if (state.filtered.open && !ui.$("filtered-list").hasChildNodes()) {
      loadFiltered();
    }
  }

  function refreshAll() {
    api
      .fetchTabs()
      .then(function (data) {
        state.tabs = Array.isArray(data) ? data : (data && data.tabs) || [];
        rerenderTabs();
        if (state.tabs.length && !state.activeTab) {
          selectTab(ui.safeNum(state.tabs[0].index, 1));
        }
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
    api.connectEventStream({
      onStatus: setSseStatus,
      onMessage: function (payload) {
        var summaryNode = ui.$("run-summary");
        var summary = payload && (payload.summary || payload.run_summary);
        if (summaryNode && summary) {
          summaryNode.textContent = typeof summary === "string" ? summary : JSON.stringify(summary);
        }
        refreshAll();
        if (payload && (payload.tab_changed || payload.tabs_dirty) && state.activeTab) {
          selectTab(state.activeTab);
        }
      },
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
