// FuzzerLLM visualizer — code-first RFC-LLM app controller (zero HTML string injection).
(function () {
  "use strict";

  var api = window.FuzzerApi;
  var ui = window.FuzzerRenderers;
  var PAGE_SIZE = 100;
  var FILTER_DEBOUNCE_MS = 300;
  var SSE_REFRESH_DEBOUNCE_MS = 300;
  var MAX_LIVE_EVENTS = 200;

  var MODES = ["targets", "overview", "live"];
  var SUBTABS = ["harness", "split", "source", "scripts", "ossfuzz", "checks", "seeds", "callers"];

  var REFRESH_EVENTS = {
    stage_done: true,
    target_started: true,
    target_done: true,
    target_completed: true,
    run_done: true,
    batch_done: true,
  };

  var state = {
    mode: "targets",
    subtab: "harness",
    tabs: [],
    ranking: [],
    compliance: { projects: {}, compliant_count: 0, total: 0 },
    summary: {},
    smokeSummary: {},
    activeLang: "all",
    activeTier: "all",
    searchQuery: "",
    activeTab: 0,
    tabData: null,
    wrapped: false,
    sortKey: "priority_score",
    sortAsc: false,
    sseConnected: false,
    sseHandle: null,
    sseRefreshTimer: null,
    sseReloadActiveTab: false,
    liveEvents: [],
    toastTimer: null,
    filtered: {
      open: false,
      page: 1,
      query: "",
      debounceTimer: null,
    },
  };

  function showToast(message) {
    var toast = ui.$("toast");
    if (!toast) return;
    toast.textContent = String(message || "");
    toast.hidden = false;
    toast.classList.add("visible");
    if (state.toastTimer) clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(function () {
      toast.classList.remove("visible");
      toast.hidden = true;
      state.toastTimer = null;
    }, 1800);
  }

  function setSseStatus(text, connected) {
    state.sseConnected = !!connected;
    var node = ui.$("sse-status");
    if (node) {
      node.textContent = text;
      node.classList.toggle("sse-connected", !!connected);
      node.classList.toggle("sse-disconnected", !connected);
    }
    var dot = ui.$("sse-dot");
    if (dot) {
      dot.classList.toggle("dot-ok", !!connected);
      dot.classList.toggle("dot-warn", !connected);
    }
    refreshSummaryBanner();
  }

  function computeLangCounts() {
    var counts = { _total: state.tabs.length };
    state.tabs.forEach(function (t) {
      var l = String((t && t.language) || "python").toLowerCase();
      counts[l] = (counts[l] || 0) + 1;
    });
    return counts;
  }

  function getFilteredTabs() {
    var q = state.searchQuery.trim().toLowerCase();
    var tier = state.activeTier.toUpperCase();
    var lang = state.activeLang.toLowerCase();
    return state.tabs.filter(function (t) {
      if (!t) return false;
      if (lang && lang !== "all" && String(t.language || "python").toLowerCase() !== lang) {
        return false;
      }
      if (tier && tier !== "ALL" && String(t.quality_tier || "").toUpperCase() !== tier) {
        return false;
      }
      if (q) {
        var hay = [
          t.target_id || "",
          t.slug || "",
          t.file_path || "",
          t.language || "",
          t.quality_tier || "",
        ].join(" ").toLowerCase();
        if (hay.indexOf(q) === -1) return false;
      }
      return true;
    });
  }

  function getComplianceForTab(tabData) {
    var slug = tabData && tabData.summary && tabData.summary.slug;
    if (!slug || !state.compliance || !state.compliance.projects) return null;
    return state.compliance.projects[slug] || null;
  }

  function setMode(mode) {
    if (MODES.indexOf(mode) === -1) return;
    state.mode = mode;
    document.querySelectorAll(".mode-btn[data-mode]").forEach(function (btn) {
      var active = btn.getAttribute("data-mode") === mode;
      btn.classList.toggle("mode-active", active);
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", active ? "true" : "false");
    });
    MODES.forEach(function (m) {
      var panel = ui.$("view-" + m);
      if (!panel) return;
      panel.hidden = m !== mode;
      panel.classList.toggle("active", m === mode);
    });
    if (mode === "overview") renderOverview();
    if (mode === "live") renderLive();
  }

  function setSubtab(subtab) {
    if (SUBTABS.indexOf(subtab) === -1) return;
    state.subtab = subtab;
    var bar = ui.$("workspace-subtabs");
    if (bar) {
      bar.querySelectorAll("[data-subtab]").forEach(function (btn) {
        var active = btn.getAttribute("data-subtab") === subtab;
        btn.classList.toggle("active", active);
        btn.setAttribute("aria-selected", active ? "true" : "false");
      });
    }
    SUBTABS.forEach(function (name) {
      var pane = ui.$("subtab-" + name);
      if (!pane) return;
      pane.hidden = name !== subtab;
      pane.classList.toggle("active", name === subtab);
    });
  }

  function applyWrapClass() {
    document.querySelectorAll(".code-view, .code-viewport").forEach(function (node) {
      node.classList.toggle("code-wrap", state.wrapped);
    });
    var btn = ui.$("btn-toggle-wrap");
    if (btn) {
      btn.textContent = state.wrapped ? "Wrap: On" : "Wrap";
      btn.setAttribute("aria-pressed", state.wrapped ? "true" : "false");
      btn.classList.toggle("active", state.wrapped);
    }
  }

  function toggleWrap() {
    state.wrapped = !state.wrapped;
    applyWrapClass();
  }

  function copyActiveHarness() {
    var code = ui.getHarnessCode(state.tabData);
    if (!code) {
      showToast("No harness code to copy");
      return;
    }
    if (window.FuzzerHighlight && typeof window.FuzzerHighlight.copyText === "function") {
      window.FuzzerHighlight.copyText(code, function (ok) {
        showToast(ok ? "Copied harness" : "Copy failed");
      });
    } else if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(code).then(function () {
        showToast("Copied harness");
      });
    }
  }

  function rerenderSidebar() {
    var visible = getFilteredTabs();
    var countBadge = ui.$("mode-targets-count");
    if (countBadge) {
      countBadge.textContent = visible.length === state.tabs.length
        ? String(state.tabs.length)
        : visible.length + "/" + state.tabs.length;
    }
    ui.renderLangPills(
      state.activeLang,
      function (lang) {
        state.activeLang = lang;
        rerenderSidebar();
        renderOverview();
      },
      computeLangCounts()
    );
    ui.renderTargetSidebar(visible, state.activeTab, selectTab);
  }

  function refreshSummaryBanner() {
    if (!window.FuzzerInsights) return;
    var summaryEl = ui.$("run-summary");
    if (summaryEl) {
      window.FuzzerInsights.renderRunSummaryBanner(summaryEl, state.summary, {
        tabs: state.tabs,
        compliance: state.compliance,
        smokeSummary: state.smokeSummary,
        sseConnected: state.sseConnected,
        isLive: state.liveEvents.length > 0 && state.sseConnected,
      });
    }
    var badgeEl = ui.$("compliance-badge");
    if (badgeEl) {
      window.FuzzerInsights.renderComplianceBadge(badgeEl, state.compliance);
    }
  }

  function renderOverview() {
    refreshSummaryBanner();
    var charts = window.FuzzerCharts;
    if (charts) {
      var tiers = (state.summary && state.summary.tiers) || null;
      if (!tiers) {
        tiers = { GOLD: 0, SILVER: 0, BRONZE: 0, REJECTED: 0 };
        state.tabs.forEach(function (t) {
          var k = String((t && t.quality_tier) || "").toUpperCase();
          if (k) tiers[k] = (tiers[k] || 0) + 1;
        });
      }
      charts.renderTierChart(ui.$("chart-tiers"), tiers, function (tier) {
        state.activeTier = tier;
        var sel = ui.$("tier-filter");
        if (sel) sel.value = tier;
        rerenderSidebar();
        setMode("targets");
      });
      charts.renderScoreHistogram(ui.$("chart-scores"), state.tabs);
      charts.renderLanguageChart(ui.$("chart-languages"), state.tabs, function (lang) {
        state.activeLang = lang;
        rerenderSidebar();
        setMode("targets");
      });
      charts.renderOutcomesCard(ui.$("chart-outcomes"), state.tabs);
    }
    rerenderRanking();
  }

  function renderLive() {
    ui.renderStageStrip(state.tabData);
    ui.renderLiveFeed(state.liveEvents);
    ui.renderRecentTargets(state.tabs, function (idx) {
      selectTab(idx);
      setMode("targets");
    });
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
      },
      function (row) {
        var match = state.tabs.find(function (t) {
          return t && row && t.target_id === row.target_id;
        });
        if (match) {
          selectTab(ui.safeNum(match.index, 1));
          setMode("targets");
        } else {
          showToast("Target not found in generated runs");
        }
      }
    );
  }

  function renderTab(data) {
    state.tabData = data || {};
    var complianceProject = getComplianceForTab(state.tabData);
    ui.renderVerdictBar(state.tabData, {
      wrapped: state.wrapped,
      onCopyHarness: copyActiveHarness,
      onToggleWrap: toggleWrap,
    });
    ui.renderHarnessPane(state.tabData, state.wrapped, showToast);
    ui.renderSplitPane(state.tabData, state.wrapped, showToast);
    ui.renderSourcePane(state.tabData, state.wrapped);
    ui.renderScriptsPane(state.tabData, state.wrapped);
    ui.renderOssFuzzPane(state.tabData, complianceProject, state.wrapped);
    ui.renderChecksPane(state.tabData, complianceProject);
    ui.renderSeedsPane(state.tabData, showToast);
    ui.renderCallersPane(state.tabData, state.wrapped);
    ui.renderStageStrip(state.tabData);
    applyWrapClass();
  }

  function selectTab(idx) {
    state.activeTab = idx;
    rerenderSidebar();
    api
      .fetchTab(idx)
      .then(function (data) {
        if (state.activeTab !== idx) return;
        renderTab(data);
      })
      .catch(function (err) {
        console.error("Failed to load tab", idx, err);
        showToast("Failed to load target #" + idx);
      });
  }

  function stepTarget(delta) {
    var visible = getFilteredTabs();
    if (!visible.length) return;
    var curIdx = visible.findIndex(function (t, i) {
      return ui.safeNum(t.index !== undefined ? t.index : i + 1, i + 1) === state.activeTab;
    });
    var nextPos = curIdx === -1 ? 0 : (curIdx + delta + visible.length) % visible.length;
    var target = visible[nextPos];
    var targetIndex = ui.safeNum(target.index !== undefined ? target.index : nextPos + 1, nextPos + 1);
    selectTab(targetIndex);
    var card = document.querySelector('.target-card[data-tab-index="' + targetIndex + '"]');
    if (card && typeof card.scrollIntoView === "function") {
      card.scrollIntoView({ block: "nearest" });
    }
  }

  function loadFiltered() {
    api
      .fetchFiltered(state.filtered.page, PAGE_SIZE, state.filtered.query)
      .then(function (data) {
        ui.renderFilteredList(data || {}, state.filtered.page, PAGE_SIZE);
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
    if (state.filtered.open) loadFiltered();
  }

  function fetchInsightsData() {
    var smokePromise = typeof api.fetchSmokeSummary === "function"
      ? api.fetchSmokeSummary()
      : Promise.resolve({});
    return Promise.all([api.fetchCompliance(), api.fetchSummary(), smokePromise]).then(function (triple) {
      state.compliance = triple[0] || { projects: {}, compliant_count: 0, total: 0 };
      state.summary = triple[1] || {};
      state.smokeSummary = triple[2] || {};
      refreshSummaryBanner();
    });
  }

  function refreshAll(preserveActive) {
    var tabsPromise = api
      .fetchTabs()
      .then(function (data) {
        state.tabs = Array.isArray(data) ? data : (data && data.tabs) || [];
        var hasActive = state.tabs.some(function (t, i) {
          return ui.safeNum(t.index !== undefined ? t.index : i + 1, i + 1) === state.activeTab;
        });
        if (state.tabs.length && (!preserveActive || !hasActive)) {
          selectTab(ui.safeNum(state.tabs[0].index, 1));
        } else {
          rerenderSidebar();
        }
      })
      .catch(function (err) {
        console.error("Failed to load tabs", err);
      });

    var rankingPromise = api
      .fetchRanking()
      .then(function (data) {
        state.ranking = data && Array.isArray(data.targets) ? data.targets : [];
        rerenderRanking();
      })
      .catch(function () {
        state.ranking = [];
        rerenderRanking();
      });

    var insightsPromise = fetchInsightsData();

    // Update filtered badge count on startup without opening drawer
    api.fetchFiltered(1, 1, "").then(function (data) {
      var badge = ui.$("filtered-count-badge");
      if (badge && data && data.total !== undefined) badge.textContent = String(data.total);
    }).catch(function () {});

    return Promise.all([tabsPromise, rankingPromise, insightsPromise]).then(function () {
      refreshSummaryBanner();
      if (state.mode === "overview") renderOverview();
      if (state.mode === "live") renderLive();
    });
  }

  function scheduleSseRefresh(reloadActiveTab) {
    if (reloadActiveTab) state.sseReloadActiveTab = true;
    if (state.sseRefreshTimer) return;
    state.sseRefreshTimer = setTimeout(function () {
      var shouldReloadTab = state.sseReloadActiveTab;
      state.sseRefreshTimer = null;
      state.sseReloadActiveTab = false;
      refreshAll(true).then(function () {
        if (shouldReloadTab && state.activeTab) {
          selectTab(state.activeTab);
        }
      });
    }, SSE_REFRESH_DEBOUNCE_MS);
  }

  function handleSseEvent(payload) {
    if (!payload || typeof payload !== "object") return;
    state.liveEvents.push(payload);
    if (state.liveEvents.length > MAX_LIVE_EVENTS) {
      state.liveEvents.shift();
    }
    if (state.mode === "live") {
      ui.renderLiveFeed(state.liveEvents);
    }
    var eventType = String(payload.event_type || payload.type || "").toLowerCase();
    var shouldReload = Boolean(payload.tab_changed || payload.tabs_dirty) || Boolean(REFRESH_EVENTS[eventType]);
    if (shouldReload) {
      scheduleSseRefresh(true);
    }
  }

  function isTypingInField(ev) {
    var t = ev.target;
    if (!t) return false;
    var tag = t.tagName;
    return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || t.isContentEditable;
  }

  function bindEvents() {
    document.querySelectorAll(".mode-btn[data-mode]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        setMode(btn.getAttribute("data-mode"));
      });
    });

    var subtabsBar = ui.$("workspace-subtabs");
    if (subtabsBar) {
      subtabsBar.querySelectorAll("[data-subtab]").forEach(function (btn) {
        btn.addEventListener("click", function () {
          setSubtab(btn.getAttribute("data-subtab"));
        });
      });
    }

    var targetSearch = ui.$("target-search");
    if (targetSearch) {
      targetSearch.addEventListener("input", function (e) {
        state.searchQuery = e.target.value || "";
        rerenderSidebar();
      });
    }

    var tierFilter = ui.$("tier-filter");
    if (tierFilter) {
      tierFilter.addEventListener("change", function (e) {
        state.activeTier = e.target.value || "all";
        rerenderSidebar();
      });
    }

    var copyBtn = ui.$("btn-copy-harness");
    if (copyBtn) copyBtn.addEventListener("click", copyActiveHarness);

    var wrapBtn = ui.$("btn-toggle-wrap");
    if (wrapBtn) wrapBtn.addEventListener("click", toggleWrap);

    var toggle = ui.$("btn-toggle-filtered");
    if (toggle) {
      toggle.addEventListener("click", function () {
        setFilteredOpen(!state.filtered.open);
      });
    }

    var fSearch = ui.$("filtered-search");
    if (fSearch) {
      fSearch.addEventListener("input", function (e) {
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

    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") {
        if (state.filtered.open) {
          setFilteredOpen(false);
          ev.preventDefault();
        } else if (document.activeElement && document.activeElement.id === "target-search") {
          document.activeElement.blur();
        }
        return;
      }
      if (isTypingInField(ev) || ev.metaKey || ev.ctrlKey || ev.altKey) return;
      if (ev.key === "/") {
        var s = ui.$("target-search");
        if (s) {
          ev.preventDefault();
          s.focus();
        }
        return;
      }
      if (state.mode === "targets" && (ev.key === "j" || ev.key === "ArrowDown")) {
        ev.preventDefault();
        stepTarget(1);
      } else if (state.mode === "targets" && (ev.key === "k" || ev.key === "ArrowUp")) {
        ev.preventDefault();
        stepTarget(-1);
      }
    });
  }

  function init() {
    setMode("targets");
    setSubtab("harness");
    bindEvents();
    refreshAll(false);

    state.sseHandle = api.connectSSE(handleSseEvent, setSseStatus);
    window.addEventListener("beforeunload", function () {
      if (state.sseHandle && typeof state.sseHandle.close === "function") {
        state.sseHandle.close();
      }
    });
  }

  window.FuzzerApp = {
    setMode: setMode,
    setSubtab: setSubtab,
    selectTab: selectTab,
    showToast: showToast,
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
