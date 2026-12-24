// FuzzerLLM visualizer — run KPI strip, compliance badge & header pills (pure DOM).
(function (global) {
  "use strict";

  function fetchCompliance() {
    if (global.FuzzerApi && typeof global.FuzzerApi.fetchCompliance === "function") {
      return global.FuzzerApi.fetchCompliance();
    }
    return fetch("api/compliance")
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) { return d || { projects: {}, compliant_count: 0, total: 0 }; })
      .catch(function () { return { projects: {}, compliant_count: 0, total: 0 }; });
  }

  function fetchSummary() {
    if (global.FuzzerApi && typeof global.FuzzerApi.fetchSummary === "function") {
      return global.FuzzerApi.fetchSummary();
    }
    return fetch("api/summary")
      .then(function (r) { return r.ok ? r.json() : {}; })
      .catch(function () { return {}; });
  }

  function clear(node) {
    if (!node) return;
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function make(tag, cls, text) {
    var el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text !== undefined && text !== null) el.textContent = String(text);
    return el;
  }

  function renderComplianceBadge(container, compliance) {
    if (!container) return;
    clear(container);
    var c = compliance || {};
    var total = Number(c.total || 0);
    var compliant = Number(c.compliant_count || 0);

    var pill = make("span", "compliance-badge");
    var dot = make("span", "status-dot");

    if (total > 0) {
      var ok = compliant === total;
      pill.classList.add(ok ? "badge-ok" : "badge-warn");
      dot.classList.add(ok ? "dot-ok" : "dot-warn");
      pill.appendChild(dot);
      pill.appendChild(document.createTextNode("OSS-Fuzz: " + compliant + "/" + total + " compliant"));
    } else {
      pill.classList.add("badge-muted");
      dot.classList.add("dot-muted");
      pill.appendChild(dot);
      pill.appendChild(document.createTextNode("OSS-Fuzz: n/a"));
    }
    container.appendChild(pill);
  }

  function makeKpiCard(label, value, sub, extraClass) {
    var card = make("div", extraClass ? "kpi-card " + extraClass : "kpi-card");
    card.appendChild(make("div", "kpi-label", label));
    card.appendChild(make("div", "kpi-val", value));
    if (sub !== undefined && sub !== null && sub !== "") {
      card.appendChild(make("div", "kpi-sub", sub));
    }
    return card;
  }

  function computeCostUsd(summary, extra) {
    if (summary && typeof summary.total_cost_usd === "number") return summary.total_cost_usd;
    if (summary && typeof summary.cost_usd === "number") return summary.cost_usd;
    var tabs = extra && Array.isArray(extra.tabs) ? extra.tabs : [];
    var sum = 0;
    var found = false;
    tabs.forEach(function (t) {
      var c = t && (t.cost_usd !== undefined ? t.cost_usd : (t.cost_summary && t.cost_summary.cost_usd));
      if (typeof c === "number" && Number.isFinite(c)) {
        sum += c;
        found = true;
      }
    });
    return found ? sum : null;
  }

  function computeZeroError(summary, tabs) {
    if (summary && typeof summary.zero_error_count === "number") {
      return summary.zero_error_count;
    }
    if (Array.isArray(summary && summary.targets) && summary.targets.length) {
      return summary.targets.filter(function (t) {
        if (!t) return false;
        if (typeof t.error_count === "number") return t.error_count === 0;
        var st = String(t.static_status || "").toUpperCase();
        return st === "CLEAN" || st === "WARNING_ONLY";
      }).length;
    }
    if (Array.isArray(tabs) && tabs.length) {
      return tabs.filter(function (t) {
        if (!t) return false;
        if (typeof t.error_count === "number") return t.error_count === 0;
        var st = String(t.static_status || "").toUpperCase();
        return st === "CLEAN" || st === "WARNING_ONLY";
      }).length;
    }
    return null;
  }

  function updateHeaderPills(summary, extra) {
    var s = summary || {};
    var ex = extra || {};
    var runName = ex.runName || s.run_name || s.run_id || "";
    var model = ex.model || s.model || s.model_name || "";

    var runPill = document.getElementById("run-name-pill");
    if (runPill) {
      if (runName) {
        runPill.textContent = String(runName);
        runPill.hidden = false;
      } else {
        runPill.textContent = "Run";
      }
    }

    var modelPill = document.getElementById("model-pill");
    if (modelPill) {
      if (model) {
        modelPill.textContent = String(model);
        modelPill.hidden = false;
      } else {
        modelPill.hidden = true;
      }
    }
  }

  function renderRunSummaryBanner(container, summary, extra) {
    if (!container) return;
    clear(container);

    var s = summary && typeof summary === "object" ? summary : {};
    var ex = extra && typeof extra === "object" ? extra : {};
    var tabs = Array.isArray(ex.tabs) ? ex.tabs : [];

    updateHeaderPills(s, ex);

    var total =
      s.total_targets !== undefined
        ? s.total_targets
        : s.targets_total !== undefined
        ? s.targets_total
        : tabs.length;

    var tiers = s.tiers && typeof s.tiers === "object" ? s.tiers : {};
    var gold = Number(tiers.GOLD || 0);
    if (!gold && tabs.length) {
      tabs.forEach(function (t) {
        if (String((t && t.quality_tier) || "").toUpperCase() === "GOLD") gold += 1;
      });
    }

    var zeroErr = computeZeroError(s, tabs);
    var zeroErrSub = total > 0 && zeroErr !== null ? Math.round((zeroErr / total) * 100) + "% clean" : "";

    var avgQ = s.avg_quality_score;
    if ((avgQ === undefined || avgQ === null) && tabs.length) {
      var qVals = [];
      tabs.forEach(function (t) {
        var q = t && t.quality_score;
        if (typeof q === "number" && Number.isFinite(q)) qVals.push(q);
      });
      if (qVals.length) {
        avgQ = qVals.reduce(function (a, b) { return a + b; }, 0) / qVals.length;
      }
    }
    var avgQText = avgQ !== undefined && avgQ !== null && Number.isFinite(Number(avgQ))
      ? Number(avgQ).toFixed(1)
      : "—";

    var oracle = s.oracle_mode || "auto";
    var costUsd = computeCostUsd(s, ex);
    var costText = costUsd !== null ? "$" + costUsd.toFixed(4) : "n/a";

    var langs = Array.isArray(s.languages) ? s.languages.slice() : [];
    if (!langs.length && Array.isArray(s.targets)) {
      s.targets.forEach(function (t) {
        var l = t && t.language ? String(t.language).toLowerCase() : "";
        if (l && langs.indexOf(l) === -1) langs.push(l);
      });
    }
    if (!langs.length && tabs.length) {
      tabs.forEach(function (t) {
        var l = t && t.language ? String(t.language).toLowerCase() : "";
        if (l && langs.indexOf(l) === -1) langs.push(l);
      });
    }
    var langText = langs.length ? String(langs.length) : "0";
    var langSub = langs.length ? langs.slice(0, 4).join(", ") + (langs.length > 4 ? "…" : "") : "none";

    var isLive = Boolean(ex.isLive || s.in_progress || s.status === "running" || s.is_live);
    var statusText = isLive ? "Live" : (s.status ? String(s.status) : "Complete");
    var statusClass = isLive ? "kpi-status-live" : "kpi-status-done";

    var strip = make("div", "kpi-grid");
    strip.appendChild(makeKpiCard("Targets", String(total || 0), ""));
    strip.appendChild(makeKpiCard("GOLD", String(gold), total > 0 ? Math.round((gold / total) * 100) + "%" : "", "kpi-gold"));
    strip.appendChild(makeKpiCard("Zero-Error", zeroErr !== null ? String(zeroErr) : "—", zeroErrSub, "kpi-ok"));
    strip.appendChild(makeKpiCard("Avg Q", avgQText, "out of 100"));
    strip.appendChild(makeKpiCard("Oracle", String(oracle), ""));
    strip.appendChild(makeKpiCard("Cost", costText, s.duration_sec ? s.duration_sec + "s" : ""));
    strip.appendChild(makeKpiCard("Languages", langText, langSub));
    var statusCard = makeKpiCard("Status", statusText, ex.sseConnected ? "SSE connected" : "Static view", statusClass);
    strip.appendChild(statusCard);

    var sm = ex.smokeSummary && typeof ex.smokeSummary === "object" ? ex.smokeSummary : null;
    if (sm && (Number(sm.total || 0) > 0 || (Array.isArray(sm.results) && sm.results.length > 0))) {
      var smResults = Array.isArray(sm.results) ? sm.results : [];
      var smTotal = Number(sm.total || smResults.length || 0);
      var covPass = sm.passed_with_cov !== undefined
        ? Number(sm.passed_with_cov)
        : smResults.filter(function (r) { return r && r.status === "passed_with_cov"; }).length;
      var blindCnt = sm.passed_blind !== undefined
        ? Number(sm.passed_blind)
        : smResults.filter(function (r) { return r && r.status === "passed_blind"; }).length;
      var crashCnt = sm.crash_candidates !== undefined
        ? Number(sm.crash_candidates)
        : smResults.filter(function (r) { return r && r.status === "crash_candidate"; }).length;
      var totalExecs = sm.total_execs !== undefined
        ? Number(sm.total_execs)
        : smResults.reduce(function (acc, r) { return acc + Number((r && r.execs) || 0); }, 0);
      var execStr = totalExecs >= 1000000
        ? (totalExecs / 1000000).toFixed(2) + "M"
        : (totalExecs >= 1000 ? (totalExecs / 1000).toFixed(1) + "K" : String(totalExecs));
      strip.appendChild(makeKpiCard(
        "cov-pass",
        covPass + "/" + smTotal,
        "vs " + gold + " static GOLD",
        covPass > 0 ? "kpi-ok" : "kpi-warn"
      ));
      strip.appendChild(makeKpiCard("Execs", execStr, "bwrap smoke"));
      strip.appendChild(makeKpiCard(
        "Bug Hits",
        String(crashCnt),
        crashCnt > 0 ? "crash candidate(s)" : "none",
        crashCnt > 0 ? "kpi-warn" : ""
      ));
      strip.appendChild(makeKpiCard(
        "Blind",
        String(blindCnt),
        blindCnt > 0 ? "needs cov fix" : "clean",
        blindCnt > 0 ? "kpi-warn" : "kpi-ok"
      ));
    }

    container.appendChild(strip);
  }

  function initInsights(extra) {
    var badgeContainer = document.getElementById("compliance-badge");
    var summaryContainer = document.getElementById("run-summary");
    return Promise.all([fetchCompliance(), fetchSummary()]).then(function (pair) {
      var compliance = pair[0];
      var summary = pair[1];
      if (badgeContainer) renderComplianceBadge(badgeContainer, compliance);
      if (summaryContainer) renderRunSummaryBanner(summaryContainer, summary, extra);
      return { compliance: compliance, summary: summary };
    });
  }

  global.FuzzerInsights = {
    fetchCompliance: fetchCompliance,
    fetchSummary: fetchSummary,
    renderComplianceBadge: renderComplianceBadge,
    renderRunSummaryBanner: renderRunSummaryBanner,
    initInsights: initInsights,
  };
})(window);
