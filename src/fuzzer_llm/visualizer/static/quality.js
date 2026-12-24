// FuzzerLLM visualizer — QuartetFuzz P1-P4 quality panel & bundle extras (zero DOM HTML parsing).
(function (global) {
  "use strict";

  function clearPanelBody(idOrEl) {
    var el = typeof idOrEl === "string" ? document.getElementById(idOrEl) : idOrEl;
    if (!el) return null;
    var body = el.querySelector(".panel-body") || el;
    while (body.firstChild) body.removeChild(body.firstChild);
    return body;
  }

  function make(tag, text, className) {
    var el = document.createElement(tag);
    if (text !== undefined && text !== null) el.textContent = String(text);
    if (className) el.className = className;
    return el;
  }

  function scoreClass(val, maxVal) {
    var ratio = maxVal > 0 ? val / maxVal : 0;
    if (ratio >= 0.72) return "q-fill-high";
    if (ratio >= 0.4) return "q-fill-mid";
    return "q-fill-low";
  }

  function renderPillList(container, label, items, cls) {
    if (!Array.isArray(items) || !items.length) return;
    var row = make("div", "", "q-meta-row");
    row.appendChild(make("span", label, "q-meta-label"));
    var group = make("div", "", "q-pill-group");
    items.forEach(function (it) {
      var text = typeof it === "string" ? it : (it && (it.reason || it.message || it.name || JSON.stringify(it))) || "";
      if (text) group.appendChild(make("span", text, cls));
    });
    row.appendChild(group);
    container.appendChild(row);
  }

  function renderQualityPanel(tabData, containerOverride) {
    var container = containerOverride
      ? clearPanelBody(containerOverride)
      : clearPanelBody("quality-score");
    if (!container) return;

    var data = tabData || {};
    var qs = data.quality_score;
    var traj = data.trajectory || {};
    var sc = data.static_checks || {};

    if (!qs || typeof qs !== "object") {
      container.appendChild(make("p", "No QuartetFuzz score recorded for this target.", "q-muted"));
      return;
    }

    var total = Number(qs.total !== undefined ? qs.total : qs.score || 0);
    if (!Number.isFinite(total)) total = 0;
    var oracleMode =
      qs.oracle_strength ||
      (data.summary && data.summary.oracle_strength) ||
      (data.summary && data.summary.oracle_mode) ||
      data.oracle_mode ||
      "unknown";

    var header = make("div", "", "q-header");
    var totalEl = make("span", total.toFixed(1) + " / 100", "q-total " + scoreClass(total, 100));
    var oracleBadge = make("span", "Oracle: " + oracleMode, "q-oracle");
    if (String(oracleMode).toLowerCase() === "strong") oracleBadge.classList.add("oracle-strong");
    else if (String(oracleMode).toLowerCase() === "weak" || String(oracleMode).toLowerCase() === "none") {
      oracleBadge.classList.add("oracle-weak");
    }
    header.appendChild(totalEl);
    header.appendChild(oracleBadge);

    var reachability = qs.reachability || qs.reachability_status || traj.reachability;
    if (reachability) {
      var rPill = make(
        "span",
        "Reachability: " + (typeof reachability === "string" ? reachability : reachability.status || "checked"),
        "q-pill"
      );
      header.appendChild(rPill);
    }
    container.appendChild(header);

    var metrics = [
      { label: "P1 Oracle", val: Number(qs.p1_oracle || 0) },
      { label: "P2 Protocol", val: Number(qs.p2_protocol || 0) },
      { label: "P3 Bounds", val: Number(qs.p3_bounds || 0) },
      { label: "P4 Adequacy", val: Number(qs.p4_adequacy || 0) },
    ];

    var bars = make("div", "", "q-bars");
    metrics.forEach(function (m) {
      var val = Number.isFinite(m.val) ? m.val : 0;
      var pct = Math.max(0, Math.min(100, (val / 25) * 100));
      var row = make("div", "", "q-row");

      var track = make("div", "", "q-track");
      var fill = make("div", "", "q-fill " + scoreClass(val, 25));
      fill.style.width = pct + "%";
      track.appendChild(fill);

      row.appendChild(make("span", m.label, "q-label"));
      row.appendChild(track);
      row.appendChild(make("span", val.toFixed(1) + " / 25", "q-val"));
      bars.appendChild(row);
    });
    container.appendChild(bars);

    var blockers = qs.blockers || traj.blockers || sc.blockers || [];
    renderPillList(container, "Blockers", Array.isArray(blockers) ? blockers : [blockers], "q-finding q-blocker");

    var sinks = qs.sinks || qs.sink_summary || traj.sinks || traj.sink_summary;
    if (sinks) {
      if (Array.isArray(sinks)) {
        renderPillList(container, "Sinks", sinks, "q-pill");
      } else if (typeof sinks === "string" || typeof sinks === "number") {
        var sRow = make("div", "", "q-meta-row");
        sRow.appendChild(make("span", "Sinks", "q-meta-label"));
        sRow.appendChild(make("span", String(sinks), "q-pill"));
        container.appendChild(sRow);
      } else if (typeof sinks === "object") {
        var sinkPairs = Object.keys(sinks).map(function (k) { return k + ": " + sinks[k]; });
        renderPillList(container, "Sinks", sinkPairs, "q-pill");
      }
    }

    if (Array.isArray(qs.findings) && qs.findings.length > 0) {
      renderPillList(container, "Findings", qs.findings, "q-finding");
    }
  }

  function renderBundleExtras(tabData, complianceProject, containerOverride) {
    var container = containerOverride
      ? clearPanelBody(containerOverride)
      : clearPanelBody("bundle-extras");
    if (!container) return;

    var data = tabData || {};
    var compliance = complianceProject || data.oss_fuzz_compliance || data.compliance;
    if (compliance && typeof compliance === "object") {
      var strip = make("div", "", "compliance-strip");
      var ok = !!compliance.compliant;
      var dot = make("span", "", "status-dot " + (ok ? "dot-ok" : "dot-warn"));
      var msg = ok ? "OSS-Fuzz compliant" : "OSS-Fuzz compliance issues";
      strip.appendChild(dot);
      strip.appendChild(make("span", msg, "compliance-strip-label"));
      if (Array.isArray(compliance.issues) && compliance.issues.length) {
        strip.appendChild(make("span", compliance.issues.length + " issue(s)", "q-finding"));
      }
      container.appendChild(strip);
    }

    var extras = [
      { key: "oss_fuzz_yaml", label: "oss_fuzz/project.yaml", lang: "yaml" },
      { key: "oss_fuzz_dockerfile", label: "oss_fuzz/Dockerfile", lang: "dockerfile" },
      { key: "dict_text", label: "fuzz.dict", lang: "dict" },
      { key: "reproduce_md", label: "reproduce.md", lang: "markdown" },
      { key: "summary_card", label: "reports/summary_card.md", lang: "markdown" },
    ];

    var found = false;
    var hl = global.FuzzerHighlight;
    extras.forEach(function (e) {
      var content = data[e.key];
      if (!content) return;
      found = true;
      var det = document.createElement("details");
      det.className = "bundle-extra-item";
      det.appendChild(make("summary", e.label));
      var host = make("div", "", "bundle-extra-code");
      if (hl && typeof hl.renderCodeView === "function") {
        hl.renderCodeView(host, content, {
          language: e.lang,
          title: e.label,
          showHeader: true,
        });
      } else {
        var pre = document.createElement("pre");
        pre.textContent = String(content);
        host.appendChild(pre);
      }
      det.appendChild(host);
      container.appendChild(det);
    });

    if (!found && !compliance) {
      container.appendChild(make("p", "No OSS-Fuzz extras exported.", "q-muted"));
    }
  }

  global.FuzzerQuality = {
    renderQualityPanel: renderQualityPanel,
    renderBundleExtras: renderBundleExtras,
  };
})(window);
