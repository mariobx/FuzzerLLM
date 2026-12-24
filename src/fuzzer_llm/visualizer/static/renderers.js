// FuzzerLLM visualizer — code-first RFC-LLM DOM renderers (zero HTML string injection).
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

  function clear(node) {
    if (!node) return;
    while (node.firstChild) node.removeChild(node.firstChild);
  }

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

  function safeNum(value, fallback) {
    var n = Number(value);
    return Number.isFinite(n) ? n : fallback;
  }

  function copyWithFeedback(text, btn, onToast, toastMsg) {
    var hl = global.FuzzerHighlight;
    var done = function (ok) {
      if (btn) {
        var prev = btn.dataset.origLabel || btn.textContent;
        btn.dataset.origLabel = prev;
        btn.textContent = ok ? "Copied" : "Failed";
        setTimeout(function () { btn.textContent = prev; }, 1200);
      }
      if (ok && typeof onToast === "function") onToast(toastMsg || "Copied");
    };
    if (hl && typeof hl.copyText === "function") {
      hl.copyText(text, done);
    } else if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(String(text || "")).then(
        function () { done(true); },
        function () { done(false); }
      );
    } else {
      done(false);
    }
  }

  function shortFuncName(targetId, slug) {
    var raw = String(targetId || slug || "target");
    var parts = raw.split(":");
    if (parts.length >= 3) {
      // e.g. python:pkg/mod.py:parse_header:42
      var maybeLine = parts[parts.length - 1];
      if (/^\d+$/.test(maybeLine)) return parts[parts.length - 2];
      return parts[parts.length - 1];
    }
    if (parts.length === 2) return parts[1];
    var slashParts = raw.split(/[\\/]/);
    return slashParts[slashParts.length - 1];
  }

  function shortFileLoc(item) {
    if (!item) return "";
    if (item.file_path) {
      var fp = String(item.file_path).split(/[\\/]/).slice(-2).join("/");
      return item.start_line ? fp + ":" + item.start_line : fp;
    }
    var raw = String(item.target_id || "");
    var parts = raw.split(":");
    if (parts.length >= 4 && /^\d+$/.test(parts[parts.length - 1])) {
      var file = parts[1].split(/[\\/]/).slice(-2).join("/");
      return file + ":" + parts[parts.length - 1];
    }
    if (parts.length >= 2 && /[./]/.test(parts[1])) {
      return parts[1].split(/[\\/]/).slice(-2).join("/");
    }
    return String(item.language || "").toUpperCase();
  }

  function statusDotClass(staticStatus) {
    var st = String(staticStatus || "").toUpperCase();
    if (st === "CLEAN" || st === "PASSED") return "dot-ok";
    if (st === "WARNING_ONLY" || st === "WARNING") return "dot-warn";
    if (st === "HARNESS_DEFECT" || st === "FAILED" || st === "ERROR") return "dot-err";
    return "dot-muted";
  }

  function getHarnessCode(data) {
    if (!data) return "";
    return data.harness_code || data.harness || "";
  }

  function getHarnessFilename(data) {
    if (!data) return "harness";
    if (data.harness_path) {
      var parts = String(data.harness_path).split(/[\\/]/);
      return parts[parts.length - 1] || data.harness_path;
    }
    if (data.harness_filename) return String(data.harness_filename);
    var lang = String(data.harness_lang || (data.summary && data.summary.language) || "python").toLowerCase();
    var map = {
      python: "atheris_harness.py",
      c: "fuzz_target.c",
      cpp: "fuzz_target.cc",
      rust: "fuzz_target.rs",
      go: "fuzz_target_test.go",
      js: "fuzz_target.js",
      ts: "fuzz_target.ts",
      kotlin: "FuzzTarget.kt",
      swift: "FuzzTarget.swift",
    };
    return map[lang] || "fuzz_harness";
  }

  function getTargetSymbol(data) {
    if (!data) return null;
    if (data.symbol && typeof data.symbol === "object") return data.symbol;
    if (data.target_symbol && typeof data.target_symbol === "object") return data.target_symbol;
    var traj = data.trajectory || {};
    if (traj.symbol && typeof traj.symbol === "object") return traj.symbol;
    if (data.source_code || traj.source_code) {
      return {
        source_code: data.source_code || traj.source_code,
        signature: data.signature || traj.signature || "",
        file_path: data.file_path || traj.file_path || "",
        start_line: data.start_line || traj.start_line || 1,
        end_line: data.end_line || traj.end_line || 0,
        docstring: data.docstring || traj.docstring || "",
        language: (data.summary && data.summary.language) || "text",
      };
    }
    return null;
  }

  function parseDictTokens(data) {
    if (!data) return [];
    if (Array.isArray(data.dict_tokens) && data.dict_tokens.length) {
      return data.dict_tokens.map(String);
    }
    var raw = data.dict_text || "";
    if (!raw) return [];
    var out = [];
    String(raw).split(/\r?\n/).forEach(function (line) {
      var trimmed = line.trim();
      if (!trimmed || trimmed[0] === "#") return;
      var eq = trimmed.indexOf("=");
      var rhs = eq !== -1 ? trimmed.slice(eq + 1).trim() : trimmed;
      if (rhs.length >= 2 && rhs[0] === '"' && rhs[rhs.length - 1] === '"') {
        rhs = rhs.slice(1, -1);
      }
      if (rhs) out.push(rhs);
    });
    return out;
  }

  function getSeedsList(data) {
    if (!data) return [];
    var list = data.seed_previews || data.seeds || data.seed_corpus || data.seed_files;
    return Array.isArray(list) ? list : [];
  }

  function getRepairAttempts(data) {
    if (!data) return [];
    if (Array.isArray(data.repair_history) && data.repair_history.length) return data.repair_history;
    if (data.repair_result && Array.isArray(data.repair_result.attempts) && data.repair_result.attempts.length) {
      return data.repair_result.attempts;
    }
    var tr = data.trajectory && data.trajectory.repair_result;
    return tr && Array.isArray(tr.attempts) ? tr.attempts : [];
  }

  function renderCode(container, code, options) {
    if (!container) return;
    var hl = global.FuzzerHighlight;
    if (hl && typeof hl.renderCodeView === "function") {
      hl.renderCodeView(container, code, options);
      return;
    }
    clear(container);
    var pre = el("pre", "harness-pre", code || (options && options.emptyMessage) || "No code available.");
    container.appendChild(pre);
  }

  function renderLangPills(activeLang, onSelect, langCounts) {
    var bar = $("lang-filter-bar");
    if (!bar) return;
    clear(bar);
    var counts = langCounts || null;
    LANGUAGES.forEach(function (lang) {
      var count = counts ? (lang === "all" ? counts._total : counts[lang]) : null;
      var label = LANG_LABELS[lang];
      var btn = el("button", "lang-pill");
      btn.type = "button";
      btn.dataset.lang = lang;
      btn.appendChild(document.createTextNode(label));
      if (typeof count === "number" && (lang === "all" || count > 0)) {
        btn.appendChild(el("span", "lang-pill-count", String(count)));
      }
      if (lang === activeLang) {
        btn.classList.add("active");
        btn.setAttribute("aria-pressed", "true");
      } else {
        btn.setAttribute("aria-pressed", "false");
      }
      btn.addEventListener("click", function () { onSelect(lang); });
      bar.appendChild(btn);
    });
  }

  function renderTargetSidebar(tabs, activeTab, onSelectTab) {
    var bar = $("tab-bar");
    if (!bar) return;
    clear(bar);

    var list = Array.isArray(tabs) ? tabs : [];
    if (!list.length) {
      bar.appendChild(el("div", "sidebar-empty", "No matching targets."));
      return;
    }

    var frag = document.createDocumentFragment();
    list.forEach(function (tab, i) {
      var idx = safeNum(tab.index !== undefined ? tab.index : i + 1, i + 1);
      var btn = el("button", "target-card");
      btn.type = "button";
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-selected", idx === activeTab ? "true" : "false");
      btn.dataset.tabIndex = String(idx);
      btn.title = String(tab.target_id || tab.slug || "");
      if (idx === activeTab) btn.classList.add("active", "tab-active");

      var top = el("div", "target-card-top");
      var nameWrap = el("span", "target-card-name");
      nameWrap.appendChild(el("span", "status-dot " + statusDotClass(tab.static_status)));
      nameWrap.appendChild(el("span", "tab-num", "#" + idx));
      nameWrap.appendChild(document.createTextNode(shortFuncName(tab.target_id, tab.slug)));
      top.appendChild(nameWrap);

      var tier = String(tab.quality_tier || tab.tier || "").toUpperCase();
      if (tier) {
        top.appendChild(el("span", "tier-pill " + tier, tier));
      }
      btn.appendChild(top);

      var bottom = el("div", "target-card-bottom");
      bottom.appendChild(el("span", "target-card-sub", shortFileLoc(tab)));

      var meta = el("span", "target-card-meta");
      var metaParts = [];
      var qVal = tab.quality_score;
      if (typeof qVal === "number" && Number.isFinite(qVal)) {
        metaParts.push("Q" + Math.round(qVal));
      }
      if (typeof tab.error_count === "number") metaParts.push(tab.error_count + "e");
      if (typeof tab.repair_attempts === "number" && tab.repair_attempts > 0) metaParts.push(tab.repair_attempts + "r");
      meta.textContent = metaParts.join(" · ");
      bottom.appendChild(meta);
      btn.appendChild(bottom);

      btn.addEventListener("click", function () { onSelectTab(idx); });
      frag.appendChild(btn);
    });
    bar.appendChild(frag);
  }

  function renderVerdictBar(tabData, opts) {
    var bar = $("verdict-bar");
    if (!bar) return;
    var options = opts || {};
    var data = tabData || {};
    var sc = data.static_checks || {};
    var summary = data.summary || {};
    var qs = data.quality_score || {};
    var attempts = getRepairAttempts(data);
    var dictTokens = parseDictTokens(data);
    var seeds = getSeedsList(data);

    var infoHost = $("verdict-info") || bar.querySelector(".verdict-info");
    var existingWrap = $("btn-toggle-wrap");

    if (!infoHost) {
      infoHost = el("div", "verdict-info");
      infoHost.id = "verdict-info";
      clear(bar);
      bar.appendChild(infoHost);
      var actions = el("div", "verdict-actions");
      var wrapBtn = el("button", "btn-subtle", options.wrapped ? "Wrap: On" : "Wrap");
      wrapBtn.id = "btn-toggle-wrap";
      wrapBtn.type = "button";
      wrapBtn.addEventListener("click", function () {
        if (typeof options.onToggleWrap === "function") options.onToggleWrap();
      });
      actions.appendChild(wrapBtn);
      var copyBtn = el("button", "btn-subtle", "Copy");
      copyBtn.id = "btn-copy-harness";
      copyBtn.type = "button";
      copyBtn.addEventListener("click", function () {
        if (typeof options.onCopyHarness === "function") options.onCopyHarness();
      });
      actions.appendChild(copyBtn);
      bar.appendChild(actions);
    } else {
      clear(infoHost);
    }

    if (existingWrap) {
      existingWrap.textContent = options.wrapped ? "Wrap: On" : "Wrap";
      existingWrap.setAttribute("aria-pressed", options.wrapped ? "true" : "false");
      existingWrap.classList.toggle("active", !!options.wrapped);
    }

    if (!data.summary && !data.harness && !data.harness_code) {
      infoHost.appendChild(el("div", "verdict-empty", "Select a target to inspect its fuzz harness and evidence."));
      return;
    }

    var titleRow = el("div", "verdict-title-row");
    titleRow.appendChild(el("span", "status-dot " + statusDotClass(summary.static_status || sc.overall_status)));
    titleRow.appendChild(el("span", "verdict-title", shortFuncName(summary.target_id, summary.slug)));
    var tier = String(summary.quality_tier || "").toUpperCase();
    if (tier) titleRow.appendChild(el("span", "tier-pill " + tier, tier));
    var lang = String(data.harness_lang || summary.language || "").toUpperCase();
    if (lang) titleRow.appendChild(el("span", "lang-tag", lang));
    infoHost.appendChild(titleRow);

    var chips = el("div", "verdict-chips");
    var callsTarget = sc.calls_target !== undefined ? sc.calls_target : summary.calls_target;
    if (callsTarget === true) {
      chips.appendChild(el("span", "verdict-chip chip-ok", "Calls target ✓"));
    } else if (callsTarget === false) {
      chips.appendChild(el("span", "verdict-chip chip-bad", "Calls target ✗"));
    } else {
      chips.appendChild(el("span", "verdict-chip chip-muted", "Calls target ?"));
    }

    var oracle =
      qs.oracle_strength ||
      summary.oracle_strength ||
      summary.oracle_mode ||
      data.oracle_mode ||
      "unknown";
    var oracleCls = String(oracle).toLowerCase() === "strong" ? "chip-ok" : "chip-muted";
    chips.appendChild(el("span", "verdict-chip " + oracleCls, "Oracle: " + oracle));

    var errCount = sc.error_count !== undefined ? sc.error_count : (summary.error_count !== undefined ? summary.error_count : 0);
    var warnCount = sc.warning_count !== undefined ? sc.warning_count : (summary.warning_count !== undefined ? summary.warning_count : 0);
    var ewCls = errCount > 0 ? "chip-bad" : (warnCount > 0 ? "chip-warn" : "chip-ok");
    chips.appendChild(el("span", "verdict-chip " + ewCls, errCount + " err · " + warnCount + " warn"));

    var repCount = attempts.length || safeNum(summary.repair_attempts, 0);
    chips.appendChild(el("span", "verdict-chip chip-muted", repCount + (repCount === 1 ? " repair" : " repairs")));
    chips.appendChild(el("span", "verdict-chip chip-muted", seeds.length + (seeds.length === 1 ? " seed" : " seeds")));
    chips.appendChild(el("span", "verdict-chip chip-muted", dictTokens.length + " dict"));

    var sv = data.smoke_verify;
    if (sv && sv.status) {
      var svStatus = String(sv.status);
      var svCls = "chip-muted";
      var svLabel = "Smoke: " + svStatus;
      if (svStatus === "passed_with_cov") {
        svCls = "chip-ok";
        svLabel = "Smoke: cov=" + safeNum(sv.cov_edges, 0) + " (" + safeNum(sv.execs, 0) + " execs)";
      } else if (svStatus === "passed_blind") {
        svCls = "chip-warn";
        svLabel = "Smoke: blind (" + safeNum(sv.execs, 0) + " execs)";
      } else if (svStatus === "dict_error" || svStatus === "runtime_error" || svStatus === "compile_error" || svStatus === "oracle_failure" || svStatus === "crash_candidate" || svStatus === "timeout" || svStatus === "oom") {
        svCls = "chip-bad";
        svLabel = "Smoke: " + (sv.error_kind || svStatus);
      }
      var svChip = el("span", "verdict-chip " + svCls, svLabel);
      if (sv.error_summary) svChip.title = String(sv.error_summary);
      chips.appendChild(svChip);
    }
    infoHost.appendChild(chips);
  }

  function renderHarnessPane(tabData, wrapped, onToast) {
    var container = $("harness-code-view");
    if (!container) return;
    var code = getHarnessCode(tabData);
    var filename = getHarnessFilename(tabData);
    var lang = (tabData && (tabData.harness_lang || (tabData.summary && tabData.summary.language))) || filename;
    renderCode(container, code, {
      language: lang,
      title: (tabData && tabData.harness_path) || filename,
      badge: tabData && tabData.summary && tabData.summary.static_status ? String(tabData.summary.static_status) : "",
      emptyMessage: "No generated harness found for this target.",
      wrapped: !!wrapped,
      onCopy: function (ok) {
        if (ok && typeof onToast === "function") onToast("Copied harness");
      },
    });
  }

  function renderSplitPane(tabData, wrapped, onToast) {
    var srcPane = $("split-source-code") || $("split-source-pane");
    var harPane = $("split-harness-code") || $("split-harness-pane");
    var srcMeta = $("split-source-meta");
    var harMeta = $("split-harness-meta");
    var sym = getTargetSymbol(tabData);

    if (srcMeta) {
      srcMeta.textContent = sym && sym.file_path
        ? sym.file_path + (sym.start_line ? ":" + sym.start_line : "")
        : "unavailable";
    }
    if (harMeta) {
      harMeta.textContent = (tabData && tabData.harness_path) || getHarnessFilename(tabData);
    }
    if (srcPane) {
      renderCode(srcPane, sym ? sym.source_code : "", {
        language: (sym && sym.language) || (tabData && tabData.summary && tabData.summary.language) || "text",
        startLine: (sym && sym.start_line) || 1,
        showHeader: false,
        emptyMessage: "Target source code not persisted in this run bundle.",
        wrapped: !!wrapped,
      });
    }
    if (harPane) {
      var filename = getHarnessFilename(tabData);
      renderCode(harPane, getHarnessCode(tabData), {
        language: (tabData && (tabData.harness_lang || (tabData.summary && tabData.summary.language))) || filename,
        showHeader: false,
        emptyMessage: "No generated harness found for this target.",
        wrapped: !!wrapped,
        onCopy: function (ok) {
          if (ok && typeof onToast === "function") onToast("Copied harness");
        },
      });
    }
  }

  function renderSourcePane(tabData, wrapped) {
    var metaBar = $("source-meta-bar");
    var codeView = $("source-code-view");
    var sym = getTargetSymbol(tabData);

    if (metaBar) {
      clear(metaBar);
      if (!sym) {
        metaBar.appendChild(el("span", "muted", "Target symbol metadata unavailable."));
      } else {
        var loc = (sym.file_path || "unknown") +
          (sym.start_line ? ":" + sym.start_line + (sym.end_line ? "-" + sym.end_line : "") : "");
        metaBar.appendChild(el("span", "source-loc", loc));
        if (sym.signature) {
          metaBar.appendChild(el("code", "source-sig", sym.signature));
        }
        var badges = el("div", "source-badges");
        if (sym.complexity_proxy !== undefined) badges.appendChild(el("span", "q-pill", "CC " + sym.complexity_proxy));
        if (sym.loc !== undefined) badges.appendChild(el("span", "q-pill", sym.loc + " LOC"));
        if (sym.is_async) badges.appendChild(el("span", "q-pill", "async"));
        if (sym.has_unsafe) badges.appendChild(el("span", "q-finding", "unsafe"));
        if (badges.childNodes.length) metaBar.appendChild(badges);
        if (sym.docstring) {
          metaBar.appendChild(el("p", "source-doc", sym.docstring));
        }
      }
    }

    if (codeView) {
      renderCode(codeView, sym ? sym.source_code : "", {
        language: (sym && sym.language) || (tabData && tabData.summary && tabData.summary.language) || "text",
        title: sym && sym.file_path ? sym.file_path : "Target source",
        startLine: (sym && sym.start_line) || 1,
        emptyMessage: "Target source code not persisted in this run bundle.",
        wrapped: !!wrapped,
      });
    }
  }

  function renderScriptsPane(tabData, wrapped) {
    var container = $("scripts-view");
    if (!container) return;
    clear(container);
    var data = tabData || {};
    var items = [
      { title: "build.sh", lang: "bash", content: data.build_sh || "", empty: "No build.sh exported." },
      { title: "run.sh", lang: "bash", content: data.run_sh || "", empty: "No run.sh exported." },
      { title: "reproduce.md", lang: "markdown", content: data.reproduce_md || "", empty: "No reproduce.md exported." },
    ];
    items.forEach(function (it) {
      var card = el("div", "code-card");
      renderCode(card, it.content, {
        language: it.lang,
        title: it.title,
        emptyMessage: it.empty,
        wrapped: !!wrapped,
      });
      container.appendChild(card);
    });
  }

  function renderOssFuzzPane(tabData, complianceProject, wrapped) {
    var container = $("ossfuzz-view");
    if (!container) return;
    clear(container);
    var data = tabData || {};
    var oss = data.oss_fuzz || {};
    var compliance = complianceProject || oss.compliance || data.oss_fuzz_compliance || data.compliance;

    var strip = el("div", "panel");
    var head = el("div", "brand-group");
    if (compliance && typeof compliance === "object") {
      var ok = !!compliance.compliant;
      head.appendChild(el("span", "status-dot " + (ok ? "dot-ok" : "dot-warn")));
      head.appendChild(el("span", "code-card-title", ok ? "OSS-Fuzz Compliant" : "OSS-Fuzz Issues Detected"));
      strip.appendChild(head);
      if (Array.isArray(compliance.issues) && compliance.issues.length) {
        var list = el("ul", "reason-list");
        compliance.issues.forEach(function (iss) {
          list.appendChild(el("li", "reason-item", typeof iss === "string" ? iss : JSON.stringify(iss)));
        });
        strip.appendChild(list);
      }
    } else {
      head.appendChild(el("span", "status-dot dot-idle"));
      head.appendChild(el("span", "muted", "No OSS-Fuzz compliance report for this target."));
      strip.appendChild(head);
    }
    container.appendChild(strip);

    var files = [
      { title: "oss_fuzz/project.yaml", lang: "yaml", content: oss.project_yaml || data.oss_fuzz_yaml || "", empty: "No project.yaml exported." },
      { title: "oss_fuzz/Dockerfile", lang: "dockerfile", content: oss.dockerfile || data.oss_fuzz_dockerfile || "", empty: "No Dockerfile exported." },
      { title: "oss_fuzz/build.sh", lang: "bash", content: oss.build_sh || data.oss_fuzz_build_sh || data.build_sh || "", empty: "No build.sh exported." },
    ];
    files.forEach(function (f) {
      var card = el("div", "code-card");
      renderCode(card, f.content, {
        language: f.lang,
        title: f.title,
        emptyMessage: f.empty,
        wrapped: !!wrapped,
      });
      container.appendChild(card);
    });

    var powerPack = data.power_pack && typeof data.power_pack === "object" ? data.power_pack : null;
    if (powerPack) {
      var ppNames = Object.keys(powerPack).sort();
      if (ppNames.length) {
        var ppPanel = el("div", "panel");
        ppPanel.appendChild(el("h2", "", "Power Pack Scaffolds (" + ppNames.length + ")"));
        var ppBody = el("div", "panel-body");
        ppNames.forEach(function (name) {
          var card = el("div", "code-card");
          renderCode(card, String(powerPack[name] || ""), {
            language: name,
            title: "power_pack/" + name,
            emptyMessage: "(empty)",
            wrapped: !!wrapped,
          });
          ppBody.appendChild(card);
        });
        ppPanel.appendChild(ppBody);
        container.appendChild(ppPanel);
      }
    }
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
    ["Step", "Tool", "Status", "Time", "Note / Issues"].forEach(function (h) {
      hrow.appendChild(el("th", "", h));
    });
    thead.appendChild(hrow);
    table.appendChild(thead);
    var tbody = el("tbody");
    steps.forEach(function (step) {
      var tr = el("tr");
      tr.appendChild(el("td", "", step.name || ""));
      tr.appendChild(el("td", "mono-dim", step.tool_used || ""));
      var statusText = String(step.status || "");
      tr.appendChild(el("td", "status-" + statusText.toLowerCase(), statusText));
      tr.appendChild(el("td", "mono-dim", step.duration_ms ? step.duration_ms + "ms" : "—"));
      var note = step.note || "";
      if (!note && Array.isArray(step.issues) && step.issues.length) {
        note = step.issues.map(function (iss) {
          var loc = iss.line ? " (L" + iss.line + ")" : "";
          return (iss.code ? "[" + iss.code + "] " : "") + (iss.message || "") + loc;
        }).join("; ");
      }
      tr.appendChild(el("td", "", note || "—"));
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    node.appendChild(table);
  }

  function renderRepairHistory(data) {
    var body = $("repair-history-body");
    if (!body) return;
    clear(body);
    var attempts = getRepairAttempts(data);
    if (!attempts.length) {
      body.appendChild(el("div", "muted", "No repair attempts recorded (clean first pass or pending)."));
      return;
    }
    var table = el("table", "data-table");
    var thead = el("thead");
    var hrow = el("tr");
    ["#", "Stage / Status", "Errors", "Flags", "Summary / Diagnostic"].forEach(function (h) {
      hrow.appendChild(el("th", "", h));
    });
    thead.appendChild(hrow);
    table.appendChild(thead);
    var tbody = el("tbody");
    attempts.forEach(function (att, i) {
      var tr = el("tr");
      tr.appendChild(el("td", "mono-dim", String(att.attempt !== undefined ? att.attempt : i + 1)));
      var st = String(att.static_status || att.status || att.stage || att.result || "");
      tr.appendChild(el("td", "status-" + st.toLowerCase(), st || "—"));
      var errTrans = (att.errors_before !== undefined || att.errors_after !== undefined)
        ? String(att.errors_before !== undefined ? att.errors_before : "?") + " → " +
          String(att.errors_after !== undefined ? att.errors_after : "?")
        : "—";
      tr.appendChild(el("td", "mono-dim", errTrans));
      var flags = [];
      if (att.cycle_detected) flags.push("cycle");
      if (att.regression_rejected) flags.push("regression");
      if (Array.isArray(att.kb_doc_ids) && att.kb_doc_ids.length) flags.push("KB:" + att.kb_doc_ids.length);
      tr.appendChild(el("td", "", flags.join(", ") || "—"));
      var diag = att.patch_summary || att.summary || att.error || att.diagnostic || att.stdout_tail || "—";
      tr.appendChild(el("td", "repair-diag-cell", String(diag)));
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    body.appendChild(table);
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
      "meta-row", "meta-key", "meta-val", "No target metadata."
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
      list.appendChild(el("li", "reason-item",
        typeof reason === "string" ? reason : reason.text || reason.reason || JSON.stringify(reason)));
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
      "cost-row", "cost-key", "cost-val", "No cost data."
    );
  }

  function renderFuzzStats(data) {
    var fuzz = (data && (data.fuzz_stats || data.fuzzing)) || {};
    var sc = (data && data.static_checks) || {};
    var traj = (data && data.trajectory) || {};
    var sv = (data && data.smoke_verify) || {};
    var host = panelBody("fuzz-stats");
    renderKeyValueRows(
      host,
      [
        ["static_status", (data && data.summary && data.summary.static_status) || sc.overall_status || fuzz.static_status],
        ["error_count", sc.error_count !== undefined ? sc.error_count : traj.error_count],
        ["warning_count", sc.warning_count !== undefined ? sc.warning_count : traj.warning_count],
        ["skipped_count", sc.skipped_count !== undefined ? sc.skipped_count : traj.skipped_count],
        ["smoke_status", sv.status],
        ["smoke_execs", sv.execs],
        ["cov_edges", sv.cov_edges !== undefined ? sv.cov_edges : (fuzz.cov_edges !== undefined ? fuzz.cov_edges : (data && data.summary && data.summary.cov_edges))],
        ["runs", fuzz.runs],
        ["corpus_size", fuzz.corpus_size],
      ],
      "fuzz-row", "fuzz-key", "fuzz-val", "Static-only mode (no target execution)."
    );
    var evo = data && data.evolution_history;
    if (host && evo && Array.isArray(evo.history) && evo.history.length) {
      var evoTitle = el("div", "code-card-title",
        "Evolution (" + safeNum(evo.initial_cov, 0) + " → " + safeNum(evo.final_cov, 0) + " cov)");
      evoTitle.style.marginTop = "10px";
      evoTitle.style.marginBottom = "4px";
      host.appendChild(evoTitle);
      var table = el("table", "data-table");
      var thead = el("thead");
      var hrow = el("tr");
      ["Gen", "Status", "Cov", "Features", "Execs", "Reason"].forEach(function (h) {
        hrow.appendChild(el("th", "", h));
      });
      thead.appendChild(hrow);
      table.appendChild(thead);
      var tbody = el("tbody");
      evo.history.forEach(function (g) {
        var tr = el("tr");
        tr.appendChild(el("td", "mono-dim", String(g.generation)));
        tr.appendChild(el("td", g.accepted ? "status-clean" : "mono-dim", (g.accepted ? "✓ " : "") + String(g.status || "")));
        tr.appendChild(el("td", "mono-dim", String(safeNum(g.cov_edges, 0))));
        tr.appendChild(el("td", "mono-dim", String(safeNum(g.features, 0))));
        tr.appendChild(el("td", "mono-dim", String(safeNum(g.execs, 0))));
        tr.appendChild(el("td", "", String(g.reason || "")));
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      host.appendChild(table);
    }
  }

  function renderCrashes(data) {
    var container = panelBody("crash-tbody");
    if (!container) return;
    clear(container);
    var cv = data && data.crash_validation;
    if (cv && typeof cv === "object") {
      var items = Array.isArray(cv) ? cv : (Array.isArray(cv.validations) ? cv.validations : [cv]);
      items.forEach(function (item) {
        if (!item || typeof item !== "object") return;
        var card = el("div", "snippet-card");
        var head = el("div", "snippet-meta brand-group");
        var conf = String(item.confidence || "unknown").toLowerCase();
        var confCls = conf === "high" ? "chip-ok" : (conf === "low" ? "chip-bad" : "chip-warn");
        head.appendChild(el("span", "verdict-chip " + confCls, "confidence: " + conf));
        if (item.is_likely_false_positive) {
          head.appendChild(el("span", "verdict-chip chip-warn", "likely FP"));
        }
        if (item.origin) head.appendChild(el("span", "verdict-chip chip-muted", "origin: " + item.origin));
        if (item.minimized_size_bytes) {
          head.appendChild(el("span", "verdict-chip chip-muted", "PoC: " + item.minimized_size_bytes + " B"));
        }
        card.appendChild(head);
        var loc = [item.error_kind, item.top_frame_location].filter(Boolean).join(" @ ");
        if (loc) card.appendChild(el("div", "mono-dim", loc));
        if (Array.isArray(item.reasons) && item.reasons.length) {
          var ul = el("ul", "reason-list");
          item.reasons.forEach(function (r) { ul.appendChild(el("li", "reason-item", String(r))); });
          card.appendChild(ul);
        }
        container.appendChild(card);
      });
    }
    var crashes = (data && (data.crashes || data.crash_artifacts)) || [];
    if (!Array.isArray(crashes) || !crashes.length) {
      var triage = data && data.triage_report;
      if (triage && typeof triage === "object" && Object.keys(triage).length) {
        renderCode(container, JSON.stringify(triage, null, 2), {
          language: "json",
          title: "triage_report.json",
        });
        return;
      }
      if (!cv) {
        container.appendChild(el("div", "muted", "No crash artifacts (static-only run)."));
      }
      return;
    }
    crashes.forEach(function (crash) {
      container.appendChild(
        el("div", "meta-row", (crash.artifact_path || "") + " — " + (crash.classification || ""))
      );
    });
  }

  function renderChecksPane(tabData, complianceProject) {
    if (global.FuzzerQuality) {
      global.FuzzerQuality.renderQualityPanel(tabData);
      global.FuzzerQuality.renderBundleExtras(tabData, complianceProject);
    }
    renderStaticChecks(tabData);
    renderRepairHistory(tabData);
    renderMeta(tabData);
    renderTierReasons(tabData);
    renderCostSummary(tabData);
    renderFuzzStats(tabData);
    renderCrashes(tabData);
  }

  function renderSeedsPane(tabData, onToast) {
    var container = $("seeds-dict-view");
    if (!container) return;
    clear(container);

    var tokens = parseDictTokens(tabData);
    var seeds = getSeedsList(tabData);

    var dictSection = el("section", "panel");
    dictSection.appendChild(el("h2", "", "Dictionary Tokens (" + tokens.length + ")"));
    var dictBody = el("div", "panel-body");
    if (!tokens.length) {
      dictBody.appendChild(el("div", "muted", "No fuzz.dict tokens recorded."));
    } else {
      var grid = el("div", "dict-grid");
      tokens.forEach(function (tok) {
        var chip = el("button", "dict-chip", tok);
        chip.type = "button";
        chip.title = "Click to copy token";
        chip.addEventListener("click", function () {
          copyWithFeedback(tok, null, onToast, "Copied token: " + tok);
        });
        grid.appendChild(chip);
      });
      dictBody.appendChild(grid);
    }
    dictSection.appendChild(dictBody);
    container.appendChild(dictSection);

    var seedSection = el("section", "panel");
    seedSection.appendChild(el("h2", "", "Seed Corpus (" + seeds.length + ")"));
    var seedBody = el("div", "panel-body");
    if (!seeds.length) {
      seedBody.appendChild(el("div", "muted", "No seed corpus preview files included in this run."));
    } else {
      seeds.forEach(function (seed, i) {
        var name = typeof seed === "string" ? "seed_" + (i + 1) : (seed.name || seed.filename || "seed_" + (i + 1));
        var content = typeof seed === "string" ? seed : (seed.preview || seed.content || seed.hex || "");
        var size = typeof seed === "object" && seed.size !== undefined ? seed.size + " B" : "";
        var card = el("div", "code-card");
        card.style.marginBottom = "8px";
        var head = el("div", "code-card-header");
        head.appendChild(el("span", "code-card-title", name));
        if (size) head.appendChild(el("span", "code-card-meta", size));
        card.appendChild(head);
        var pre = el("pre", "", content || "(empty)");
        pre.style.border = "none";
        pre.style.margin = "0";
        card.appendChild(pre);
        seedBody.appendChild(card);
      });
    }
    seedSection.appendChild(seedBody);
    container.appendChild(seedSection);
  }

  function renderCallersPane(tabData, wrapped) {
    var targets = [];
    var primary = $("callers-view");
    var legacy = panelBody("usage-snippets");
    if (primary) targets.push(primary);
    if (legacy && legacy !== primary) targets.push(legacy);
    if (!targets.length) return;

    var snippets = (tabData && tabData.usage_snippets) || [];
    var lang = (tabData && tabData.summary && tabData.summary.language) || "text";

    targets.forEach(function (container) {
      clear(container);
      if (!Array.isArray(snippets) || !snippets.length) {
        container.appendChild(el("div", "muted", "No caller or test usage snippets recorded."));
        return;
      }
      snippets.forEach(function (snip) {
        var isObj = snip && typeof snip === "object";
        var file = isObj ? (snip.source_file || snip.file_path || "") : "";
        var line = isObj && snip.line ? snip.line : 1;
        var caller = isObj ? (snip.caller_name || "") : "";
        var isTest = isObj ? !!snip.is_from_test : false;
        var code = isObj ? (snip.snippet || snip.code || "") : String(snip || "");

        var card = el("div", "snippet-card");
        var head = el("div", "snippet-meta brand-group");
        head.appendChild(el("span", "tier-pill" + (isTest ? " SILVER" : ""), isTest ? "TEST" : "CALLER"));
        if (file) head.appendChild(el("span", "code-card-title", file + (line ? ":" + line : "")));
        if (caller) head.appendChild(el("span", "code-card-meta", caller + "()"));
        card.appendChild(head);

        var codeHost = el("div", "snippet-code-host");
        renderCode(codeHost, code, {
          language: file || lang,
          startLine: line,
          showHeader: false,
          wrapped: !!wrapped,
        });
        card.appendChild(codeHost);
        container.appendChild(card);
      });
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

  function renderRankingTable(items, sortKey, sortAsc, activeLang, onSort, onSelectTarget) {
    var container = panelBody("ranking-table");
    if (!container) return;
    clear(container);
    var rows = (Array.isArray(items) ? items : []).filter(function (row) {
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
    var wrap = el("div", "table-scroll");
    var table = el("table", "data-table ranking-ledger");
    var thead = el("thead");
    var hrow = el("tr");
    [
      ["target_id", "Target"],
      ["language", "Language"],
      ["priority_score", "Priority"],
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
      var tr = el("tr", typeof onSelectTarget === "function" ? "clickable" : "");
      var complexity =
        row.complexity_proxy !== undefined && row.complexity_proxy !== null
          ? row.complexity_proxy
          : row.complexity;
      [row.target_id, row.language, row.priority_score, complexity].forEach(function (v) {
        tr.appendChild(el("td", "", v !== undefined && v !== null ? v : ""));
      });
      if (typeof onSelectTarget === "function") {
        tr.addEventListener("click", function () { onSelectTarget(row); });
      }
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    container.appendChild(wrap);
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
      var stLabel = node.querySelector(".stage-status");
      if (stLabel) stLabel.textContent = detail || node.dataset.status;
      node.title = detail;
    });
  }

  function renderLiveFeed(events) {
    var feed = $("live-event-feed");
    var countEl = $("live-event-count");
    var list = Array.isArray(events) ? events : [];
    if (countEl) countEl.textContent = list.length + (list.length === 1 ? " event" : " events");
    if (!feed) return;
    clear(feed);
    if (!list.length) {
      feed.appendChild(el("div", "muted", "Waiting for pipeline events…"));
      return;
    }
    var frag = document.createDocumentFragment();
    list.slice().reverse().forEach(function (ev) {
      var type = String(ev.event_type || ev.type || "event");
      var lower = type.toLowerCase();
      var evCls = "live-event";
      if (lower.indexOf("fail") !== -1 || lower.indexOf("error") !== -1) evCls += " ev-bad";
      else if (lower.indexOf("warn") !== -1 || lower.indexOf("repair") !== -1) evCls += " ev-warn";
      else if (lower.indexOf("done") !== -1 || lower.indexOf("complete") !== -1) evCls += " ev-ok";

      var row = el("div", evCls);
      var meta = el("div", "live-event-meta");
      meta.appendChild(el("span", "live-event-type", type));
      var ts = ev.timestamp || ev.ts || "";
      var target = ev.target_id || ev.slug || (ev.payload && ev.payload.target_id) || "";
      var rightParts = [];
      if (target) rightParts.push(shortFuncName(target, ""));
      if (ts) rightParts.push(String(ts).slice(11, 19) || String(ts));
      meta.appendChild(el("span", "", rightParts.join(" · ")));
      row.appendChild(meta);

      var msg = ev.message || ev.detail || ev.stage || (ev.payload && (ev.payload.message || ev.payload.stage)) || "";
      if (msg) row.appendChild(el("div", "live-event-msg", String(msg)));
      frag.appendChild(row);
    });
    feed.appendChild(frag);
  }

  function renderRecentTargets(tabs, onSelectTab) {
    var container = $("live-recent-targets");
    var countEl = $("live-recent-count");
    var all = Array.isArray(tabs) ? tabs : [];
    if (countEl) countEl.textContent = all.length + (all.length === 1 ? " target" : " targets");
    if (!container) return;
    clear(container);
    var list = all.slice(-12).reverse();
    if (!list.length) {
      container.appendChild(el("div", "muted", "No targets processed yet."));
      return;
    }
    var frag = document.createDocumentFragment();
    list.forEach(function (tab, i) {
      var idx = safeNum(tab.index !== undefined ? tab.index : i + 1, i + 1);
      var btn = el("button", "live-recent-item");
      btn.type = "button";
      var left = el("span", "brand-group");
      left.appendChild(el("span", "status-dot " + statusDotClass(tab.static_status)));
      left.appendChild(el("span", "", shortFuncName(tab.target_id, tab.slug)));
      btn.appendChild(left);
      var tier = String(tab.quality_tier || "").toUpperCase();
      if (tier) btn.appendChild(el("span", "tier-pill " + tier, tier));
      btn.addEventListener("click", function () {
        if (typeof onSelectTab === "function") onSelectTab(idx);
      });
      frag.appendChild(btn);
    });
    container.appendChild(frag);
  }

  function renderFilteredList(data, page, pageSize) {
    var list = $("filtered-list");
    var pageInfo = $("filtered-page");
    var countBadge = $("filtered-count-badge");
    var items = Array.isArray(data && data.items) ? data.items : [];
    var total = safeNum(data && data.total, items.length);
    if (countBadge) countBadge.textContent = String(total);
    if (!list) return;
    clear(list);
    var pages = Math.max(1, Math.ceil(total / pageSize));
    if (pageInfo) pageInfo.textContent = "Page " + page + " / " + pages;
    var prev = $("filtered-prev");
    var next = $("filtered-next");
    if (prev) prev.disabled = page <= 1;
    if (next) next.disabled = page >= pages;
    if (!items.length) {
      list.appendChild(el("li", "muted", "No matching entries."));
      return;
    }
    var frag = document.createDocumentFragment();
    items.forEach(function (item) {
      var row = el("li", "filtered-item");
      row.appendChild(el("span", "filtered-title", item.target_id || item.name || ""));
      if (item.file_path) row.appendChild(el("span", "filtered-file", " " + item.file_path));
      if (item.reason) row.appendChild(el("span", "filtered-sub", " — " + item.reason));
      frag.appendChild(row);
    });
    list.appendChild(frag);
  }

  global.FuzzerRenderers = {
    $: $, el: el, clear: clear, safeNum: safeNum,
    shortFuncName: shortFuncName,
    getHarnessCode: getHarnessCode,
    renderLangPills: renderLangPills,
    renderTargetSidebar: renderTargetSidebar,
    renderVerdictBar: renderVerdictBar,
    renderHarnessPane: renderHarnessPane,
    renderSplitPane: renderSplitPane,
    renderSourcePane: renderSourcePane,
    renderScriptsPane: renderScriptsPane,
    renderOssFuzzPane: renderOssFuzzPane,
    renderChecksPane: renderChecksPane,
    renderSeedsPane: renderSeedsPane,
    renderCallersPane: renderCallersPane,
    renderRankingTable: renderRankingTable,
    renderStageStrip: renderStageStrip,
    renderLiveFeed: renderLiveFeed,
    renderRecentTargets: renderRecentTargets,
    renderFilteredList: renderFilteredList,
    renderFiltered: renderFilteredList,
  };
})(window);
