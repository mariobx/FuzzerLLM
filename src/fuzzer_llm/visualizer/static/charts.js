// FuzzerLLM visualizer — pure SVG charts (zero HTML string injection).
(function (global) {
  "use strict";

  var SVG_NS = "http://www.w3.org/2000/svg";

  var TIER_COLORS = {
    GOLD: "#d4a72c",
    SILVER: "#9aa5b1",
    BRONZE: "#b0793f",
    REJECTED: "#c0504d",
    A: "#d4a72c",
  };

  var LANG_COLORS = {
    python: "#5b9bd5",
    c: "#7b8fa1",
    cpp: "#8c7ae6",
    rust: "#d97742",
    go: "#4fb3bf",
    js: "#e5c07b",
    ts: "#4f8fd9",
    kotlin: "#9b72cf",
    swift: "#e06c55",
  };

  function svgEl(tag, attrs, text) {
    var node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        node.setAttribute(k, String(attrs[k]));
      });
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    if (!node) return;
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function chartHost(container) {
    if (!container) return null;
    return container.querySelector(".chart-body") || container;
  }

  function emptyState(container, message) {
    var host = chartHost(container);
    if (!host) return;
    clear(host);
    var div = document.createElement("div");
    div.className = "empty-state";
    div.textContent = message || "No data yet.";
    host.appendChild(div);
  }

  function renderTierChart(container, tiers, onSelectTier) {
    var host = chartHost(container);
    if (!host) return;
    var counts = tiers && typeof tiers === "object" ? tiers : {};
    var order = ["GOLD", "SILVER", "BRONZE", "REJECTED"];
    Object.keys(counts).forEach(function (k) {
      var up = String(k).toUpperCase();
      if (order.indexOf(up) === -1 && Number(counts[k]) > 0) order.push(up);
    });

    var rows = order.map(function (t) {
      var val = Number(counts[t] || 0);
      return { tier: t, count: Number.isFinite(val) ? val : 0 };
    });
    var total = rows.reduce(function (s, r) { return s + r.count; }, 0);
    if (!total) {
      emptyState(host, "No tiered targets yet.");
      return;
    }

    var max = rows.reduce(function (m, r) { return Math.max(m, r.count); }, 1);
    var rowH = 30;
    var padTop = 8;
    var width = 360;
    var labelW = 78;
    var countW = 72;
    var barMaxW = width - labelW - countW - 8;
    var height = padTop * 2 + rows.length * rowH;

    clear(host);
    var svg = svgEl("svg", {
      viewBox: "0 0 " + width + " " + height,
      class: "chart-svg",
      role: "img",
      "aria-label": "Target tier distribution",
    });

    rows.forEach(function (r, idx) {
      var y = padTop + idx * rowH;
      var barW = r.count > 0 ? Math.max(4, (r.count / max) * barMaxW) : 0;
      var pct = Math.round((r.count / total) * 100);
      var color = TIER_COLORS[r.tier] || "#a1a1aa";

      var g = svgEl("g", { class: "chart-bar-row" });
      if (typeof onSelectTier === "function" && r.count > 0) {
        g.setAttribute("role", "button");
        g.setAttribute("tabindex", "0");
        g.style.cursor = "pointer";
        g.addEventListener("click", function () { onSelectTier(r.tier); });
        g.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            onSelectTier(r.tier);
          }
        });
      }

      g.appendChild(svgEl("title", {}, r.tier + ": " + r.count + " (" + pct + "%) — click to filter"));
      g.appendChild(svgEl("rect", {
        x: 0, y: y + 2, width: width, height: rowH - 4,
        rx: 4, fill: "transparent",
      }));
      g.appendChild(svgEl("text", {
        x: 6, y: y + rowH / 2 + 4, fill: "#f5f5f7",
        "font-size": "11", "font-family": "ui-monospace, monospace", "font-weight": "600",
      }, r.tier));
      g.appendChild(svgEl("rect", {
        x: labelW, y: y + 7, width: barMaxW, height: rowH - 14,
        rx: 3, fill: "rgba(255,255,255,0.06)",
      }));
      if (barW > 0) {
        g.appendChild(svgEl("rect", {
          x: labelW, y: y + 7, width: barW, height: rowH - 14,
          rx: 3, fill: color,
        }));
      }
      g.appendChild(svgEl("text", {
        x: width - 6, y: y + rowH / 2 + 4, "text-anchor": "end", fill: "#a1a1aa",
        "font-size": "11", "font-family": "ui-monospace, monospace",
      }, r.count + " (" + pct + "%)"));

      svg.appendChild(g);
    });

    host.appendChild(svg);
  }

  function renderScoreHistogram(container, tabs) {
    var host = chartHost(container);
    if (!host) return;
    var list = Array.isArray(tabs) ? tabs : [];
    var scores = [];
    list.forEach(function (t) {
      var q = t && t.quality_score;
      var num = typeof q === "number" ? q : (q && typeof q.total === "number" ? q.total : NaN);
      if (Number.isFinite(num)) scores.push(num);
    });
    if (!scores.length) {
      emptyState(host, "No quality scores recorded yet.");
      return;
    }

    var bins = [
      { label: "0–19", min: 0, max: 20, count: 0, color: "#ff453a" },
      { label: "20–39", min: 20, max: 40, count: 0, color: "#d97742" },
      { label: "40–59", min: 40, max: 60, count: 0, color: "#ffd60a" },
      { label: "60–79", min: 60, max: 80, count: 0, color: "#a1a1aa" },
      { label: "80–100", min: 80, max: 101, count: 0, color: "#30d158" },
    ];
    scores.forEach(function (s) {
      var clamped = Math.max(0, Math.min(100, s));
      for (var i = 0; i < bins.length; i++) {
        if (clamped >= bins[i].min && clamped < bins[i].max) {
          bins[i].count += 1;
          break;
        }
      }
    });

    var max = bins.reduce(function (m, b) { return Math.max(m, b.count); }, 1);
    var width = 360;
    var height = 148;
    var padTop = 24;
    var padBottom = 26;
    var padX = 16;
    var chartH = height - padTop - padBottom;
    var gap = 14;
    var barW = (width - padX * 2 - gap * (bins.length - 1)) / bins.length;

    clear(host);
    var svg = svgEl("svg", {
      viewBox: "0 0 " + width + " " + height,
      class: "chart-svg",
      role: "img",
      "aria-label": "Quality score histogram",
    });

    svg.appendChild(svgEl("line", {
      x1: padX, y1: padTop + chartH, x2: width - padX, y2: padTop + chartH,
      stroke: "rgba(255,255,255,0.16)", "stroke-width": "1",
    }));

    bins.forEach(function (b, idx) {
      var x = padX + idx * (barW + gap);
      var h = b.count > 0 ? Math.max(4, (b.count / max) * chartH) : 0;
      var y = padTop + chartH - h;
      var g = svgEl("g", {});
      g.appendChild(svgEl("title", {}, b.label + ": " + b.count + " target(s)"));
      if (h > 0) {
        g.appendChild(svgEl("rect", {
          x: x, y: y, width: barW, height: h, rx: 3, fill: b.color,
        }));
      }
      g.appendChild(svgEl("text", {
        x: x + barW / 2, y: Math.max(12, y - 5),
        "text-anchor": "middle", fill: "#f5f5f7",
        "font-size": "11", "font-family": "ui-monospace, monospace",
      }, String(b.count)));
      g.appendChild(svgEl("text", {
        x: x + barW / 2, y: height - 8,
        "text-anchor": "middle", fill: "#71717a",
        "font-size": "10", "font-family": "ui-monospace, monospace",
      }, b.label));
      svg.appendChild(g);
    });

    host.appendChild(svg);
  }

  function renderLanguageChart(container, tabs, onSelectLang) {
    var host = chartHost(container);
    if (!host) return;
    var list = Array.isArray(tabs) ? tabs : [];
    var map = Object.create(null);
    list.forEach(function (t) {
      var lang = String((t && t.language) || "python").toLowerCase();
      map[lang] = (map[lang] || 0) + 1;
    });
    var rows = Object.keys(map).map(function (lang) {
      return { lang: lang, count: map[lang] };
    });
    rows.sort(function (a, b) {
      return b.count - a.count || a.lang.localeCompare(b.lang);
    });
    if (!rows.length) {
      emptyState(host, "No languages recorded yet.");
      return;
    }

    var total = rows.reduce(function (s, r) { return s + r.count; }, 0);
    var max = rows[0].count || 1;
    var rowH = 26;
    var padTop = 8;
    var width = 360;
    var labelW = 68;
    var countW = 66;
    var barMaxW = width - labelW - countW - 8;
    var height = padTop * 2 + rows.length * rowH;

    clear(host);
    var svg = svgEl("svg", {
      viewBox: "0 0 " + width + " " + height,
      class: "chart-svg",
      role: "img",
      "aria-label": "Targets by language",
    });

    rows.forEach(function (r, idx) {
      var y = padTop + idx * rowH;
      var barW = Math.max(4, (r.count / max) * barMaxW);
      var pct = Math.round((r.count / total) * 100);
      var g = svgEl("g", { class: "chart-bar-row" });
      if (typeof onSelectLang === "function") {
        g.setAttribute("role", "button");
        g.setAttribute("tabindex", "0");
        g.style.cursor = "pointer";
        g.addEventListener("click", function () { onSelectLang(r.lang); });
        g.addEventListener("keydown", function (ev) {
          if (ev.key === "Enter" || ev.key === " ") {
            ev.preventDefault();
            onSelectLang(r.lang);
          }
        });
      }
      g.appendChild(svgEl("title", {}, r.lang + ": " + r.count + " (" + pct + "%) — click to filter"));
      g.appendChild(svgEl("rect", {
        x: 0, y: y + 1, width: width, height: rowH - 2,
        rx: 4, fill: "transparent",
      }));
      g.appendChild(svgEl("text", {
        x: 6, y: y + rowH / 2 + 4, fill: "#f5f5f7",
        "font-size": "11", "font-family": "ui-monospace, monospace", "font-weight": "600",
      }, r.lang.toUpperCase()));
      g.appendChild(svgEl("rect", {
        x: labelW, y: y + 6, width: barMaxW, height: rowH - 12,
        rx: 3, fill: "rgba(255,255,255,0.06)",
      }));
      g.appendChild(svgEl("rect", {
        x: labelW, y: y + 6, width: barW, height: rowH - 12,
        rx: 3, fill: LANG_COLORS[r.lang] || "#a1a1aa",
      }));
      g.appendChild(svgEl("text", {
        x: width - 6, y: y + rowH / 2 + 4, "text-anchor": "end", fill: "#a1a1aa",
        "font-size": "11", "font-family": "ui-monospace, monospace",
      }, r.count + " (" + pct + "%)"));
      svg.appendChild(g);
    });

    host.appendChild(svg);
  }

  function renderOutcomesCard(container, tabs) {
    var host = chartHost(container);
    if (!host) return;
    var list = Array.isArray(tabs) ? tabs : [];
    if (!list.length) {
      emptyState(host, "No static outcomes yet.");
      return;
    }

    var buckets = [
      { label: "CLEAN", count: 0, color: "#30d158" },
      { label: "WARNING_ONLY", count: 0, color: "#ffd60a" },
      { label: "HARNESS_DEFECT", count: 0, color: "#ff453a" },
      { label: "PENDING / OTHER", count: 0, color: "#52525b" },
    ];

    list.forEach(function (t) {
      var st = String((t && t.static_status) || "").toUpperCase();
      if (st === "CLEAN" || st === "PASSED") buckets[0].count += 1;
      else if (st === "WARNING_ONLY" || st === "WARNING") buckets[1].count += 1;
      else if (st === "HARNESS_DEFECT" || st === "FAILED" || st === "ERROR") buckets[2].count += 1;
      else buckets[3].count += 1;
    });

    var total = list.length;
    clear(host);

    var barW = 360;
    var svg = svgEl("svg", {
      viewBox: "0 0 " + barW + " 20",
      class: "chart-svg",
      role: "img",
      "aria-label": "Static check outcomes",
    });
    svg.style.marginBottom = "10px";
    var x = 0;
    buckets.forEach(function (b) {
      if (!b.count) return;
      var w = (b.count / total) * barW;
      var rect = svgEl("rect", {
        x: x, y: 2, width: Math.max(2, w), height: 14, rx: 2, fill: b.color,
      });
      rect.appendChild(svgEl("title", {}, b.label + ": " + b.count));
      svg.appendChild(rect);
      x += w;
    });
    host.appendChild(svg);

    var legend = document.createElement("div");
    legend.className = "outcome-list";
    buckets.forEach(function (b) {
      var row = document.createElement("div");
      row.className = "outcome-row";

      var left = document.createElement("span");
      left.className = "brand-group";
      var dot = document.createElement("span");
      dot.className = "status-dot";
      dot.style.backgroundColor = b.color;
      left.appendChild(dot);
      left.appendChild(document.createTextNode(b.label));

      var val = document.createElement("span");
      var pct = Math.round((b.count / total) * 100);
      val.textContent = b.count + " (" + pct + "%)";

      row.appendChild(left);
      row.appendChild(val);
      legend.appendChild(row);
    });
    host.appendChild(legend);
  }

  global.FuzzerCharts = {
    renderTierChart: renderTierChart,
    renderScoreHistogram: renderScoreHistogram,
    renderLanguageChart: renderLanguageChart,
    renderOutcomesCard: renderOutcomesCard,
  };
})(window);
