(function() {
    function clearPanel(el) {
        if (!el) return null;
        var body = el.querySelector(".panel-body");
        if (body) {
            while (body.firstChild) body.removeChild(body.firstChild);
            return body;
        }
        return null;
    }

    function createText(tag, text, className) {
        var el = document.createElement(tag);
        if (text !== undefined && text !== null) el.textContent = text;
        if (className) el.className = className;
        return el;
    }

    function renderQualityPanel(tabData) {
        var container = clearPanel(document.getElementById("quality-score"));
        if (!container) return;

        var qs = tabData.quality_score;
        if (!qs) {
            container.appendChild(createText("p", "No QuartetFuzz score recorded for this target.", "q-muted"));
            return;
        }

        var mode = (tabData.summary && tabData.summary.oracle_mode) || tabData.oracle_mode || "unknown";

        var header = document.createElement("div");
        header.className = "q-header";
        var totalBadge = createText("span", Number(qs.total || 0).toFixed(1) + " / 100", "q-total");
        var modePill = createText("span", "oracle: " + mode, "q-oracle");
        header.appendChild(totalBadge);
        header.appendChild(modePill);
        container.appendChild(header);

        var metrics = [
            { label: "P1 Oracle", val: Number(qs.p1_oracle || 0) },
            { label: "P2 Protocol", val: Number(qs.p2_protocol || 0) },
            { label: "P3 Bounds", val: Number(qs.p3_bounds || 0) },
            { label: "P4 Adequacy", val: Number(qs.p4_adequacy || 0) }
        ];

        metrics.forEach(function(m) {
            var row = document.createElement("div");
            row.className = "q-row";

            var track = document.createElement("div");
            track.className = "q-track";
            var fill = document.createElement("div");
            fill.className = "q-fill";
            fill.style.width = Math.max(0, Math.min(100, (m.val / 25) * 100)) + "%";

            track.appendChild(fill);
            row.appendChild(createText("span", m.label));
            row.appendChild(track);
            row.appendChild(createText("span", m.val.toFixed(1) + " / 25"));
            container.appendChild(row);
        });

        if (qs.findings && qs.findings.length > 0) {
            var findingsDiv = document.createElement("div");
            findingsDiv.className = "q-findings";
            qs.findings.forEach(function(f) {
                findingsDiv.appendChild(createText("span", f, "q-finding"));
            });
            container.appendChild(findingsDiv);
        }
    }

    function renderBundleExtras(tabData) {
        var container = clearPanel(document.getElementById("bundle-extras"));
        if (!container) return;

        var extras = [
            { key: "oss_fuzz_yaml", label: "oss_fuzz/project.yaml" },
            { key: "oss_fuzz_dockerfile", label: "oss_fuzz/Dockerfile" },
            { key: "dict_text", label: "fuzz.dict" },
            { key: "summary_card", label: "reports/summary_card.md" }
        ];

        var found = false;
        extras.forEach(function(e) {
            if (tabData[e.key]) {
                found = true;
                var det = document.createElement("details");
                var sum = createText("summary", e.label);
                var pre = document.createElement("pre");
                pre.textContent = tabData[e.key];
                det.appendChild(sum);
                det.appendChild(pre);
                container.appendChild(det);
            }
        });

        if (!found) {
            container.appendChild(createText("p", "No OSS-Fuzz extras exported.", "q-muted"));
        }
    }

    window.FuzzerQuality = {
        renderQualityPanel: renderQualityPanel,
        renderBundleExtras: renderBundleExtras
    };
})();
