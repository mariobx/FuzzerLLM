/**
 * FuzzerInsights module
 * Pure vanilla JS, zero innerHTML.
 */

const fetchCompliance = async () => {
  try {
    const response = await fetch('/api/compliance');
    if (!response.ok) throw new Error('Fetch failed');
    return await response.json();
  } catch (e) {
    return { projects: {}, compliant_count: 0, total: 0 };
  }
};

const fetchSummary = async () => {
  try {
    const response = await fetch('/api/summary');
    if (!response.ok) throw new Error('Fetch failed');
    return await response.json();
  } catch (e) {
    return {};
  }
};

const renderComplianceBadge = (container, compliance) => {
  container.textContent = "";
  const { compliant_count, total } = compliance;
  const span = document.createElement('span');
  span.className = 'compliance-badge';

  if (total > 0) {
    if (compliant_count === total) {
      span.classList.add('badge-ok');
    } else {
      span.classList.add('badge-warn');
    }
    span.textContent = `OSS-Fuzz: ${compliant_count}/${total} compliant`;
  } else {
    span.classList.add('badge-muted');
    span.textContent = 'OSS-Fuzz: n/a';
  }

  container.appendChild(span);
};

function makeChip(text, extraClass) {
  const chip = document.createElement('span');
  chip.className = extraClass ? `summary-chip ${extraClass}` : 'summary-chip';
  chip.textContent = text;
  return chip;
}

const renderRunSummaryBanner = (container, summary) => {
  container.textContent = "";
  if (!summary || Object.keys(summary).length === 0) return;

  const div = document.createElement('div');
  div.className = 'summary-stats';

  const total = summary.total_targets !== undefined ? summary.total_targets : summary.targets_total;
  if (total !== undefined && total !== null) {
    div.appendChild(makeChip(`Targets: ${total}`));
  }

  if (summary.tiers && typeof summary.tiers === 'object') {
    ['GOLD', 'SILVER', 'BRONZE', 'REJECTED'].forEach(tier => {
      const count = summary.tiers[tier];
      if (typeof count === 'number' && count > 0) {
        div.appendChild(makeChip(`${tier}: ${count}`, `chip-tier-${tier}`));
      }
    });
    Object.keys(summary.tiers).forEach(tier => {
      if (['GOLD', 'SILVER', 'BRONZE', 'REJECTED'].indexOf(tier) !== -1) return;
      const count = summary.tiers[tier];
      if (typeof count === 'number' && count > 0) {
        div.appendChild(makeChip(`${tier}: ${count}`));
      }
    });
  }

  if (summary.avg_quality_score !== undefined && summary.avg_quality_score !== null) {
    const num = Number(summary.avg_quality_score);
    const formatted = Number.isFinite(num) ? num.toFixed(1) : String(summary.avg_quality_score);
    div.appendChild(makeChip(`Avg Q: ${formatted}`));
  }

  if (summary.oracle_mode) {
    div.appendChild(makeChip(`Oracle: ${summary.oracle_mode}`));
  }

  let langs = summary.languages;
  if ((!Array.isArray(langs) || !langs.length) && Array.isArray(summary.targets)) {
    const seen = [];
    summary.targets.forEach(t => {
      const lang = t && t.language ? String(t.language).toLowerCase() : '';
      if (lang && seen.indexOf(lang) === -1) seen.push(lang);
    });
    langs = seen;
  }
  if (Array.isArray(langs) && langs.length > 0) {
    div.appendChild(makeChip(`Languages: ${langs.join(', ')}`));
  } else if (typeof langs === 'string' && langs.trim()) {
    div.appendChild(makeChip(`Languages: ${langs}`));
  }

  if (summary.verified_count !== undefined && summary.verified_count !== null) {
    div.appendChild(makeChip(`Verified: ${summary.verified_count}`));
  }

  if (summary.duration_sec !== undefined && summary.duration_sec !== null) {
    div.appendChild(makeChip(`Duration: ${summary.duration_sec}s`));
  }

  if (div.childNodes.length === 0) {
    container.textContent = 'Static-only multi-language harness run';
    return;
  }
  container.appendChild(div);
};

const initInsights = async () => {
  const badgeContainer = document.getElementById('compliance-badge');
  const summaryContainer = document.getElementById('run-summary');

  const [compliance, summary] = await Promise.all([
    fetchCompliance(),
    fetchSummary()
  ]);

  if (badgeContainer) {
    renderComplianceBadge(badgeContainer, compliance);
  }
  if (summaryContainer) {
    renderRunSummaryBanner(summaryContainer, summary);
  }
};

window.FuzzerInsights = {
  fetchCompliance,
  fetchSummary,
  renderComplianceBadge,
  renderRunSummaryBanner,
  initInsights
};

document.addEventListener('DOMContentLoaded', initInsights);
