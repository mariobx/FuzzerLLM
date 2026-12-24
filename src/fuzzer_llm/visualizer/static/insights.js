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

const renderRunSummaryBanner = (container, summary) => {
  container.textContent = "";
  if (Object.keys(summary).length === 0) return;

  const div = document.createElement('div');
  div.className = 'summary-stats';

  const keysToRender = [
    'languages',
    'targets_total',
    'verified_count',
    'avg_quality_score',
    'duration_sec'
  ];

  keysToRender.forEach(key => {
    if (Object.prototype.hasOwnProperty.call(summary, key)) {
      const chip = document.createElement('span');
      chip.className = 'summary-chip';
      
      let value = summary[key];
      if (key === 'languages' && Array.isArray(value)) {
        value = value.join(', ');
      }
      
      chip.textContent = `${key.replace(/_/g, ' ')}: ${value}`;
      div.appendChild(chip);
    }
  });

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
