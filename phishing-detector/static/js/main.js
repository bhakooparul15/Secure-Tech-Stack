/* ============================================================
   main.js — AI Phishing Detection System
   ============================================================ */

'use strict';

// ── DOM References ─────────────────────────────────────────────────────────
const urlInput      = document.getElementById('urlInput');
const analyzeBtn    = document.getElementById('analyzeBtn');
const alertBox      = document.getElementById('alertBox');
const loadingOverlay = document.getElementById('loadingOverlay');
const loadingSteps  = document.querySelectorAll('.loading-step');
const scanForm      = document.getElementById('scanForm');

// ── Loading Step Sequence ──────────────────────────────────────────────────
const STEP_LABELS = [
  'Validating URL structure…',
  'Fetching website content…',
  'Extracting security features…',
  'Running ML classification…',
  'Generating threat report…',
];

let stepTimer = null;

function showLoading() {
  loadingOverlay.classList.add('active');
  document.body.style.overflow = 'hidden';
  runSteps(0);
}

function hideLoading() {
  clearTimeout(stepTimer);
  loadingOverlay.classList.remove('active');
  document.body.style.overflow = '';
  // Reset steps
  loadingSteps.forEach(s => s.classList.remove('active', 'done'));
}

function runSteps(index) {
  if (index >= loadingSteps.length) return;
  loadingSteps.forEach((s, i) => {
    if (i < index)  { s.classList.remove('active'); s.classList.add('done'); }
    if (i === index){ s.classList.add('active'); s.classList.remove('done'); }
    if (i > index)  { s.classList.remove('active', 'done'); }
  });
  stepTimer = setTimeout(() => runSteps(index + 1), 1200);
}

// ── Alert Helpers ──────────────────────────────────────────────────────────
function showAlert(message, type = 'error') {
  alertBox.textContent = message;
  alertBox.className = `alert-box show ${type}`;
}

function hideAlert() {
  alertBox.classList.remove('show');
}

// ── URL Validation (client-side quick check) ───────────────────────────────
function isValidUrl(url) {
  try {
    const u = new URL(url);
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch {
    return false;
  }
}

// ── Analyse ────────────────────────────────────────────────────────────────
async function analyzeUrl(url) {
  try {
    const response = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || 'Analysis failed. Please try again.');
    }

    return data;
  } catch (err) {
    if (err instanceof TypeError) {
      throw new Error('Network error — please check your connection.');
    }
    throw err;
  }
}

// ── Build Result HTML ──────────────────────────────────────────────────────
function buildResultHTML(data) {
  const isPhishing = data.label === 1;
  const cls        = isPhishing ? 'phishing' : 'legitimate';
  const icon       = isPhishing ? '⚠️' : '✅';
  const verdict    = isPhishing ? 'Phishing Detected' : 'Site Appears Legitimate';
  const riskColor  = getRiskColor(data.risk_score);

  // Feature rows
  const featureRows = (data.feature_display || []).map(f => `
    <div class="feature-row">
      <span class="feature-row-label">${escapeHtml(f.label)}</span>
      <div class="feature-row-right">
        <span class="feature-row-value">${escapeHtml(String(f.value))}</span>
        <div class="indicator ${f.is_safe ? 'safe' : 'danger'}">
          ${f.is_safe ? '✓' : '✗'}
        </div>
      </div>
    </div>
  `).join('');

  // Reason rows
  const reasonRows = (data.reasons || []).map(r => `
    <div class="reason-item sev-${r.severity}">
      <span class="reason-icon">${reasonIcon(r.severity)}</span>
      <span class="reason-text">${escapeHtml(r.reason)}</span>
      ${r.value ? `<span class="reason-value">${escapeHtml(r.value)}</span>` : ''}
    </div>
  `).join('') || '<p class="text-muted" style="font-size:0.85rem">No specific risk signals detected.</p>';

  const gaugeStroke = buildGaugePath(data.risk_score);

  return `
    <div class="result-page">
      <div class="container">

        <div class="result-header">
          <a href="/" class="btn-secondary" style="display:inline-flex;margin-bottom:16px">
            ← Scan Another URL
          </a>
        </div>

        <div class="verdict-banner ${cls}">
          <div class="verdict-row">
            <div class="verdict-left">
              <div class="verdict-icon ${cls}">${icon}</div>
              <div>
                <div class="verdict-title ${cls}">${verdict}</div>
                <div class="verdict-url">${escapeHtml(data.url)}</div>
              </div>
            </div>
            <div class="risk-gauge-wrapper">
              <svg class="gauge-svg" viewBox="0 0 140 80">
                ${gaugeStroke.track}
                ${gaugeStroke.fill}
                <text class="gauge-center-text gauge-score" x="70" y="72" style="fill:${riskColor}">
                  ${Math.round(data.risk_score)}%
                </text>
                <text class="gauge-center-text gauge-threat" x="70" y="28" style="fill:${riskColor}">
                  ${escapeHtml(data.threat_level)}
                </text>
                <text class="gauge-center-text gauge-label" x="70" y="85">Risk Score</text>
              </svg>
            </div>
          </div>
        </div>

        <div class="meta-row">
          <div class="meta-chip">
            Confidence: <strong>${data.confidence}%</strong>
          </div>
          <div class="meta-chip">
            Threat Level: <strong style="color:${riskColor}">${escapeHtml(data.threat_level)}</strong>
          </div>
          <div class="meta-chip">
            Verdict: <strong class="${isPhishing ? 'text-danger' : 'text-success'}">${escapeHtml(data.prediction)}</strong>
          </div>
          <div class="meta-chip">
            Content Fetched: <strong>${data.fetch_success ? 'Yes' : 'No'}</strong>
          </div>
        </div>

        <div class="result-grid">
          <div class="panel" style="animation-delay:0.1s">
            <div class="panel-header">
              <div class="panel-title">
                <div class="panel-title-icon">🔍</div>
                Feature Analysis
              </div>
              <span class="badge badge-info">${(data.feature_display || []).length} checks</span>
            </div>
            <div class="panel-body">
              <div class="feature-list">${featureRows}</div>
            </div>
          </div>

          <div class="panel" style="animation-delay:0.2s">
            <div class="panel-header">
              <div class="panel-title">
                <div class="panel-title-icon">🧠</div>
                Explainable AI — Why?
              </div>
              <span class="badge ${isPhishing ? 'badge-phishing' : 'badge-safe'}">
                ${(data.reasons || []).length} signals
              </span>
            </div>
            <div class="panel-body">
              <div class="reason-list">${reasonRows}</div>
            </div>
          </div>
        </div>

        <div class="action-bar">
          <button class="btn-secondary" onclick="downloadReport(window._lastResult)">
            📄 Download Report
          </button>
          <button class="btn-secondary" onclick="copyToClipboard()">
            📋 Copy Results
          </button>
          <a href="/" class="btn-secondary">
            🔄 Scan Another
          </a>
        </div>

      </div>
    </div>
  `;
}

// ── Gauge Helpers ──────────────────────────────────────────────────────────
function buildGaugePath(score) {
  // Semi-circle gauge: r=55, cx=70, cy=70
  const cx = 70, cy = 70, r = 55;
  const startAngle = Math.PI;           // 180° (left)
  const endAngle   = 2 * Math.PI;       // 360° (right)
  const totalLen   = Math.PI * r;       // half circumference

  function polarToXY(angle) {
    return {
      x: cx + r * Math.cos(angle),
      y: cy + r * Math.sin(angle),
    };
  }

  const s = polarToXY(startAngle);
  const e = polarToXY(endAngle);
  const fillEnd = polarToXY(startAngle + (score / 100) * Math.PI);

  const trackPath = `M ${s.x} ${s.y} A ${r} ${r} 0 0 1 ${e.x} ${e.y}`;
  const fillPath  = `M ${s.x} ${s.y} A ${r} ${r} 0 0 1 ${fillEnd.x} ${fillEnd.y}`;

  const color = getRiskColor(score);
  const dashLen = (score / 100) * totalLen;

  const track = `<path class="gauge-track" d="${trackPath}" />`;
  const fill  = `<path d="${fillPath}" fill="none" stroke="${color}" stroke-width="10"
    stroke-linecap="round" stroke-dasharray="${dashLen} ${totalLen}"
    style="filter: drop-shadow(0 0 6px ${color})" />`;

  return { track, fill };
}

function getRiskColor(score) {
  if (score >= 75) return '#EF4444';
  if (score >= 50) return '#F59E0B';
  if (score >= 25) return '#F97316';
  return '#22C55E';
}

// ── Severity Icon ──────────────────────────────────────────────────────────
function reasonIcon(sev) {
  switch (sev) {
    case 'high':   return '🔴';
    case 'medium': return '🟡';
    case 'low':    return '🔵';
    case 'safe':   return '🟢';
    default:       return '⚪';
  }
}

// ── Utils ──────────────────────────────────────────────────────────────────
function escapeHtml(str) {
  const div = document.createElement('div');
  div.appendChild(document.createTextNode(str));
  return div.innerHTML;
}

function copyToClipboard() {
  if (!window._lastResult) return;
  const d = window._lastResult;
  const text = [
    `AI Phishing Detection Report`,
    `URL: ${d.url}`,
    `Verdict: ${d.prediction}`,
    `Risk Score: ${d.risk_score}%`,
    `Confidence: ${d.confidence}%`,
    `Threat Level: ${d.threat_level}`,
    ``,
    `Reasons:`,
    ...(d.reasons || []).map(r => `  • ${r.reason}`),
  ].join('\n');
  navigator.clipboard.writeText(text).then(() => {
    showToast('Results copied to clipboard');
  }).catch(() => {});
}

function downloadReport(data) {
  if (!data) return;
  const lines = [
    '='.repeat(60),
    ' AI-Based Phishing Detection System — Scan Report',
    '='.repeat(60),
    '',
    `Target URL      : ${data.url}`,
    `Verdict         : ${data.prediction}`,
    `Risk Score      : ${data.risk_score}%`,
    `Confidence      : ${data.confidence}%`,
    `Threat Level    : ${data.threat_level}`,
    `Content Fetched : ${data.fetch_success ? 'Yes' : 'No'}`,
    '',
    '-'.repeat(60),
    ' Feature Analysis',
    '-'.repeat(60),
    ...(data.feature_display || []).map(f =>
      `  ${f.label.padEnd(30)} ${f.value}  [${f.is_safe ? 'SAFE' : 'RISK'}]`
    ),
    '',
    '-'.repeat(60),
    ' Detection Reasons (Explainable AI)',
    '-'.repeat(60),
    ...(data.reasons || []).map(r =>
      `  [${r.severity.toUpperCase().padEnd(6)}] ${r.reason}${r.value ? '  (' + r.value + ')' : ''}`
    ),
    '',
    '='.repeat(60),
    ` Report generated: ${new Date().toISOString()}`,
    ' AI-Based Phishing Detection System v1.0.0',
    '='.repeat(60),
  ].join('\n');

  const blob = new Blob([lines], { type: 'text/plain' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `phishing-report-${Date.now()}.txt`;
  a.click();
}

// ── Toast Notification ────────────────────────────────────────────────────
function showToast(message) {
  const toast = document.createElement('div');
  toast.style.cssText = `
    position:fixed; bottom:24px; right:24px; z-index:9999;
    background:#1E293B; border:1px solid rgba(255,255,255,0.1);
    color:#F8FAFC; padding:12px 20px; border-radius:10px;
    font-size:0.875rem; font-weight:500;
    box-shadow:0 8px 32px rgba(0,0,0,0.6);
    animation:fadeInUp 0.3s ease;
  `;
  toast.textContent = message;
  document.body.appendChild(toast);
  setTimeout(() => { toast.style.animation = 'fadeIn 0.3s ease reverse'; setTimeout(() => toast.remove(), 300); }, 2500);
}

// ── Result Container ──────────────────────────────────────────────────────
let resultContainer = null;

function getResultContainer() {
  if (!resultContainer) {
    resultContainer = document.getElementById('resultContainer');
  }
  return resultContainer;
}

// ── Scan Timer ─────────────────────────────────────────────────────────────
let scanStart = null;

// ── Form Submit ────────────────────────────────────────────────────────────
if (scanForm) {
  scanForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    hideAlert();

    const url = urlInput ? urlInput.value.trim() : '';

    if (!url) {
      showAlert('Please enter a URL to analyze.');
      return;
    }

    if (!isValidUrl(url)) {
      showAlert('Invalid URL. Make sure it starts with http:// or https://');
      return;
    }

    analyzeBtn.disabled = true;
    showLoading();
    scanStart = Date.now();

    try {
      const result = await analyzeUrl(url);
      window._lastResult = result;

      hideLoading();

      const container = getResultContainer();
      if (container) {
        container.innerHTML = buildResultHTML(result);
        container.scrollIntoView({ behavior: 'smooth', block: 'start' });
        // Animate gauge
        animateGauge(result.risk_score);
        // Reload recent history
        loadRecentScans();
      }
    } catch (err) {
      hideLoading();
      showAlert(err.message || 'An unexpected error occurred.');
    } finally {
      analyzeBtn.disabled = false;
    }
  });
}

// ── Gauge Animation ────────────────────────────────────────────────────────
function animateGauge(targetScore) {
  const path = document.querySelector('.gauge-fill');
  if (!path) return;
  // Already rendered via inline dasharray — animate opacity
  path.style.opacity = '0';
  requestAnimationFrame(() => {
    path.style.transition = 'opacity 0.3s ease';
    path.style.opacity = '1';
  });
}

// ── Recent Scans ───────────────────────────────────────────────────────────
async function loadRecentScans() {
  const table = document.getElementById('recentScansBody');
  if (!table) return;
  try {
    const res = await fetch('/api/history?limit=5');
    const rows = await res.json();
    if (!rows.length) {
      table.innerHTML = '<tr><td colspan="5" class="text-muted" style="padding:16px;font-size:0.85rem">No scans yet.</td></tr>';
      return;
    }
    table.innerHTML = rows.map(r => `
      <tr>
        <td class="url-cell" title="${escapeHtml(r.url)}">${escapeHtml(r.url)}</td>
        <td><span class="badge ${r.prediction === 'Phishing' ? 'badge-phishing' : 'badge-safe'}">${escapeHtml(r.prediction)}</span></td>
        <td style="font-family:var(--font-mono);font-size:0.82rem">${r.risk_score}%</td>
        <td><span class="badge badge-info">${escapeHtml(r.threat_level)}</span></td>
        <td style="color:var(--text-muted);font-size:0.78rem">${r.scanned_at}</td>
      </tr>
    `).join('');
  } catch {}
}

// ── Stats ──────────────────────────────────────────────────────────────────
async function loadStats() {
  try {
    const res = await fetch('/api/stats');
    const s = await res.json();
    const el = id => document.getElementById(id);
    if (el('statTotal'))    el('statTotal').textContent    = s.total_scans;
    if (el('statPhishing')) el('statPhishing').textContent = s.phishing_detected;
    if (el('statLegit'))    el('statLegit').textContent    = s.legitimate_detected;
    if (el('statRate'))     el('statRate').textContent     = s.detection_rate + '%';
  } catch {}
}

// ── Init ───────────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  loadRecentScans();
  loadStats();

  // Auto-focus URL input
  if (urlInput) setTimeout(() => urlInput.focus(), 300);

  // Typing animation on placeholder
  if (urlInput) {
    const examples = [
      'https://example.com',
      'http://secure-login-verify.com',
      'https://google.com',
      'https://paypa1-account.xyz/verify',
    ];
    let idx = 0;
    function cyclePlaceholder() {
      if (document.activeElement !== urlInput) {
        urlInput.placeholder = examples[idx % examples.length];
        idx++;
      }
      setTimeout(cyclePlaceholder, 3000);
    }
    setTimeout(cyclePlaceholder, 1000);
  }
});
