/**
 * ShieldSMS — Web Test UI (main.js)
 * Interactive test interface for the detection engine + neural classifier
 */

import { computeTrustScore } from './engine/trustScoreEngine.js';
import { computeNeuralTrustScore } from './engine/trustScoreEngine.js';
import { loadModel, getModelState, getCompressionStats, isModelReady } from './engine/neuralClassifier.js';
import { setApiKey, getConfig, isVerificationAvailable } from './engine/urlVerifier.js';

// ─── DOM Elements ────────────────────────────────────────────

const messageInput = document.getElementById('messageInput');
const senderInput = document.getElementById('senderInput');
const analyzeBtn = document.getElementById('analyzeBtn');
const clearBtn = document.getElementById('clearBtn');
const resultContainer = document.getElementById('resultContainer');
const emptyState = document.getElementById('emptyState');
const resultContent = document.getElementById('resultContent');

// Neural UI elements
const neuralToggle = document.getElementById('neuralToggle');
const neuralStatus = document.getElementById('neuralStatus');
const loadModelBtn = document.getElementById('loadModelBtn');
const modelProgressBar = document.getElementById('modelProgressBar');
const modelProgressText = document.getElementById('modelProgressText');
const compressionPanel = document.getElementById('compressionPanel');

// URL Verification UI
const apiKeyInput = document.getElementById('apiKeyInput');
const saveApiKeyBtn = document.getElementById('saveApiKeyBtn');
const verificationStatus = document.getElementById('verificationStatus');

// ─── Neural Model State ──────────────────────────────────────

let neuralEnabled = false;

loadModelBtn.addEventListener('click', async () => {
  loadModelBtn.disabled = true;
  loadModelBtn.textContent = '⏳ Loading...';
  modelProgressBar.parentElement.classList.remove('hidden');

  const success = await loadModel((status) => {
    modelProgressBar.style.width = `${status.progress}%`;
    modelProgressText.textContent = status.status;
  });

  if (success) {
    neuralEnabled = true;
    loadModelBtn.textContent = '✅ Model Loaded';
    loadModelBtn.classList.add('btn-loaded');
    neuralStatus.textContent = '🟢 Active';
    neuralStatus.className = 'neural-badge active';

    // Show compression stats
    renderCompressionStats();

    // Re-analyze if there's text
    if (messageInput.value.trim().length > 0) {
      runAnalysis();
    }
  } else {
    loadModelBtn.disabled = false;
    loadModelBtn.textContent = '❌ Retry Load';
    neuralStatus.textContent = '🔴 Error';
    neuralStatus.className = 'neural-badge error';
  }
});

// ─── API Key Handler ─────────────────────────────────────────

if (saveApiKeyBtn) {
  saveApiKeyBtn.addEventListener('click', () => {
    const key = apiKeyInput?.value?.trim();
    if (key) {
      const success = setApiKey(key);
      if (success) {
        saveApiKeyBtn.textContent = '✅ Saved';
        saveApiKeyBtn.classList.add('btn-loaded');
        if (verificationStatus) verificationStatus.textContent = '🟢 Google Safe Browsing Active';
        // Save to localStorage for persistence
        try { localStorage.setItem('shieldsms_gsb_key', key); } catch (e) { }
      } else {
        saveApiKeyBtn.textContent = '❌ Invalid Key';
      }
    }
  });

  // Restore saved API key
  try {
    const savedKey = localStorage.getItem('shieldsms_gsb_key');
    if (savedKey) {
      setApiKey(savedKey);
      if (apiKeyInput) apiKeyInput.value = savedKey;
      if (saveApiKeyBtn) { saveApiKeyBtn.textContent = '✅ Saved'; saveApiKeyBtn.classList.add('btn-loaded'); }
      if (verificationStatus) verificationStatus.textContent = '🟢 Google Safe Browsing Active';
    }
  } catch (e) { }
}


// ─── Preset Messages ────────────────────────────────────────

const PRESETS = {
  phishing_bank: {
    sender: '+91-9876543210',
    body: 'URGENT: Your SBI account has been suspended due to suspicious activity! Verify your identity immediately to avoid permanent closure. Click here: http://sbi-secure-verify.tk/login?id=38291 Enter your OTP and PIN to restore access. Failure to respond within 24 hours will result in legal action.',
  },
  phishing_prize: {
    sender: 'LUCKYWN',
    body: 'Congratulations!!! You have WON ₹50,00,000 in the Amazon Lucky Draw!!! Claim your prize NOW before it expires: http://amaz0n-prizes.xyz/claim?winner=true Reply with your Aadhaar number and bank details to receive your reward. ACT NOW!!!',
  },
  phishing_url: {
    sender: '+447911123456',
    body: 'Your Netflix payment failed. Update your card details to continue watching: http://192.168.1.100/netflix-update/billing. Your account will be terminated if not updated within 2 hours.',
  },
  phishing_otp: {
    sender: '+91-7654321098',
    body: 'Dear Customer, your HDFC Bank account shows unauthorized transaction of Rs.45,000. To block this transaction, share your OTP received on this number. Call immediately: 080-12345678. Your account is at risk!',
  },
  suspicious_short: {
    sender: 'BILLPAY',
    body: 'Dear customer, your mobile bill of Rs.599 is due. Pay before Feb 20 to avoid late fee. Pay at https://bit.ly/paybill',
  },
  safe_otp: {
    sender: 'SBIINB',
    body: 'Your OTP for SBI Internet Banking transaction is 834291. Valid for 10 minutes. Do NOT share this OTP with anyone. - SBI',
  },
  safe_delivery: {
    sender: 'FLPKRT',
    body: 'Your Flipkart order #OD4839201 has been shipped! Expected delivery: Feb 18. Track your order on the Flipkart app.',
  },
  safe_personal: {
    sender: '+91-9988776655',
    body: 'Hey! Are we still meeting for dinner tonight at 8? Let me know if you need a ride. See you!',
  },
};

// ─── Preset Button Handlers ──────────────────────────────────

document.querySelectorAll('.preset-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    const presetKey = btn.dataset.preset;
    const preset = PRESETS[presetKey];
    if (preset) {
      messageInput.value = preset.body;
      senderInput.value = preset.sender;
      runAnalysis();
    }
  });
});

// ─── Analysis ────────────────────────────────────────────────

analyzeBtn.addEventListener('click', runAnalysis);
clearBtn.addEventListener('click', clearAll);

senderInput.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') runAnalysis();
});

let debounceTimer;
messageInput.addEventListener('input', () => {
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(() => {
    if (messageInput.value.trim().length > 10) {
      runAnalysis();
    }
  }, 600);
});

async function runAnalysis() {
  const body = messageInput.value.trim();
  const sender = senderInput.value.trim();

  if (!body) return;

  // Always use async analysis for URL verification
  analyzeBtn.textContent = '🔍 Analyzing...';
  analyzeBtn.disabled = true;

  try {
    const result = await computeNeuralTrustScore(body, sender);
    renderResult(result);
  } catch (err) {
    console.error('Analysis error:', err);
  } finally {
    analyzeBtn.textContent = '🔍 Analyze Message';
    analyzeBtn.disabled = false;
  }
}

function clearAll() {
  messageInput.value = '';
  senderInput.value = '';
  emptyState.classList.remove('hidden');
  resultContent.classList.add('hidden');
}

// ─── Render ──────────────────────────────────────────────────

function renderResult(result) {
  emptyState.classList.add('hidden');
  resultContent.classList.remove('hidden');

  resultContent.innerHTML = `
    ${renderScoreHero(result)}
    ${renderSenderInfo(result)}
    ${renderNeuralResult(result)}
    ${renderUrlVerification(result)}
    ${renderPenaltyBreakdown(result)}
    ${renderUrlAnalysis(result)}
    ${renderFlags(result)}
    ${renderSecurityBites(result)}
    ${renderSummary(result)}
  `;
}

function renderScoreHero(result) {
  const neuralBadge = result.neural?.available
    ? `<div class="neural-indicator">🧠 Neural-Enhanced</div>`
    : '';

  const heuristicComparison = result.heuristicOnlyScore !== undefined && result.heuristicOnlyScore !== result.trustScore
    ? `<div class="analysis-time" style="margin-top:4px;">Heuristic-only: ${result.heuristicOnlyScore}/100 → Neural-blended: ${result.trustScore}/100</div>`
    : '';

  return `
    <div class="score-hero ${result.classification}">
      ${neuralBadge}
      <div class="score-circle">
        <div class="score-number">${result.trustScore}</div>
        <div class="score-label">Trust Score</div>
      </div>
      <div class="classification-label">${result.icon} ${result.label}</div>
      <div class="analysis-time">Analyzed in ${result.analysisTimeMs}ms • ${result.flagCount} flag${result.flagCount !== 1 ? 's' : ''} detected</div>
      ${heuristicComparison}
    </div>
  `;
}

function renderSenderInfo(result) {
  const s = result.sender;
  if (!s || s.senderType === 'unknown') return '';

  let badgeClass = 'unknown';
  let badgeText = 'Unverified';

  if (s.knownSender.known && s.knownSender.trusted) {
    badgeClass = 'verified';
    badgeText = 'Verified';
  } else if (s.flags.some(f => f.severity === 'high' || f.severity === 'critical')) {
    badgeClass = 'suspicious';
    badgeText = 'Suspicious';
  }

  const senderName = s.knownSender.known
    ? `${s.knownSender.name} (${s.knownSender.category})`
    : `Type: ${s.senderType}`;

  return `
    <div class="sender-info">
      <span class="sender-badge ${badgeClass}">${badgeText}</span>
      <div>
        <div class="sender-name">${senderName}</div>
        ${s.trustBoost > 0 ? `<div class="sender-detail">+${s.trustBoost} trust boost (verified sender)</div>` : ''}
      </div>
    </div>
  `;
}

function renderNeuralResult(result) {
  if (!result.neural) return '';

  if (!result.neural.available) {
    return `
      <div class="neural-result-card inactive">
        <div class="card-title"><span class="icon">🧠</span> Neural Classifier</div>
        <div style="color:var(--text-muted);font-size:13px;">${result.neural.reason || 'Load the SMS Fraud Model above to enable neural analysis.'}</div>
      </div>
    `;
  }

  const n = result.neural;
  const verdictColors = {
    high_risk: 'var(--red)',
    elevated_risk: '#f97316',
    neutral: 'var(--text-secondary)',
    low_risk: 'var(--green)',
  };
  const verdictLabels = {
    high_risk: 'High Risk',
    elevated_risk: 'Elevated Risk',
    neutral: 'Neutral',
    low_risk: 'Low Risk',
  };

  return `
    <div class="neural-result-card active">
      <div class="card-title"><span class="icon">🧠</span> Neural Classifier (SMS Fraud Model — INT8)</div>
      <div class="neural-scores">
        <div class="neural-verdict" style="color:${verdictColors[n.verdict]}">
          ${verdictLabels[n.verdict]} — ${n.confidence}% confidence
        </div>
        <div class="neural-bars">
          <div class="neural-bar-row">
            <span class="label">Legitimate</span>
            <div class="bar-container">
              <div class="bar-fill boost" style="width:${n.scores.legitimate}%"></div>
            </div>
            <span class="value" style="color:var(--green);">${n.scores.legitimate}%</span>
          </div>
          <div class="neural-bar-row">
            <span class="label">Fraud</span>
            <div class="bar-container">
              <div class="bar-fill url" style="width:${n.scores.fraud}%"></div>
            </div>
            <span class="value" style="color:var(--red);">${n.scores.fraud}%</span>
          </div>
        </div>
        <div class="neural-meta">
          <span>⚡ Inference: ${n.inferenceTimeMs}ms</span>
          <span>📐 Penalty: -${n.neuralPenalty}</span>
          <span>🗜️ INT8 Quantized</span>
        </div>
      </div>
    </div>
  `;
}

function renderUrlVerification(result) {
  if (!result.urlVerification || result.urlVerification.length === 0) return '';

  const checksHtml = result.urlVerification.map(vr => {
    const verdictIcon = vr.verdict === 'dangerous' ? '🔴' : vr.verdict === 'suspicious' ? '🟡' : '🟢';
    const verdictColor = vr.verdict === 'dangerous' ? 'var(--red)' : vr.verdict === 'suspicious' ? '#f59e0b' : 'var(--green)';

    const checkDetails = vr.checks.filter(c => c.checked).map(c => {
      const icon = c.penalty > 10 ? '⛔' : c.penalty > 0 ? '⚠️' : '✅';
      return `
        <div class="verification-check">
          <span class="check-icon">${icon}</span>
          <span class="check-desc">${escapeHtml(c.description)}</span>
          ${c.penalty > 0 ? `<span class="check-penalty">-${c.penalty}</span>` : ''}
        </div>
      `;
    }).join('');

    const skippedChecks = vr.checks.filter(c => !c.checked);
    const skippedHtml = skippedChecks.length > 0
      ? `<div class="verification-skipped">${skippedChecks.length} check(s) skipped: ${skippedChecks.map(c => c.reason || c.name).join(', ')}</div>`
      : '';

    return `
      <div class="verification-url-card">
        <div class="verification-url-header">
          <span class="verification-verdict" style="color:${verdictColor}">${verdictIcon} ${vr.verdict.toUpperCase()}</span>
          <span class="verification-domain">${escapeHtml(vr.domain)}</span>
          <span class="verification-time">⚡ ${vr.verificationTimeMs}ms</span>
        </div>
        <div class="verification-checks">
          ${checkDetails}
          ${skippedHtml}
        </div>
        ${vr.totalPenalty > 0 ? `<div class="verification-penalty-total">Total verification penalty: -${vr.totalPenalty}</div>` : ''}
      </div>
    `;
  }).join('');

  return `
    <div class="verification-section">
      <div class="card-title"><span class="icon">🔍</span> Real-Time URL Verification (${result.urlVerification.length} URL${result.urlVerification.length > 1 ? 's' : ''} checked)</div>
      ${checksHtml}
    </div>
  `;
}

function renderPenaltyBreakdown(result) {
  const p = result.penalty;
  const hasNeural = p.neural !== undefined && p.neural > 0;

  return `
    <div class="penalty-breakdown">
      <div class="card-title"><span class="icon">📊</span> Penalty Breakdown</div>
      <div class="penalty-bar">
        <span class="label">Heuristic</span>
        <div class="bar-container">
          <div class="bar-fill heuristic" style="width: ${Math.min(p.heuristic, 40) / 40 * 100}%"></div>
        </div>
        <span class="value">-${p.heuristic}</span>
      </div>
      <div class="penalty-bar">
        <span class="label">URL Risk</span>
        <div class="bar-container">
          <div class="bar-fill url" style="width: ${Math.min(p.url, 40) / 40 * 100}%"></div>
        </div>
        <span class="value">-${p.url}</span>
      </div>
      <div class="penalty-bar">
        <span class="label">Sender</span>
        <div class="bar-container">
          <div class="bar-fill sender" style="width: ${Math.min(p.sender, 25) / 25 * 100}%"></div>
        </div>
        <span class="value">-${p.sender}</span>
      </div>
      ${hasNeural ? `
      <div class="penalty-bar">
        <span class="label">🧠 Neural</span>
        <div class="bar-container">
          <div class="bar-fill neural-bar-fill" style="width: ${p.neural / 25 * 100}%"></div>
        </div>
        <span class="value" style="color:#a78bfa;">-${p.neural}</span>
      </div>
      ` : ''}
      ${p.verification > 0 ? `
      <div class="penalty-bar">
        <span class="label">🔍 Verification</span>
        <div class="bar-container">
          <div class="bar-fill" style="background:linear-gradient(90deg, #f59e0b, #ef4444); width: ${p.verification / 40 * 100}%"></div>
        </div>
        <span class="value" style="color:#f59e0b;">-${p.verification}</span>
      </div>
      ` : ''}
      ${p.trustBoost > 0 ? `
      <div class="penalty-bar">
        <span class="label">Trust Boost</span>
        <div class="bar-container">
          <div class="bar-fill boost" style="width: ${p.trustBoost / 20 * 100}%"></div>
        </div>
        <span class="value" style="color: var(--green);">+${p.trustBoost}</span>
      </div>
      ` : ''}
    </div>
  `;
}

function renderFlags(result) {
  if (result.flags.length === 0) return '';

  const flagHtml = result.flags.slice(0, 10).map(flag => `
    <div class="flag-item ${flag.severity}">
      <span class="severity-badge">${flag.severity}</span>
      <div class="flag-content">
        <div class="flag-type">${flag.type.replace(/_/g, ' ')}</div>
        <div class="flag-desc">${escapeHtml(flag.description)}</div>
      </div>
      <span class="flag-weight">-${flag.weight}</span>
    </div>
  `).join('');

  return `
    <div class="flags-section">
      <div class="card-title"><span class="icon">🚩</span> Detected Flags (${result.flagCount})</div>
      ${flagHtml}
      ${result.flags.length > 10 ? `<div style="text-align:center;color:var(--text-muted);font-size:12px;margin-top:8px;">+ ${result.flags.length - 10} more flags</div>` : ''}
    </div>
  `;
}

function renderUrlAnalysis(result) {
  if (!result.url.hasUrls) return '';

  const urlHtml = result.url.urls.map(u => `
    <div class="url-item">
      <div class="url-header">
        <span class="url-risk ${u.riskLevel}">${u.riskLevel.toUpperCase()}</span>
        ${u.isHttps ? '<span style="color:var(--green);font-size:11px;">🔒 HTTPS</span>' : '<span style="color:var(--red);font-size:11px;">🔓 HTTP</span>'}
        ${u.isTrusted ? '<span style="color:var(--green);font-size:11px;">✅ Trusted</span>' : ''}
      </div>
      <div class="url-text">${escapeHtml(u.url)}</div>
      <div class="url-domain">Domain: ${escapeHtml(u.domain)}</div>
    </div>
  `).join('');

  return `
    <div class="url-section">
      <div class="card-title"><span class="icon">🔗</span> URL Analysis (${result.url.urlCount})</div>
      ${urlHtml}
    </div>
  `;
}

function renderSecurityBites(result) {
  if (result.securityBites.length === 0) return '';

  const bitesHtml = result.securityBites.map(bite => `
    <div class="bite-item">
      <div class="bite-title">${bite.title}</div>
      <div class="bite-tip">${escapeHtml(bite.tip)}</div>
    </div>
  `).join('');

  return `
    <div class="bites-section">
      <div class="card-title"><span class="icon">💡</span> Security Bites</div>
      ${bitesHtml}
    </div>
  `;
}

function renderSummary(result) {
  return `
    <div>
      <div class="card-title"><span class="icon">📝</span> Summary</div>
      <div class="summary-box">${escapeHtml(result.summary)}</div>
    </div>
  `;
}

function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}


// ─── Compression Stats Panel ─────────────────────────────────

function renderCompressionStats() {
  const stats = getCompressionStats();

  compressionPanel.classList.remove('hidden');
  compressionPanel.innerHTML = `
    <div class="card-title"><span class="icon">🗜️</span> Model Compression Pipeline</div>

    <!-- Compression Pipeline Visual -->
    <div class="compression-pipeline">
      ${stats.pipeline.map((step, i) => `
        <div class="pipeline-step ${i === stats.pipeline.length - 1 ? 'final' : ''}">
          <div class="pipeline-step-name">${step.step}</div>
          <div class="pipeline-step-details">
            <span class="pipeline-chip">${step.size}</span>
            <span class="pipeline-chip">${step.params}</span>
            <span class="pipeline-chip">${step.precision}</span>
            ${step.savings ? `<span class="pipeline-chip savings">${step.savings}</span>` : ''}
          </div>
        </div>
        ${i < stats.pipeline.length - 1 ? '<div class="pipeline-arrow">↓</div>' : ''}
      `).join('')}
      <div class="pipeline-final">
        Total Reduction: <strong>${stats.finalReduction} smaller</strong>
      </div>
    </div>

    <hr class="section-divider">

    <!-- Quantization Details -->
    <div class="compression-section">
      <div class="compression-title">⚡ Quantization — ${stats.quantization.technique}</div>
      <p class="compression-desc">${stats.quantization.description}</p>
      <div class="bit-comparison">
        ${stats.quantization.bitComparison.map(b => `
          <div class="bit-row ${b.precision === 'INT8' ? 'highlighted' : ''}">
            <span class="bit-precision">${b.precision}</span>
            <span class="bit-detail">${b.bits}-bit → ${b.storage}/weight</span>
            <span class="bit-example">${b.exampleWeight}</span>
          </div>
        `).join('')}
      </div>
      <div class="compression-stat">${stats.quantization.sizeReduction} • Accuracy retained: ${stats.quantization.accuracyRetained}</div>
    </div>

    <hr class="section-divider">

    <!-- Pruning / Distillation Details -->
    <div class="compression-section">
      <div class="compression-title">✂️ Pruning — ${stats.pruning.technique}</div>
      <p class="compression-desc">${stats.pruning.description}</p>
      <div class="pruning-visual">
        <div class="layer-viz">
          <div class="layer-label">BERT (original)</div>
          <div class="layer-blocks">
            ${Array.from({ length: stats.pruning.originalLayers }, (_, i) => `
              <div class="layer-block ${i >= stats.pruning.remainingLayers ? 'pruned' : 'kept'}">
                L${i + 1}
              </div>
            `).join('')}
          </div>
        </div>
        <div class="layer-viz">
          <div class="layer-label">DistilBERT (pruned)</div>
          <div class="layer-blocks">
            ${Array.from({ length: stats.pruning.remainingLayers }, (_, i) => `
              <div class="layer-block kept">L${i + 1}</div>
            `).join('')}
          </div>
        </div>
      </div>
      <div class="compression-stat">
        ${stats.distillation.layerReduction}<br>
        ${stats.distillation.paramReduction}<br>
        Attention heads: ${stats.pruning.attentionHeads.reduction}
      </div>
    </div>
  `;
}
