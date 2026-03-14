// FraudShield — Popup Script

const FLAG_META = {
  mobile_alert: {
    icon: '📱',
    inactiveTitle: 'Mobile Alert',
    inactiveDesc: 'No alert from your paired mobile device.',
  },
  content_mismatch: {
    icon: '⚠️',
    inactiveTitle: 'Input Analysis',
    inactiveDesc: 'Checking what data this page collects.',
  },
  fake_site: {
    icon: '🎭',
    inactiveTitle: 'Site Authenticity',
    inactiveDesc: 'Checking for spoofed or fake website patterns.',
  },
};

let currentTabId = null;

// ─── Init ─────────────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  currentTabId = tab?.id;

  loadSettings();
  loadTabState();
  setupListeners();
});

// ─── Load tab state from background ──────────────────────────────────────────
async function loadTabState() {
  setStatus('scanning', 'Checking page status…');

  chrome.runtime.sendMessage(
    { type: 'GET_TAB_STATE', tabId: currentTabId },
    (response) => {
      if (chrome.runtime.lastError || !response) {
        setStatus('safe', 'Ready');
        renderFlags([]);
        return;
      }
      renderState(response);
    }
  );
}

function renderState(state) {
  const { flags = [], mobileAlert, status, lastAnalyzed } = state;

  // Merge mobile alert into flags if active
  const allFlags = [...flags];
  if (mobileAlert?.active && !allFlags.find((f) => f.type === 'mobile_alert')) {
    allFlags.unshift({
      type: 'mobile_alert',
      severity: 'danger',
      title: 'Mobile Alert Active',
      description: mobileAlert.message || 'Your phone flagged this session as suspicious.',
    });
  }

  // Mobile section
  updateMobileSection(mobileAlert);

  // Status bar
  if (status === 'NO_API_KEY') {
    setStatus('scanning', 'API key needed — open Settings ⚙');
  } else if (allFlags.length === 0) {
    if (status === 'ANALYZED') {
      setStatus('safe', 'Scanned — no threats found');
    } else if (status === 'loading') {
      setStatus('scanning', 'Page loading…');
    } else {
      // idle / never scanned — no sensitive inputs were detected
      setStatus('idle', 'No sensitive inputs detected — not scanned');
    }
  } else {
    const hasDanger = allFlags.some((f) => f.severity === 'danger');
    setStatus(hasDanger ? 'danger' : 'warning',
      `${allFlags.length} issue${allFlags.length !== 1 ? 's' : ''} detected`);
  }

  renderFlags(allFlags);

  // Activity
  const actEl = document.getElementById('activityInfo');
  if (lastAnalyzed) {
    const diff = Math.round((Date.now() - lastAnalyzed) / 1000);
    actEl.textContent = `Last scan: ${diff < 60 ? diff + 's ago' : Math.round(diff / 60) + 'm ago'} · ${allFlags.length} flag(s)`;
  } else if (status === 'NO_API_KEY') {
    actEl.textContent = 'Add a Groq API key in Settings to enable scanning.';
  } else {
    actEl.textContent = 'Not scanned — no sensitive inputs found on this page. Use "Scan This Page" to force a check.';
  }
}

// ─── Render Flags ─────────────────────────────────────────────────────────────
function renderFlags(activeFlags) {
  const list = document.getElementById('flagsList');
  list.innerHTML = '';

  const flagTypes = ['mobile_alert', 'content_mismatch', 'fake_site'];

  flagTypes.forEach((type) => {
    const activeFlag = activeFlags.find((f) => f.type === type);
    const meta = FLAG_META[type];

    const card = document.createElement('div');
    card.className = `flag-card ${activeFlag ? activeFlag.severity : 'inactive'}`;

    const badge = activeFlag
      ? `<span class="flag-badge ${activeFlag.severity}">${activeFlag.severity.toUpperCase()}</span>`
      : `<span class="flag-badge inactive">CLEAR</span>`;

    const desc = activeFlag?.description || meta.inactiveDesc;
    const detail = activeFlag?.details ? `<div class="flag-detail">${escapeHtml(activeFlag.details)}</div>` : '';

    card.innerHTML = `
      <div class="flag-top">
        <span class="flag-icon">${meta.icon}</span>
        <span class="flag-name">${activeFlag?.title || meta.inactiveTitle}</span>
        ${badge}
      </div>
      <div class="flag-desc">${escapeHtml(desc)}</div>
      ${detail}
    `;

    list.appendChild(card);
  });

  // If no active flags, show a clean all-clear
  if (activeFlags.length === 0) {
    const placeholder = document.createElement('div');
    placeholder.className = 'no-flags';
    placeholder.innerHTML = `
      <div class="no-flags-icon">✓</div>
      <div class="no-flags-text">No threats detected on this page</div>
    `;
    // Insert before the flag cards as a summary
  }
}

// ─── Mobile Section ───────────────────────────────────────────────────────────
function updateMobileSection(mobileAlert) {
  const indicator = document.getElementById('mobileIndicator');
  const label = document.getElementById('mobileStatusLabel');
  const sub = document.getElementById('mobileStatusSub');

  chrome.storage.local.get(['pair_code', 'mobile_relay_url'], (storage) => {
    const pairCode = storage.pair_code;
    const relayUrl = storage.mobile_relay_url;

    document.getElementById('pairCodeDisplay').textContent = pairCode || '——';

    if (!pairCode || !relayUrl) {
      indicator.className = 'mobile-indicator';
      label.textContent = 'Not configured';
      sub.textContent = 'Set up mobile relay in Settings';
    } else if (mobileAlert?.active) {
      indicator.className = 'mobile-indicator alert';
      label.textContent = '⚠ Alert Active';
      label.style.color = '#f07070';
      sub.textContent = mobileAlert.message || 'Suspicious activity flagged from phone';
    } else {
      indicator.className = 'mobile-indicator connected';
      label.textContent = 'Paired & Monitoring';
      label.style.color = '';
      sub.textContent = `Polling ${relayUrl.replace(/https?:\/\//, '')}`;
    }
  });
}

// ─── Status Bar ───────────────────────────────────────────────────────────────
function setStatus(type, text) {
  const dot = document.getElementById('statusDot');
  const statusText = document.getElementById('statusText');
  dot.className = `status-dot ${type}`;
  statusText.textContent = text;
}

// ─── Event Listeners ──────────────────────────────────────────────────────────
function setupListeners() {
  // Analyze button
  document.getElementById('analyzeBtn').addEventListener('click', () => {
    const btn = document.getElementById('analyzeBtn');
    btn.disabled = true;
    btn.innerHTML = '<span class="analyze-icon">⏳</span> Scanning…';
    setStatus('scanning', 'Scanning page…');

    chrome.runtime.sendMessage(
      { type: 'REQUEST_ANALYSIS', tabId: currentTabId },
      () => {
        // Poll for result after a short delay
        setTimeout(() => {
          loadTabState();
          btn.disabled = false;
          btn.innerHTML = '<span class="analyze-icon">🔍</span> Scan This Page';
        }, 6000);
      }
    );
  });

  // Settings button
  document.getElementById('settingsBtn').addEventListener('click', () => {
    document.getElementById('settingsPanel').style.display = 'flex';
    document.getElementById('settingsPanel').style.flexDirection = 'column';
  });

  // Back button
  document.getElementById('backBtn').addEventListener('click', () => {
    document.getElementById('settingsPanel').style.display = 'none';
  });

  // Configure mobile button (opens settings to relay section)
  document.getElementById('configureMobileBtn').addEventListener('click', () => {
    document.getElementById('settingsPanel').style.display = 'flex';
    document.getElementById('settingsPanel').style.flexDirection = 'column';
    document.getElementById('relayUrlInput').focus();
  });

  // Copy pair code
  document.getElementById('copyCodeBtn').addEventListener('click', () => {
    const code = document.getElementById('pairCodeDisplay').textContent;
    navigator.clipboard.writeText(code).then(() => {
      document.getElementById('copyCodeBtn').textContent = 'Copied!';
      setTimeout(() => (document.getElementById('copyCodeBtn').textContent = 'Copy'), 2000);
    });
  });

  // Generate pair code
  document.getElementById('genCodeBtn').addEventListener('click', () => {
    const code = 'FS-' + Math.random().toString(36).substring(2, 6).toUpperCase();
    document.getElementById('pairCodeInput').value = code;
  });

  // Save settings
  document.getElementById('saveSettingsBtn').addEventListener('click', saveSettings);
}

// ─── Settings ──────────────────────────────────────────────────────────────────
function loadSettings() {
  chrome.storage.local.get(['groq_api_key', 'mobile_relay_url', 'pair_code'], (storage) => {
    if (storage.groq_api_key) {
      document.getElementById('apiKeyInput').value = storage.groq_api_key;
    }
    if (storage.mobile_relay_url) {
      document.getElementById('relayUrlInput').value = storage.mobile_relay_url;
    }
    if (storage.pair_code) {
      document.getElementById('pairCodeInput').value = storage.pair_code;
      document.getElementById('pairCodeDisplay').textContent = storage.pair_code;
    }
  });
}

function saveSettings() {
  const apiKey = document.getElementById('apiKeyInput').value.trim();
  const relayUrl = document.getElementById('relayUrlInput').value.trim().replace(/\/$/, '');
  const pairCode = document.getElementById('pairCodeInput').value.trim();

  const settings = {};
  if (apiKey) settings.groq_api_key = apiKey;
  if (relayUrl) settings.mobile_relay_url = relayUrl;
  if (pairCode) settings.pair_code = pairCode;

  chrome.runtime.sendMessage({ type: 'SAVE_SETTINGS', settings }, () => {
    const status = document.getElementById('saveStatus');
    status.textContent = '✓ Settings saved';
    status.style.color = '#60c8a0';
    if (pairCode) {
      document.getElementById('pairCodeDisplay').textContent = pairCode;
    }
    setTimeout(() => (status.textContent = ''), 2500);
  });
}

// ─── Utils ─────────────────────────────────────────────────────────────────────
function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}
