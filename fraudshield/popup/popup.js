let currentTabId = null;
let pollTimer = null;

const SETTINGS_KEYS = {
  strictBlocking: 'strict_blocking',
  autoScanForms: 'auto_scan_forms',
  warningInputProtection: 'warning_input_protection',
};

function qs(id) {
  return document.getElementById(id);
}

function getTabId() {
  return new Promise((resolve) => {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      resolve(tabs?.[0]?.id || null);
    });
  });
}

function sendToBackground(message) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(message, (resp) => {
      if (chrome.runtime.lastError) {
        resolve(null);
        return;
      }
      resolve(resp);
    });
  });
}

function setToggle(el, checked) {
  const v = Boolean(checked);
  el.dataset.checked = v ? 'true' : 'false';
  el.setAttribute('aria-checked', v ? 'true' : 'false');
}

function getToggle(el) {
  return el?.dataset?.checked === 'true';
}

function setStatus(kind, text) {
  const dot = qs('statusDot');
  const label = qs('statusText');
  const verified = qs('verifiedBadge');

  dot.classList.remove('safe', 'warning', 'danger', 'scanning');
  if (kind) dot.classList.add(kind);
  if (label) label.textContent = text || '';

  if (verified) {
    if (kind === 'safe') verified.style.display = 'inline-flex';
    else verified.style.display = 'none';
  }
}

function setScanButtonState(state) {
  const btn = qs('analyzeBtn');
  const label = qs('analyzeBtnLabel');
  if (!btn || !label) return;

  if (state === 'scanning') {
    btn.classList.add('is-scanning');
    btn.disabled = true;
    label.textContent = 'Scanning…';
    return;
  }

  if (state === 'done') {
    btn.classList.remove('is-scanning');
    btn.disabled = false;
    label.textContent = 'Scan Page';
    return;
  }
}

function normalizeRiskLevel(state) {
  const rl = String(state?.riskLevel || '').toLowerCase();
  if (rl === 'danger') return 'danger';
  if (rl === 'warning') return 'warning';

  const flags = Array.isArray(state?.flags) ? state.flags : [];
  if (flags.some((f) => String(f?.severity || '').toLowerCase() === 'danger')) return 'danger';
  if (flags.some((f) => String(f?.severity || '').toLowerCase() === 'warning')) return 'warning';
  return 'safe';
}

function renderFlags(flags) {
  const list = qs('flagsList');
  if (!list) return;

  list.innerHTML = '';

  const all = Array.isArray(flags) ? flags : [];
  if (all.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'activity-info';
    empty.style.fontSize = '13px';
    empty.style.color = 'rgba(255,255,255,0.75)';
    empty.textContent = 'No risk signals detected.';
    list.appendChild(empty);
    return;
  }

  all.slice(0, 6).forEach((f) => {
    const card = document.createElement('div');
    card.className = 'flag-card';
    card.style.marginBottom = '10px';

    const title = document.createElement('div');
    title.style.fontWeight = '600';
    title.style.marginBottom = '6px';
    title.textContent = f.title || 'Security Flag';

    const desc = document.createElement('div');
    desc.style.color = 'rgba(255,255,255,0.75)';
    desc.style.fontSize = '12px';
    desc.style.lineHeight = '1.35';
    desc.textContent = f.description || '';

    card.appendChild(title);
    card.appendChild(desc);
    list.appendChild(card);
  });
}

function updateMobileSection(mobileAlert) {
  const label = qs('mobileStatusLabel');
  const indicator = qs('mobileIndicator');
  if (!label || !indicator) return;

  if (mobileAlert?.active) {
    label.textContent = 'Mobile alert active';
    indicator.style.background = 'var(--crimson)';
    indicator.style.boxShadow = '0 0 10px var(--crimson)';
  } else {
    label.textContent = 'Connected';
    indicator.style.background = 'var(--emerald)';
    indicator.style.boxShadow = '0 0 10px var(--emerald)';
  }
}

function renderState(state) {
  const flags = Array.isArray(state?.flags) ? state.flags : [];
  const riskKind = normalizeRiskLevel(state);

  if (String(state?.status || '').toUpperCase() === 'SCANNING') {
    setStatus('scanning', 'Checking page…');
    setScanButtonState('scanning');
  } else {
    if (riskKind === 'safe') setStatus('safe', 'Site Secure');
    if (riskKind === 'warning') setStatus('warning', 'Medium Risk');
    if (riskKind === 'danger') setStatus('danger', 'High Risk');
    setScanButtonState('done');
  }

  updateMobileSection(state?.mobileAlert);
  renderFlags(flags);

  const info = qs('activityInfo');
  if (info && state?.lastAnalyzed) {
    const diff = Math.round((Date.now() - state.lastAnalyzed) / 1000);
    info.textContent = `Verification completed ${diff < 60 ? diff + 's ago' : Math.round(diff / 60) + 'm ago'}`;
  }
}

async function refreshState() {
  if (!currentTabId) return;
  const state = await sendToBackground({ type: 'GET_TAB_STATE', tabId: currentTabId });
  if (state) renderState(state);
}

async function triggerScan() {
  if (!currentTabId) return;
  setStatus('scanning', 'Checking page…');
  setScanButtonState('scanning');

  await sendToBackground({ type: 'REQUEST_ANALYSIS', tabId: currentTabId });

  // Poll quickly for a short window to update UI once analysis lands.
  const start = Date.now();
  const maxMs = 12000;
  const interval = 600;

  if (pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(async () => {
    await refreshState();
    if (Date.now() - start > maxMs) {
      clearInterval(pollTimer);
      pollTimer = null;
      setScanButtonState('done');
    }
  }, interval);
}

function openSettings() {
  const panel = qs('settingsPanel');
  const main = qs('app');
  if (!panel || !main) return;
  document.body.classList.add('settings-open');
  panel.style.display = 'block';
}

function closeSettings() {
  const panel = qs('settingsPanel');
  if (!panel) return;
  panel.style.display = 'none';
  document.body.classList.remove('settings-open');
}

function bindToggle(el) {
  const flip = () => setToggle(el, !getToggle(el));
  el.addEventListener('click', flip);
  el.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      flip();
    }
  });
}

async function loadSettings() {
  const keys = Object.values(SETTINGS_KEYS);
  const data = await new Promise((resolve) => chrome.storage.local.get(keys, resolve));

  const strict = qs('toggleStrictBlocking');
  const auto = qs('toggleAutoScan');
  const warnInput = qs('toggleWarningInput');

  if (strict) setToggle(strict, Boolean(data[SETTINGS_KEYS.strictBlocking]));
  if (auto) setToggle(auto, data[SETTINGS_KEYS.autoScanForms] !== false);
  if (warnInput) setToggle(warnInput, data[SETTINGS_KEYS.warningInputProtection] !== false);
}

async function saveSettings() {
  const strict = qs('toggleStrictBlocking');
  const auto = qs('toggleAutoScan');
  const warnInput = qs('toggleWarningInput');
  const saveStatus = qs('saveStatus');

  const settings = {
    [SETTINGS_KEYS.strictBlocking]: getToggle(strict),
    [SETTINGS_KEYS.autoScanForms]: getToggle(auto),
    [SETTINGS_KEYS.warningInputProtection]: getToggle(warnInput),
  };

  const resp = await sendToBackground({ type: 'SAVE_SETTINGS', settings });
  if (saveStatus) {
    saveStatus.textContent = resp?.success ? 'Saved.' : 'Save failed.';
  }
}

function initUI() {
  const settingsBtn = qs('settingsBtn');
  const backBtn = qs('backBtn');
  const analyzeBtn = qs('analyzeBtn');
  const saveBtn = qs('saveSettingsBtn');
  const connectPhoneBtn = qs('connectPhoneBtn');

  if (settingsBtn) settingsBtn.addEventListener('click', () => openSettings());
  if (backBtn) backBtn.addEventListener('click', () => closeSettings());
  if (analyzeBtn) analyzeBtn.addEventListener('click', () => triggerScan());
  if (saveBtn) saveBtn.addEventListener('click', () => saveSettings());

  const strict = qs('toggleStrictBlocking');
  const auto = qs('toggleAutoScan');
  const warnInput = qs('toggleWarningInput');
  if (strict) bindToggle(strict);
  if (auto) bindToggle(auto);
  if (warnInput) bindToggle(warnInput);

  if (connectPhoneBtn) {
    connectPhoneBtn.addEventListener('click', () => {
      try {
        chrome.tabs.create({
          url: 'https://support.microsoft.com/en-us/topic/phone-link-requirements-and-setup-cd2a1ee7-75a7-66a6-9d4e-bf22e735f9e3',
        });
      } catch {
        try {
          chrome.tabs.create({
            url: 'https://www.microsoft.com/en-us/windows/sync-across-your-devices?r=1',
          });
        } catch {
          // ignore
        }
      }
    });
  }
}

async function init() {
  initUI();
  await loadSettings();

  currentTabId = await getTabId();
  await refreshState();

  // Light refresh to keep status time updated.
  setInterval(() => refreshState(), 2500);
}

document.addEventListener('DOMContentLoaded', init);