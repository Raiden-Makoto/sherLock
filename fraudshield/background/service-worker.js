// FraudShield — Background Service Worker
// Handles: mobile alert polling, AI analysis orchestration, layered scoring, and flag state management

import { analyzeURL, analyzePageWithAI, detectFakeSite } from './ai-analyzer.js';

// ─── Constants ────────────────────────────────────────────────────────────────
const MOBILE_RELAY_URL_KEY = 'mobile_relay_url';
const PAIR_CODE_KEY = 'pair_code';

// Layered scoring config
const SCORE = {
  URL_WARNING: 22,
  URL_DANGER: 42,
  CONTENT_WARNING: 20,
  CONTENT_DANGER: 35,
  FAKE_WARNING: 25,
  FAKE_DANGER: 45,
  MOBILE_ALERT: 60,
  PAYMENT_CONTEXT: 8,
  AUTH_CONTEXT: 8,
  CREDENTIAL_FORM: 12,
  CARD_FORM: 14,
  USERNAME_ONLY_FORM: 4,
  CARD_LIKE_FORM: 6,
  PAYMENT_IFRAME: 8,
  AUTH_IFRAME: 8,
  SENSITIVE_FIELD_BONUS_CAP: 12,
};

const THRESHOLD = {
  WARNING: 30,
  DANGER: 65,
  BLOCK: 85,
};

// Major financial institutions that are generally safe when collecting credentials
// or card details on their own domains. We down-weight risk on these to avoid false positives.
const SAFE_FINANCIAL_DOMAINS = [
  'chase.com',
  'bankofamerica.com',
  'wellsfargo.com',
  'td.com',
  'tdbank.com',
  'scotiabank.com',
  'rbc.com',
  'bmo.com',
  'cibc.com',
  'capitalone.com',
  'americanexpress.com',
  'citibank.com',
  'hsbc.com',
];

function isTrustedFinancialDomain(hostname) {
  const host = (hostname || '').toLowerCase();
  return SAFE_FINANCIAL_DOMAINS.some((root) => host === root || host.endsWith(`.${root}`));
}

// Flag types
export const FLAG = {
  MOBILE_ALERT: 'mobile_alert',
  URL_RISK: 'url_risk',
  CONTENT_MISMATCH: 'content_mismatch',
  FAKE_SITE: 'fake_site',
  LAYERED_RISK: 'layered_risk',
};

// Flag severity
export const SEVERITY = {
  SAFE: 'safe',
  WARNING: 'warning',
  DANGER: 'danger',
};

// ─── State ────────────────────────────────────────────────────────────────────
let tabFlags = {}; // { [tabId]: { flags: [], lastAnalyzed: timestamp, url: '', riskScore, riskLevel, riskBreakdown } }
let mobileAlertActive = false;
let mobileAlertMessage = '';

// ─── Alarm-based polling ──────────────────────────────────────────────────────
chrome.alarms.create('pollMobile', { periodInMinutes: 0.083 }); // ~5 seconds

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === 'pollMobile') {
    await pollMobileRelay();
  }
});

// ─── Mobile Relay Polling ─────────────────────────────────────────────────────
async function pollMobileRelay() {
  try {
    const storage = await chrome.storage.local.get([MOBILE_RELAY_URL_KEY, PAIR_CODE_KEY]);
    const relayUrl = storage[MOBILE_RELAY_URL_KEY];
    const pairCode = storage[PAIR_CODE_KEY];

    if (!relayUrl || !pairCode) return;

    const timeoutMs = 4000;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

    const response = await fetch(`${relayUrl}/poll?code=${pairCode}`, {
      method: 'GET',
      headers: { 'Content-Type': 'application/json' },
      signal: controller.signal,
    });

    clearTimeout(timeoutId);

    if (!response.ok) return;

    const data = await response.json();

    if (data.alert && data.alert.active) {
      const wasInactive = !mobileAlertActive;
      mobileAlertActive = true;
      mobileAlertMessage = data.alert.message || 'Mobile device flagged this session as suspicious.';

      if (wasInactive) {
        broadcastMobileAlert(mobileAlertMessage);
        updateAllTabBadges();
        chrome.notifications.create('mobile_alert_' + Date.now(), {
          type: 'basic',
          iconUrl: '../icons/icon48.png',
          title: '⚠️ FraudShield Mobile Alert',
          message: mobileAlertMessage,
          priority: 2,
        });
      }

      blockTabsWithDangerFlags();
    } else if (mobileAlertActive) {
      mobileAlertActive = false;
      mobileAlertMessage = '';
      updateAllTabBadges();
      broadcastMobileAlertClear();
      clearAllTabBlocks();
    }

    await chrome.storage.local.set({
      mobile_alert_active: mobileAlertActive,
      mobile_alert_message: mobileAlertMessage,
      mobile_last_poll: Date.now(),
    });
  } catch (err) {
    console.debug('[FraudShield] Mobile relay poll failed:', err.message);
  }
}

function broadcastMobileAlert(message) {
  chrome.tabs.query({}, (tabs) => {
    tabs.forEach((tab) => {
      chrome.tabs.sendMessage(tab.id, {
        type: 'MOBILE_ALERT',
        active: true,
        message,
      }).catch(() => {});
    });
  });
}

function broadcastMobileAlertClear() {
  chrome.tabs.query({}, (tabs) => {
    tabs.forEach((tab) => {
      chrome.tabs.sendMessage(tab.id, {
        type: 'MOBILE_ALERT',
        active: false,
      }).catch(() => {});
    });
  });
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const tabId = sender.tab?.id;

  if (message.type === 'ANALYZE_PAGE') {
    handlePageAnalysis(tabId, message.payload, sender.tab?.url)
      .then((result) => sendResponse({ success: true, result }))
      .catch((err) => sendResponse({ success: false, error: err.message }));
    return true;
  }

  if (message.type === 'GET_TAB_STATE') {
    const state = buildTabState(message.tabId || tabId);
    sendResponse(state);
    return true;
  }

  if (message.type === 'GET_MOBILE_STATE') {
    sendResponse({
      active: mobileAlertActive,
      message: mobileAlertMessage,
    });
    return true;
  }

  if (message.type === 'CLEAR_MOBILE_ALERT') {
    mobileAlertActive = false;
    mobileAlertMessage = '';
    chrome.storage.local.set({ mobile_alert_active: false, mobile_alert_message: '' });
    updateAllTabBadges();
    clearAllTabBlocks();
    sendResponse({ success: true });
    return true;
  }

  if (message.type === 'SAVE_SETTINGS') {
    chrome.storage.local.set(message.settings, () => {
      sendResponse({ success: true });
    });
    return true;
  }

  if (message.type === 'REQUEST_ANALYSIS') {
    chrome.tabs.get(message.tabId, (tab) => {
      chrome.tabs.sendMessage(tab.id, { type: 'TRIGGER_ANALYSIS' }).catch(() => {});
    });
    sendResponse({ success: true });
    return true;
  }
});

// ─── Page Analysis Pipeline ───────────────────────────────────────────────────
async function handlePageAnalysis(tabId, payload, tabUrl) {
  if (!tabId) return;

  const { html = '', url = '', forms = [], inputSummary = {}, domain = '' } = payload || {};
  const flags = [];
  const riskBreakdown = [];

  try {
    console.log('[FraudShield][bg] Received analysis payload', {
      url,
      domain,
      summary: {
        totalFields: inputSummary.totalFields,
        sensitiveCount: inputSummary.sensitiveCount,
        sensitiveTypes: inputSummary.sensitiveTypes,
      },
    });
  } catch (e) {
    // logging only
  }

  // Pass 1: cheap URL-only analysis before HTML-based checks.
  try {
    const urlObj = new URL(url);
    const urlResult = await analyzeURL({
      url,
      hostname: urlObj.hostname,
      pathname: urlObj.pathname,
    });

    if (urlResult?.flagged) {
      flags.push({
        type: FLAG.URL_RISK,
        severity: normalizeSeverity(urlResult.severity),
        title: urlResult.title || 'Suspicious URL',
        description: urlResult.description || 'The URL shows phishing or spoofing patterns.',
        details: urlResult.details,
        timestamp: Date.now(),
      });
    }
  } catch (err) {
    console.error('[FraudShield] URL analysis error:', err);
  }

  // Heuristic: third-party form host (e.g. Google Forms) asking directly for
  // clearly sensitive data in the visible text (credit cards, passwords, bank info, etc.).
  // This does not rely on input attributes and helps when fields are generic text boxes.
  try {
    const host = (domain || '').toLowerCase();
    const isThirdPartyFormHost =
      /(^|\.)docs\.google\.com$/.test(host) ||
      /(^|\.)forms\.gle$/.test(host);

    if (isThirdPartyFormHost) {
      const snippet = (html || '').slice(0, 12000).toLowerCase();
      const sensitiveTextPattern = /(credit\s*card|card\s*number|cvv|cvc|security\s*code|expiry\s*date|expiration\s*date|bank\s*account|routing\s*number|sort\s*code|iban|swift|ssn|social\s*security|tax\s*id|password|passcode|otp|one[-\s]?time\s*code)/i;
      if (sensitiveTextPattern.test(snippet)) {
        flags.push({
          type: FLAG.CONTENT_MISMATCH,
          severity: SEVERITY.DANGER,
          title: 'Sensitive data requested via generic form',
          description: 'This third-party form (e.g., Google Forms) is asking for passwords or financial details, which is a common scam pattern.',
          details: 'Generic form hosts like Google Forms should not collect card numbers, bank logins, or passwords for other services.',
          timestamp: Date.now(),
        });
      }
    }
  } catch (err) {
    console.debug('[FraudShield] Third-party form heuristic failed:', err && err.message ? err.message : err);
  }

  if (forms.length > 0 && inputSummary) {
    try {
      const contentResult = await analyzePageWithAI({
        html: html.slice(0, 8000),
        url,
        domain,
        inputSummary,
        forms,
      });

      try {
        console.log('[FraudShield][bg] LLM content analysis result', {
          url,
          domain,
          result: contentResult,
        });
      } catch (e) {
        // logging only
      }

      if (contentResult?.flagged) {
        flags.push({
          type: FLAG.CONTENT_MISMATCH,
          severity: normalizeSeverity(contentResult.severity),
          title: contentResult.title || 'Sensitive data mismatch',
          description: contentResult.description || 'This page is collecting sensitive data in a suspicious context.',
          details: contentResult.details || contentResult.legitimacyAssessment,
          timestamp: Date.now(),
        });
      }
    } catch (err) {
      console.error('[FraudShield] Content analysis error:', err);
    }
  }

  try {
    const fakeResult = await detectFakeSite({ url, domain, html: html.slice(0, 6000) });
    if (fakeResult?.flagged) {
      flags.push({
        type: FLAG.FAKE_SITE,
        severity: normalizeSeverity(fakeResult.severity),
        title: fakeResult.title || 'Possible fake site',
        description: fakeResult.description || 'This site may be impersonating a trusted brand.',
        details: fakeResult.details,
        timestamp: Date.now(),
      });
    }
  } catch (err) {
    console.error('[FraudShield] Fake site detection error:', err);
  }

  if (mobileAlertActive) {
    flags.push({
      type: FLAG.MOBILE_ALERT,
      severity: SEVERITY.DANGER,
      title: 'Mobile Alert Active',
      description: mobileAlertMessage || 'Your mobile device has flagged this session.',
      details: 'A linked mobile device reported suspicious activity for this session.',
      timestamp: Date.now(),
    });
  }

  // Soften AI/heuristic flags on known, trusted banking domains to avoid false positives.
  try {
    const host = (domain || '').toLowerCase();
    if (isTrustedFinancialDomain(host)) {
      for (const flag of flags) {
        if (flag.type === FLAG.URL_RISK || flag.type === FLAG.FAKE_SITE || flag.type === FLAG.CONTENT_MISMATCH) {
          // Downgrade any "danger" severity to "warning" on trusted bank domains
          // unless there is a mobile alert corroborating the risk.
          if (flag.severity === SEVERITY.DANGER && !mobileAlertActive) {
            flag.severity = SEVERITY.WARNING;
          }
        }
      }
    }
  } catch {
    // Ignore trust adjustments if hostname parsing fails.
  }

  const layered = computeLayeredRisk({ flags, inputSummary, forms, url, domain });
  riskBreakdown.push(...layered.breakdown);

  if (layered.score >= THRESHOLD.WARNING) {
    flags.push({
      type: FLAG.LAYERED_RISK,
      severity: layered.level,
      title: layered.level === SEVERITY.DANGER ? 'High fraud risk score' : 'Elevated fraud risk score',
      description: `Layered scoring rated this page ${layered.level} risk (${layered.score}/100).`,
      details: formatBreakdownForHumans(layered.breakdown),
      score: layered.score,
      timestamp: Date.now(),
    });
  }

  setTabFlags(tabId, flags, tabUrl, 'ANALYZED', layered.score, layered.level, riskBreakdown, inputSummary, forms);
  updateTabBadge(tabId, flags, layered.score, layered.level);

  const shouldBlock = layered.shouldBlock || Boolean(getPrimaryDangerFlag(flags));
  if (shouldBlock) {
    const primaryFlag = getPrimaryBlockFlag(flags, layered);
    const blockPayload = buildBlockPayload(flags, primaryFlag, layered);
    blockTab(tabId, blockPayload);
    return {
      flags,
      status: 'analyzed',
      blocked: true,
      riskScore: layered.score,
      riskLevel: layered.level,
      riskBreakdown,
      ...blockPayload,
    };
  }

  clearBlockOnTab(tabId);
  return {
    flags,
    status: 'analyzed',
    blocked: false,
    riskScore: layered.score,
    riskLevel: layered.level,
    riskBreakdown,
  };
}

function computeLayeredRisk({ flags, inputSummary = {}, forms = [], url, domain }) {
  const breakdown = [];
  let score = 0;

  const add = (points, label, reason) => {
    if (!points) return;
    score += points;
    breakdown.push({ points, label, reason });
  };

  for (const flag of flags) {
    if (flag.type === FLAG.URL_RISK) {
      add(flag.severity === SEVERITY.DANGER ? SCORE.URL_DANGER : SCORE.URL_WARNING, 'URL analysis', flag.title || flag.description);
    }
    if (flag.type === FLAG.CONTENT_MISMATCH) {
      add(flag.severity === SEVERITY.DANGER ? SCORE.CONTENT_DANGER : SCORE.CONTENT_WARNING, 'Content mismatch', flag.title || flag.description);
    }
    if (flag.type === FLAG.FAKE_SITE) {
      add(flag.severity === SEVERITY.DANGER ? SCORE.FAKE_DANGER : SCORE.FAKE_WARNING, 'Brand impersonation', flag.title || flag.description);
    }
    if (flag.type === FLAG.MOBILE_ALERT) {
      add(SCORE.MOBILE_ALERT, 'Mobile corroboration', flag.description);
    }
  }

  if (inputSummary.hasCredentialForm) add(SCORE.CREDENTIAL_FORM, 'Credential form present', 'Page contains username/email plus password collection.');
  if (inputSummary.hasCardForm) add(SCORE.CARD_FORM, 'Card form present', 'Browser autocomplete signals payment card entry.');
  if (inputSummary.hasUsernameOnlyForm) add(SCORE.USERNAME_ONLY_FORM, 'Identifier collection', 'Page asks for account identifiers without a full login flow.');
  if (inputSummary.hasCardLikeForm) add(SCORE.CARD_LIKE_FORM, 'Card-like fields', 'Field labels look like card/payment data collection.');
  if (inputSummary.hasPaymentIframe) add(SCORE.PAYMENT_IFRAME, 'Payment iframe', 'Embedded payment-looking iframe detected.');
  if (inputSummary.hasAuthIframe) add(SCORE.AUTH_IFRAME, 'Auth iframe', 'Embedded auth/login-looking iframe detected.');

  const sensitiveCount = Number(inputSummary.sensitiveCount || 0);
  if (sensitiveCount > 0) {
    add(Math.min(SCORE.SENSITIVE_FIELD_BONUS_CAP, sensitiveCount * 2), 'Sensitive fields volume', `${sensitiveCount} sensitive field(s) detected.`);
  }

  const urlText = `${url || ''} ${domain || ''}`;
  if (/checkout|payment|billing|pay/i.test(urlText)) add(SCORE.PAYMENT_CONTEXT, 'Payment context', 'URL/path suggests a payment or billing flow.');
  if (/login|signin|verify|account|auth/i.test(urlText)) add(SCORE.AUTH_CONTEXT, 'Authentication context', 'URL/path suggests login or account verification.');
  if ((forms || []).length >= 3) add(4, 'Multiple forms', 'Multiple forms on the page increase complexity/risk.');

  // Extra risk for third-party form hosts (e.g. Google Forms) collecting sensitive data.
  // These are often used in scams to collect credentials or banking details via generic survey/collection tools.
  const host = (domain || '').toLowerCase();
  const isThirdPartyFormHost =
    /(^|\.)docs\.google\.com$/.test(host) ||
    /(^|\.)forms\.gle$/.test(host);

  if (isThirdPartyFormHost && sensitiveCount > 0) {
    add(
      12,
      'Third-party form collecting sensitive data',
      'A generic form host (e.g., Google Forms) is asking for sensitive information, which is often used in scam campaigns.'
    );
  }

  // Extra risk for non-trusted domains that are collecting credentials or card details.
  const isTrustedBankDomain = isTrustedFinancialDomain(host);
  if (!isTrustedBankDomain && (inputSummary.hasCredentialForm || inputSummary.hasCardForm || inputSummary.hasCardLikeForm)) {
    add(
      10,
      'Sensitive form on untrusted domain',
      'This site is collecting login or payment details on a domain that is not a known financial institution.'
    );
  }

  // Reduce false positives on major, well-known banking domains when there are no
  // explicit URL/fake-site/mobile-alert flags (only structural/sensitivity signals).
  const hasExplicitHighRiskFlag = (flags || []).some((flag) =>
    flag.type === FLAG.URL_RISK ||
    flag.type === FLAG.FAKE_SITE ||
    flag.type === FLAG.MOBILE_ALERT
  );

  if (isTrustedBankDomain && !hasExplicitHighRiskFlag) {
    // Down-weight the score so ordinary login/checkout flows on official domains
    // do not show as warnings based solely on form structure.
    score = Math.max(0, Math.min(THRESHOLD.WARNING - 1, score - 20));
  }

  score = Math.max(0, Math.min(100, score));
  const level = score >= THRESHOLD.DANGER ? SEVERITY.DANGER : score >= THRESHOLD.WARNING ? SEVERITY.WARNING : SEVERITY.SAFE;
  const shouldBlock = score >= THRESHOLD.BLOCK || flags.some((flag) => flag.type === FLAG.MOBILE_ALERT && flag.severity === SEVERITY.DANGER);

  return { score, level, shouldBlock, breakdown };
}

function formatBreakdownForHumans(breakdown) {
  return breakdown
    .slice(0, 5)
    .map((item) => `+${item.points}: ${item.label}${item.reason ? ` — ${item.reason}` : ''}`)
    .join(' | ');
}

function normalizeSeverity(value) {
  if (value === SEVERITY.DANGER || value === SEVERITY.WARNING || value === SEVERITY.SAFE) return value;
  return SEVERITY.WARNING;
}

// ─── Blocking helpers ─────────────────────────────────────────────────────────
function getPrimaryDangerFlag(flags) {
  return (flags || []).find((flag) => flag.severity === SEVERITY.DANGER) || null;
}

function getPrimaryBlockFlag(flags, layered) {
  return getPrimaryDangerFlag(flags) || (layered.level !== SEVERITY.SAFE ? {
    title: layered.level === SEVERITY.DANGER ? 'High fraud risk score' : 'Elevated fraud risk score',
    description: `FraudShield blocked this page after layered scoring reached ${layered.score}/100.`,
    severity: layered.level,
  } : null);
}

function buildBlockPayload(flags, dangerFlag, layered) {
  return {
    blockTitle: dangerFlag?.title || 'Website Blocked',
    blockMessage: dangerFlag?.description || 'FraudShield blocked this page because it appears to be a scam or phishing website.',
    flags,
    riskScore: layered?.score ?? null,
    riskLevel: layered?.level ?? null,
    riskBreakdown: layered?.breakdown ?? [],
  };
}

function blockTab(tabId, payload) {
  if (!tabId) return;
  chrome.tabs.sendMessage(tabId, {
    type: 'BLOCK_PAGE',
    ...payload,
  }).catch(() => {});
}

function clearBlockOnTab(tabId) {
  if (!tabId) return;
  chrome.tabs.sendMessage(tabId, { type: 'CLEAR_BLOCK_PAGE' }).catch(() => {});
}

function clearAllTabBlocks() {
  chrome.tabs.query({}, (tabs) => {
    tabs.forEach((tab) => clearBlockOnTab(tab.id));
  });
}

function blockTabsWithDangerFlags() {
  chrome.tabs.query({}, (tabs) => {
    tabs.forEach((tab) => {
      const state = tabFlags[tab.id];
      const flags = [...(state?.flags || [])];

      if (mobileAlertActive && !flags.find((f) => f.type === FLAG.MOBILE_ALERT)) {
        flags.push({
          type: FLAG.MOBILE_ALERT,
          severity: SEVERITY.DANGER,
          title: 'Mobile Alert Active',
          description: mobileAlertMessage || 'Your mobile device has flagged this session.',
          details: 'A linked mobile device reported suspicious activity for this session.',
          timestamp: Date.now(),
        });
      }

      const layered = computeLayeredRisk({
        flags,
        inputSummary: state?.inputSummary || {},
        forms: state?.forms || [],
        url: state?.url || tab.url,
        domain: (() => { try { return new URL(state?.url || tab.url).hostname; } catch { return ''; } })(),
      });

      if (layered.shouldBlock || getPrimaryDangerFlag(flags)) {
        blockTab(tab.id, buildBlockPayload(flags, getPrimaryBlockFlag(flags, layered), layered));
      }
    });
  });
}

// ─── Tab State Management ─────────────────────────────────────────────────────
function setTabFlags(tabId, flags, url, status, riskScore = 0, riskLevel = SEVERITY.SAFE, riskBreakdown = [], inputSummary = {}, forms = []) {
  tabFlags[tabId] = {
    flags,
    url,
    status,
    riskScore,
    riskLevel,
    riskBreakdown,
    inputSummary,
    forms,
    lastAnalyzed: Date.now(),
  };
}

function buildTabState(tabId) {
  const state = tabFlags[tabId] || { flags: [], status: 'idle', lastAnalyzed: null, riskScore: 0, riskLevel: SEVERITY.SAFE, riskBreakdown: [] };
  const dangerFlag = getPrimaryDangerFlag(state.flags || []);
  return {
    ...state,
    blocked: Boolean(dangerFlag) || state.riskScore >= THRESHOLD.BLOCK,
    blockTitle: dangerFlag?.title || (state.riskScore >= THRESHOLD.BLOCK ? 'Website Blocked' : null),
    blockMessage: dangerFlag?.description || (state.riskScore >= THRESHOLD.BLOCK ? `FraudShield blocked this page because the layered risk score reached ${state.riskScore}/100.` : null),
    mobileAlert: {
      active: mobileAlertActive,
      message: mobileAlertMessage,
    },
  };
}

// ─── Badge Updates ────────────────────────────────────────────────────────────
function updateTabBadge(tabId, flags, riskScore = 0, riskLevel = SEVERITY.SAFE) {
  if (!tabId) return;

  const allFlags = [...flags];
  if (mobileAlertActive && !allFlags.find((f) => f.type === FLAG.MOBILE_ALERT)) {
    allFlags.push({ type: FLAG.MOBILE_ALERT, severity: SEVERITY.DANGER });
  }

  const dangerCount = allFlags.filter((f) => f.severity === SEVERITY.DANGER).length;
  const warningCount = allFlags.filter((f) => f.severity === SEVERITY.WARNING).length;

  if (dangerCount > 0 || riskScore >= THRESHOLD.BLOCK || riskLevel === SEVERITY.DANGER) {
    chrome.action.setBadgeBackgroundColor({ color: '#cf352e', tabId });
    chrome.action.setBadgeText({ text: String(Math.max(dangerCount, 1)), tabId });
  } else if (warningCount > 0 || riskLevel === SEVERITY.WARNING) {
    chrome.action.setBadgeBackgroundColor({ color: '#e07b00', tabId });
    chrome.action.setBadgeText({ text: String(Math.max(warningCount, 1)), tabId });
  } else {
    chrome.action.setBadgeText({ text: '', tabId });
  }
}

function updateAllTabBadges() {
  chrome.tabs.query({}, (tabs) => {
    tabs.forEach((tab) => {
      const state = tabFlags[tab.id];
      updateTabBadge(tab.id, state?.flags || [], state?.riskScore || 0, state?.riskLevel || SEVERITY.SAFE);
    });
  });
}

// ─── Tab lifecycle cleanup ────────────────────────────────────────────────────
chrome.tabs.onRemoved.addListener((tabId) => {
  delete tabFlags[tabId];
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === 'loading') {
    if (tabFlags[tabId]) {
      tabFlags[tabId] = { flags: [], status: 'loading', lastAnalyzed: null, riskScore: 0, riskLevel: SEVERITY.SAFE, riskBreakdown: [] };
    }
    chrome.action.setBadgeText({ text: '', tabId }).catch(() => {});
    clearBlockOnTab(tabId);
  }
});

console.log('[FraudShield] Service worker started.');
