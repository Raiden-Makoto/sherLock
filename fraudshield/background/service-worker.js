// SherLock — Background Service Worker
// Multi-stage pipeline: (1) Official domain verification, (2) Trust score, (3) Deep HTML inspection.

import { analyzeURL, analyzePageWithAI, detectFakeSite, verifyOfficialDomain } from './ai-analyzer.js';

// ─── Constants ────────────────────────────────────────────────────────────────
const MOBILE_RELAY_URL_KEY = 'mobile_relay_url';
const PAIR_CODE_KEY = 'pair_code';
const STRICT_BLOCKING_KEY = 'strict_blocking';
const SAFETY_NOTIFICATIONS_KEY = 'safety_notifications';

// Layered scoring config — scores are additive; high-risk combos should reach DANGER (65+)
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
  CREDENTIAL_FORM: 16,
  CARD_FORM: 22,
  USERNAME_ONLY_FORM: 6,
  CARD_LIKE_FORM: 14,
  PAYMENT_IFRAME: 8,
  AUTH_IFRAME: 8,
  SENSITIVE_FIELD_BONUS_CAP: 12,
  THIRD_PARTY_FORM_SENSITIVE: 28,   // Form hoster (e.g. Google Forms) + sensitive fields
  SENSITIVE_ON_UNTRUSTED: 14,       // Card/credential on non-bank domain
  FORM_HOSTER_PHISHING_BONUS: 22,   // Form hoster + card/credential (compound severity)
  SCAM_LANDING_SIGNALS: 45,         // Page content suggests gift card / free code scam
};

const THRESHOLD = {
  WARNING: 30,
  DANGER: 65,
  BLOCK: 85,
  TRUST_SCORE_MIN: 70,
};

// Step 1: Instant local whitelist — most common trusted sites.
const TOP_50 = new Set([
  'google.com', 'youtube.com', 'facebook.com', 'amazon.com', 'twitter.com', 'instagram.com',
  'linkedin.com', 'wikipedia.org', 'github.com', 'microsoft.com', 'apple.com', 'netflix.com',
  'reddit.com', 'yahoo.com', 'paypal.com', 'ebay.com', 'zoom.us', 'dropbox.com', 'adobe.com',
  'cloudflare.com', 'stackoverflow.com', 'spotify.com', 'twitch.tv', 'discord.com', 'slack.com',
  'atlassian.com', 'notion.so', 'figma.com', 'canva.com', 'shopify.com', 'stripe.com',
  'chase.com', 'bankofamerica.com', 'wellsfargo.com', 'td.com', 'capitalone.com',
  'americanexpress.com', 'hsbc.com', 'rbc.com', 'bmo.com', 'cibc.com', 'scotiabank.com',
  'bankofchina.com', 'cnn.com', 'bbc.com', 'nytimes.com', 'medium.com', 'wordpress.org',
]);

// User-generated form hosters: anyone can create forms here. Phishing forms (card/credential
// harvesters) are common. Do NOT trust TOP_50 when on these hosts + sensitive fields.
const FORM_HOSTER_PATTERNS = [
  /^docs\.google\.com$/i,
  /^forms\.google\.com$/i,
  /^sites\.google\.com$/i,
  /^forms\.office\.com$/i,
  /^typeform\.com$/i,
  /^jotform\.com$/i,
  /^tally\.so$/i,
  /^surveymonkey\.com$/i,
  /^formspree\.io$/i,
];

function isFormHoster(hostname) {
  const h = (hostname || '').toLowerCase();
  return FORM_HOSTER_PATTERNS.some((p) => p.test(h));
}

const TRANCO_TOP_N = 100000;
const CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const TRUST_CACHE_KEY_PREFIX = 'fs_trust_';

// Two-part TLDs (e.g. co.uk) — take 3 parts for registrable domain.
const TWO_PART_TLDS = new Set(['uk', 'au', 'jp', 'nz', 'za', 'br', 'kr', 'in', 'my', 'sg']);

function getRootDomain(hostname) {
  const h = (hostname || '').toLowerCase().replace(/^www\./, '');
  const parts = h.split('.').filter(Boolean);
  if (parts.length <= 2) return h;
  const last = parts[parts.length - 1];
  if (parts.length >= 3 && TWO_PART_TLDS.has(last)) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

function isInTop50(hostname) {
  const root = getRootDomain(hostname);
  return TOP_50.has(root);
}

/** Returns 'SAFE' | 'TRUSTED' | 'UNKNOWN'. Caches result in chrome.storage.local for 7 days. */
async function isDomainPopular(hostname) {
  const root = getRootDomain(hostname);
  if (!root) return 'UNKNOWN';

  if (isInTop50(hostname)) return 'SAFE';

  const cacheKey = TRUST_CACHE_KEY_PREFIX + root;
  try {
    const stored = await chrome.storage.local.get([cacheKey]);
    const entry = stored[cacheKey];
    if (entry && typeof entry.result === 'string' && typeof entry.ts === 'number') {
      if (Date.now() - entry.ts < CACHE_TTL_MS) {
        return entry.result;
      }
    }
  } catch (e) {
    console.debug('[SherLock] Trust cache read failed:', e && e.message ? e.message : e);
  }

  let result = 'UNKNOWN';
  try {
    const resp = await fetch(`https://tranco-list.eu/api/ranks/domain/${encodeURIComponent(root)}`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });

    if (resp.ok) {
      const data = await resp.json();
      const ranks = data.ranks || [];
      const bestRank = ranks.length
        ? Math.min(...ranks.map((r) => (typeof r.rank === 'number' ? r.rank : Infinity)))
        : Infinity;
      result = bestRank <= TRANCO_TOP_N ? 'TRUSTED' : 'UNKNOWN';
    }
  } catch (e) {
    console.debug('[SherLock] Tranco API failed:', e && e.message ? e.message : e);
  }

  try {
    await chrome.storage.local.set({
      [cacheKey]: { result, ts: Date.now() },
    });
  } catch (e) {
    console.debug('[SherLock] Trust cache write failed:', e && e.message ? e.message : e);
  }

  return result;
}

// Legacy: still used in computeLayeredRisk for scoring adjustments.
const SAFE_FINANCIAL_DOMAINS = [
  'chase.com', 'bankofamerica.com', 'wellsfargo.com', 'td.com', 'tdbank.com', 'scotiabank.com',
  'rbc.com', 'bmo.com', 'cibc.com', 'capitalone.com', 'americanexpress.com', 'citibank.com', 'hsbc.com',
];

function isTrustedFinancialDomain(hostname) {
  const host = (hostname || '').toLowerCase();
  return SAFE_FINANCIAL_DOMAINS.some((root) => host === root || host.endsWith(`.${root}`));
}

// ─── Trust score (0–100): domain age + entropy; used to gate deep inspection ───
let cachedTrustConfig = null;

async function getTrustConfig() {
  if (cachedTrustConfig) return cachedTrustConfig;
  try {
    const url = chrome.runtime.getURL('config.json');
    const resp = await fetch(url);
    if (!resp.ok) {
      cachedTrustConfig = { trust_threshold: THRESHOLD.TRUST_SCORE_MIN };
      return cachedTrustConfig;
    }
    const raw = await resp.json();
    cachedTrustConfig = {
      trust_threshold: typeof raw.trust_threshold === 'number' ? raw.trust_threshold : THRESHOLD.TRUST_SCORE_MIN,
    };
    return cachedTrustConfig;
  } catch {
    cachedTrustConfig = { trust_threshold: THRESHOLD.TRUST_SCORE_MIN };
    return cachedTrustConfig;
  }
}

function shannonEntropy(str) {
  if (!str || str.length === 0) return 0;
  const freq = {};
  for (const ch of str) {
    freq[ch] = (freq[ch] || 0) + 1;
  }
  let entropy = 0;
  const len = str.length;
  Object.values(freq).forEach((count) => {
    const p = count / len;
    entropy -= p * Math.log2(p);
  });
  return entropy;
}

async function getDomainAgeDays(hostname) {
  const root = hostname.replace(/^www\./, '').split('.').slice(-2).join('.');
  try {
    const resp = await fetch(`https://rdap.org/domain/${encodeURIComponent(root)}`, {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });
    if (!resp.ok) return null;
    const data = await resp.json();
    const events = data.events || [];
    const reg = events.find((e) => e.eventAction === 'registration');
    if (!reg || !reg.eventDate) return null;
    const then = new Date(reg.eventDate).getTime();
    if (Number.isNaN(then)) return null;
    return Math.max(0, Math.round((Date.now() - then) / (1000 * 60 * 60 * 24)));
  } catch {
    return null;
  }
}

/** Returns trust score 0–100 (higher = more trusted). Used with threshold to decide deep inspection. */
async function getDomainTrustScore(hostname) {
  const host = (hostname || '').toLowerCase().replace(/^www\./, '');
  const label = host.replace(/\./g, '');
  const entropy = shannonEntropy(label);
  const ageDays = await getDomainAgeDays(host);

  let score = 100;
  if (ageDays != null && ageDays < 30) score -= 40;
  else if (ageDays != null && ageDays < 90) score -= 15;
  if (entropy > 3.5) score -= 30;
  else if (entropy > 3) score -= 10;
  if (label.length > 25) score -= 10;

  return Math.max(0, Math.min(100, score));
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

let strictBlockingEnabled = false;
let safetyNotificationsEnabled = false;

async function loadLocalSettings() {
  try {
    const data = await chrome.storage.local.get([STRICT_BLOCKING_KEY, SAFETY_NOTIFICATIONS_KEY]);
    strictBlockingEnabled = Boolean(data[STRICT_BLOCKING_KEY]);
    safetyNotificationsEnabled = Boolean(data[SAFETY_NOTIFICATIONS_KEY]);
  } catch {
    strictBlockingEnabled = false;
    safetyNotificationsEnabled = false;
  }
}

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
        if (safetyNotificationsEnabled) chrome.notifications.create('mobile_alert_' + Date.now(), {
          type: 'basic',
          iconUrl: '../icons/icon48.png',
          title: '⚠️ SherLock Mobile Alert',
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
    console.debug('[SherLock] Mobile relay poll failed:', err.message);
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
    chrome.storage.local.set(message.settings, async () => {
      await loadLocalSettings();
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

  if (message.type === 'CLOSE_TAB') {
    try {
      if (tabId) {
        chrome.tabs.remove(tabId, () => {
          sendResponse({ success: true });
        });
        return true;
      }
    } catch (e) {
      // ignore
    }
    sendResponse({ success: false });
    return true;
  }
});

function hasSensitiveInputFields(inputSummary) {
  if (!inputSummary) return false;
  return !!(
    inputSummary.hasCredentialForm ||
    inputSummary.hasCardForm ||
    inputSummary.hasCardLikeForm ||
    inputSummary.hasLoginForm ||
    (Number(inputSummary.sensitiveCount || 0) > 0)
  );
}

function shouldRunFullPipeline(inputSummary) {
  if (!inputSummary) return false;
  return !!(
    hasSensitiveInputFields(inputSummary) ||
    inputSummary.hasScamLandingSignals
  );
}

// ─── Page Analysis Pipeline (scalable domain trust) ────────────────────────────
async function handlePageAnalysis(tabId, payload, tabUrl) {
  if (!tabId) return;

  const { html = '', url = '', forms = [], inputSummary = {}, domain = '' } = payload || {};
  const host = (domain || '').toLowerCase();
  const sensitiveFields = hasSensitiveInputFields(inputSummary);
  const runFullPipeline = shouldRunFullPipeline(inputSummary);

  // ─── Step 1: Instant local whitelist (TOP_50) ────────────────────────────────
  // Exception: form hosters (docs.google.com, etc.) + sensitive fields → run full pipeline
  // (phishing forms that harvest card/credentials are common on these platforms).
  const formHosterWithSensitive = isFormHoster(host) && sensitiveFields;
  if (!formHosterWithSensitive && isInTop50(host)) {
    console.log('[SherLock][bg] Step 1: TOP_50 match, SAFE', { domain: host });
    setTabFlags(tabId, [], tabUrl, 'ANALYZED', 0, SEVERITY.SAFE, [], inputSummary, forms);
    updateTabBadge(tabId, [], 0, SEVERITY.SAFE);
    clearBlockOnTab(tabId);
    return { flags: [], status: 'analyzed', blocked: false, riskScore: 0, riskLevel: SEVERITY.SAFE, riskBreakdown: [], trustStatus: 'SAFE' };
  }
  if (formHosterWithSensitive) {
    console.log('[SherLock][bg] Form hoster + sensitive fields, running full pipeline', { domain: host });
  }

  // ─── Step 2: Global rank check (Tranco top 100k) ─────────────────────────────
  // Skip for form hoster + sensitive: popularity doesn't help (docs.google.com is popular but phishing forms exist).
  let domainTrust = 'UNKNOWN';
  if (!formHosterWithSensitive) {
    try {
      domainTrust = await isDomainPopular(host);
      console.log('[SherLock][bg] Step 2: domain trust', { domain: host, domainTrust });
    } catch (err) {
      console.debug('[SherLock] isDomainPopular failed:', err && err.message ? err.message : err);
    }

    if (domainTrust === 'SAFE' || domainTrust === 'TRUSTED') {
      setTabFlags(tabId, [], tabUrl, 'ANALYZED', 0, SEVERITY.SAFE, [], inputSummary, forms);
      updateTabBadge(tabId, [], 0, SEVERITY.SAFE);
      clearBlockOnTab(tabId);
      return { flags: [], status: 'analyzed', blocked: false, riskScore: 0, riskLevel: SEVERITY.SAFE, riskBreakdown: [], trustStatus: domainTrust };
    }
  }

  // ─── Step 3: Targeted scanning — UNKNOWN + (sensitive fields OR scam landing signals) ────
  if (!runFullPipeline) {
    console.log('[SherLock][bg] Step 3: no sensitive fields or scam signals, skip LLM', { domain: host });
    setTabFlags(tabId, [], tabUrl, 'ANALYZED', 0, SEVERITY.SAFE, [], inputSummary, forms);
    updateTabBadge(tabId, [], 0, SEVERITY.SAFE);
    clearBlockOnTab(tabId);
    return { flags: [], status: 'analyzed', blocked: false, riskScore: 0, riskLevel: SEVERITY.SAFE, riskBreakdown: [], trustStatus: domainTrust, skippedLLM: true };
  }

  // Run full pipeline: Gemini official + trust score + deep HTML inspection
  let isOfficial = false;
  try {
    const officialResult = await verifyOfficialDomain(host);
    isOfficial = officialResult.isOfficial === true;
  } catch (err) {
    console.debug('[SherLock] Official domain check failed:', err && err.message ? err.message : err);
  }

  let trustScore = 0;
  let trustThreshold = THRESHOLD.TRUST_SCORE_MIN;
  try {
    trustScore = await getDomainTrustScore(host);
    const tConfig = await getTrustConfig();
    trustThreshold = tConfig.trust_threshold;
  } catch (err) {
    console.debug('[SherLock] Trust score failed:', err && err.message ? err.message : err);
  }

  // Never skip deep inspection for form hosters: domain is trusted but content may be phishing.
  const skipDeepInspection = !formHosterWithSensitive && isOfficial && trustScore >= trustThreshold;
  if (skipDeepInspection) {
    setTabFlags(tabId, [], tabUrl, 'ANALYZED', 0, SEVERITY.SAFE, [], inputSummary, forms);
    updateTabBadge(tabId, [], 0, SEVERITY.SAFE);
    clearBlockOnTab(tabId);
    return { flags: [], status: 'analyzed', blocked: false, riskScore: 0, riskLevel: SEVERITY.SAFE, riskBreakdown: [], isOfficial, trustScore };
  }

  // ─── Deep HTML / contextual risk (intent vs authority) ───────────────────────
  const flags = [];
  const riskBreakdown = [];

  try {
    console.log('[SherLock][bg] Stage 3 deep inspection', { url, domain: host });
  } catch (e) {}

  // Pass 1: URL-only analysis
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
    console.error('[SherLock] URL analysis error:', err);
  }

  // Heuristic: third-party form host asking for sensitive data
  try {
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
          description: 'Form asks for passwords or financial details; likely scam.',
          details: null,
          timestamp: Date.now(),
        });
      }
    }
  } catch (err) {
    console.debug('[SherLock] Third-party form heuristic failed:', err && err.message ? err.message : err);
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
        console.log('[SherLock][bg] LLM content analysis result', { url, domain, result: contentResult });
      } catch (e) {}

      if (contentResult?.flagged) {
        flags.push({
          type: FLAG.CONTENT_MISMATCH,
          severity: normalizeSeverity(contentResult.severity),
          title: contentResult.title || 'Sensitive data mismatch',
          description: contentResult.description || 'Page collects sensitive data in a suspicious context.',
          details: contentResult.details || contentResult.legitimacyAssessment,
          timestamp: Date.now(),
        });
      }
    } catch (err) {
      console.error('[SherLock] Content analysis error:', err);
    }
  }

  try {
    const fakeResult = await detectFakeSite({ url, domain, html: html.slice(0, 6000) });
    if (fakeResult?.flagged) {
      flags.push({
        type: FLAG.FAKE_SITE,
        severity: normalizeSeverity(fakeResult.severity),
        title: fakeResult.title || 'Possible fake site',
        description: fakeResult.description || 'Site may be impersonating a trusted brand.',
        details: fakeResult.details,
        timestamp: Date.now(),
      });
    }
  } catch (err) {
    console.error('[SherLock] Fake site detection error:', err);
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
      description: `This page shows ${layered.level} risk (${layered.score}/100).`,
      details: formatBreakdownForHumans(layered.breakdown),
      score: layered.score,
      timestamp: Date.now(),
    });
  }

  setTabFlags(tabId, flags, tabUrl, 'ANALYZED', layered.score, layered.level, riskBreakdown, inputSummary, forms);
  updateTabBadge(tabId, flags, layered.score, layered.level);

  const isHighRisk = layered.level === SEVERITY.DANGER || layered.score >= THRESHOLD.BLOCK || Boolean(getPrimaryDangerFlag(flags));
  if (mobileAlertActive && safetyNotificationsEnabled) {
    const primaryFlag = getPrimaryDangerFlag(flags) || (layered.level !== SEVERITY.SAFE ? { title: 'High fraud risk', description: 'Multiple risk signals detected.' } : null);
    const shortMessage = primaryFlag?.description || 'This page may be collecting sensitive data fraudulently.';
    try {
      chrome.notifications.create('sherlock_high_risk_' + tabId + '_' + Date.now(), {
        type: 'basic',
        iconUrl: chrome.runtime.getURL('icons/icon48.png'),
        title: 'SherLock: High risk',
        message: shortMessage.length > 100 ? shortMessage.slice(0, 97) + '...' : shortMessage,
        priority: 2,
      });
    } catch (e) {
      console.debug('[SherLock] Notification create failed:', e && e.message ? e.message : e);
    }
  }

  let shouldBlock = layered.shouldBlock || Boolean(getPrimaryDangerFlag(flags));

  // Strict mode: if sensitive fields are present on a site that isn't whitelisted/trusted,
  // block even at lower risk to prevent data entry.
  if (!shouldBlock && strictBlockingEnabled && sensitiveFields) {
    const trustedByList =
      isInTop50(host) ||
      isTrustedFinancialDomain(host) ||
      domainTrust === 'SAFE' ||
      domainTrust === 'TRUSTED' ||
      Boolean(isOfficial);

    if (!trustedByList) {
      shouldBlock = true;
    }
  }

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
      highRiskNotification: isHighRisk,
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
    highRiskNotification: isHighRisk,
  };
}

function computeLayeredRisk({ flags, inputSummary = {}, forms = [], url, domain }) {
  const breakdown = [];
  let score = 0;
  let forcedBlock = false;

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

  // Immediate escalation: full card details (number + expiry + CVC) on an untrusted/unknown domain.
  // This is a high-confidence phishing/payment-harvesting signal.
  try {
    const sensitiveTypes = Array.isArray(inputSummary.sensitiveTypes) ? inputSummary.sensitiveTypes : [];
    const hasCardNumber = sensitiveTypes.includes('cc-number');
    const hasCvc = sensitiveTypes.includes('cc-csc');
    const hasExp =
      sensitiveTypes.includes('cc-exp') ||
      (sensitiveTypes.includes('cc-exp-month') && sensitiveTypes.includes('cc-exp-year'));

    const host = (domain || '').toLowerCase();
    const trustedByList = isInTop50(host) || isTrustedFinancialDomain(host);

    if (hasCardNumber && hasExp && hasCvc && !trustedByList) {
      add(
        45,
        'Full card details requested',
        'Page is asking for card number, expiry date, and security code on a domain that is not known/trusted.'
      );
      forcedBlock = true;
    }
  } catch {
    // Ignore escalation if parsing fails.
  }

  const urlText = `${url || ''} ${domain || ''}`;
  if (/checkout|payment|billing|pay/i.test(urlText)) add(SCORE.PAYMENT_CONTEXT, 'Payment context', 'URL/path suggests a payment or billing flow.');
  if (/login|signin|verify|account|auth/i.test(urlText)) add(SCORE.AUTH_CONTEXT, 'Authentication context', 'URL/path suggests login or account verification.');
  if ((forms || []).length >= 3) add(4, 'Multiple forms', 'Multiple forms on the page increase complexity/risk.');

  const host = (domain || '').toLowerCase();
  const formHoster = isFormHoster(host);
  const hasCardOrCredential = inputSummary.hasCredentialForm || inputSummary.hasCardForm || inputSummary.hasCardLikeForm;

  // Third-party form hosts (e.g. Google Forms) collecting sensitive data — high severity.
  if (formHoster && sensitiveCount > 0) {
    add(
      SCORE.THIRD_PARTY_FORM_SENSITIVE,
      'Third-party form collecting sensitive data',
      'A generic form host (e.g., Google Forms) is asking for sensitive information, which is often used in scam campaigns.'
    );
    if (hasCardOrCredential) {
      add(
        SCORE.FORM_HOSTER_PHISHING_BONUS,
        'Phishing form hoster with card/credential',
        'Form hosters asking for payment or login details are commonly used in scams.'
      );
    }
  }

  const isTrustedBankDomain = isTrustedFinancialDomain(host);

  // Scam landing page: "free gift card code", "unlock code", etc. — high severity.
  if (inputSummary.hasScamLandingSignals) {
    add(
      SCORE.SCAM_LANDING_SIGNALS,
      'Scam landing page signals',
      'Page content suggests a gift card, free code, or prize-claim scam.'
    );
    if (!isTrustedBankDomain) {
      add(25, 'Scam landing on untrusted domain', 'Suspicious scam-style content on a domain that is not a known brand.');
    }
  }

  // Extra risk for non-trusted domains collecting credentials or card details.
  if (!isTrustedBankDomain && hasCardOrCredential) {
    add(
      SCORE.SENSITIVE_ON_UNTRUSTED,
      'Sensitive form on untrusted domain',
      'This site is collecting login or payment details on a domain that is not a known financial institution.'
    );
  }

  // Escalation: payment/card-like data collection plus multiple sensitive fields on an untrusted domain
  // should be treated as critical even if the numeric score would land in WARNING.
  if (!isTrustedBankDomain) {
    const isPaymentLike = Boolean(inputSummary.hasCardForm || inputSummary.hasCardLikeForm);
    const sc = Number(inputSummary.sensitiveCount || 0);
    if (isPaymentLike && sc >= 4) {
      add(
        25,
        'Possible payment data harvesting',
        'This page appears to be collecting payment details on an untrusted domain.'
      );
    }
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
  const shouldBlock =
    forcedBlock ||
    score >= THRESHOLD.BLOCK ||
    flags.some((flag) => flag.type === FLAG.MOBILE_ALERT && flag.severity === SEVERITY.DANGER);

  return { score, level, shouldBlock, breakdown };
}

function formatBreakdownForHumans(breakdown) {
  const items = Array.isArray(breakdown) ? breakdown : [];
  const top = items
    .slice()
    .sort((a, b) => Number(b?.points || 0) - Number(a?.points || 0))
    .slice(0, 3);

  const sentences = top
    .map((item) => {
      const reason = String(item?.reason || '').trim();
      const label = String(item?.label || '').trim();
      const base = reason || label;
      if (!base) return '';
      const s = base.endsWith('.') ? base : base + '.';
      return s;
    })
    .filter(Boolean);

  if (!sentences.length) return '';
  return `Main reasons: ${sentences.join(' ')}`;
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
    description: `SherLock blocked this page after layered scoring reached ${layered.score}/100.`,
    severity: layered.level,
  } : null);
}

function buildBlockPayload(flags, dangerFlag, layered) {
  return {
    blockTitle: dangerFlag?.title || 'Website Blocked',
    blockMessage: dangerFlag?.description || 'SherLock blocked this page because it appears to be a scam or phishing website.',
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
    blockMessage: dangerFlag?.description || (state.riskScore >= THRESHOLD.BLOCK ? `SherLock blocked this page because the layered risk score reached ${state.riskScore}/100.` : null),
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

console.log('[SherLock] Service worker started.');
