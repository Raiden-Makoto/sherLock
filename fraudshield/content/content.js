// SherLock — Content Script
// Smart scanning: only auto-triggers AI when sensitive input fields are detected.
// For pages without sensitive forms, the user can manually trigger via popup.
// This avoids wasteful API calls on every page.

(function () {
  'use strict';

  const AUTO_SCAN_FORMS_KEY = 'auto_scan_forms';
  const WARNING_INPUT_PROTECTION_KEY = 'warning_input_protection';

  const DEBOUNCE_MS = 1000;         // Wait 1s after sensitive field detected before analyzing
  const REANALYZE_INTERVAL = 90000; // Don't re-scan same page more than once per 90s

  // ─── Sensitive field patterns (field name/id/placeholder/label) ──────────────
  const SENSITIVE_PATTERNS = {
    username:      /user.?name|login|log.?in|sign.?in|email.?address|member.?id|customer.?id|account.?email/i,
    credit_card:   /card.?num|cc.?num|credit.?card|card.?no|cardnumber|pan\b|card$|name.?on.?card|cardholder/i,
    cvv:           /cvv|cvc|csc|security.?code|card.?code|verification.?code/i,
    ssn:           /social.?security|ssn|sin\b|social.?insurance/i,
    bank_account:  /account.?num|bank.?account|routing|transit.?num|sort.?code/i,
    password:      /password|passwd|pass\b/i,
    pin:           /\bpin\b|atm.?pin|passcode/i,
    dob:           /date.?of.?birth|birthday|birth.?date|\bdob\b/i,
    passport:      /passport/i,
    tax_id:        /tax.?id|\bein\b|\btin\b|\bitin\b/i,
    crypto_wallet: /wallet.?addr|private.?key|seed.?phrase|mnemonic/i,
    wire_transfer: /wire.?transfer|\biban\b|\bswift\b|\bbic\b/i,
    billing:       /billing|payment.?info|pay.?now|checkout|expir/i,
    expiry:        /expir|exp.?date|exp.?month|exp.?year|valid.?thru|valid.?until|mm\s*\/\s*yy|mm\s*yyyy/i,
  };

  const USERNAME_LIKE_PATTERNS = /user.?name|login|log.?in|sign.?in|email|member.?id|customer.?id|identifier/i;
  const CARD_LIKE_PATTERNS = /card|credit|debit|name.?on.?card|cardholder|cvv|cvc|security.?code|expir|exp.?date|valid.?thru/i;

  const SENSITIVE_INPUT_TYPES = ['password', 'tel'];

  // autocomplete values that browsers use for financial/auth fields
  const SENSITIVE_AUTOCOMPLETE = [
    'username', 'email', 'current-password', 'new-password', 'one-time-code',
    'cc-number', 'cc-csc', 'cc-exp', 'cc-exp-month', 'cc-exp-year',
    'cc-name', 'cc-type', 'transaction-amount', 'cc-additional-name',
    // Birthday / age-gate fields
    'bday', 'bday-day', 'bday-month', 'bday-year',
  ];

  // ─── Page-level signals: checkout/payment page even without obvious field names ─
  // Apple, Stripe, etc. obfuscate field names — but the page URL/title gives it away
  const PAGE_LEVEL_PATTERNS = [
    /checkout/i,
    /payment/i,
    /billing/i,
    /order.?review/i,
    /place.?order/i,
    /purchase/i,
    /pay.?now/i,
    /add.?card/i,
    /card.?details/i,
    /secure.?pay/i,
  ];

  const AUTH_PAGE_PATTERNS = [
    /login/i,
    /log.?in/i,
    /sign.?in/i,
    /authenticate/i,
    /verification/i,
    /verify.?identity/i,
    /two.?factor/i,
    /2fa/i,
    /otp/i,
    /account.?access/i,
  ];

  // Scam landing page patterns — pages that promise free gift cards, unlock codes, etc.
  // Often have no sensitive inputs but are pure scam content.
  const SCAM_LANDING_PATTERNS = [
    /free\s+gift\s+card/i,
    /gift\s+card\s+code/i,
    /unlock\s+(the\s+)?(last\s+)?code/i,
    /claim\s+your\s+free/i,
    /free\s+code\s+(for|to)/i,
    /enter\s+code\s+to\s+unlock/i,
    /congratulations.*(won|winner|prize)/i,
    /you.?ve\s+won\s+a/i,
    /claim\s+(your\s+)?(free\s+)?(reward|prize|gift)/i,
    /redeem\s+your\s+free/i,
    /free\s+reward\s+code/i,
  ];

  function isPaymentPageByContext() {
    const signals = [
      effectiveUrl,
      window.location.pathname,
      document.title,
      document.querySelector('h1')?.textContent || '',
      document.querySelector('h2')?.textContent || '',
    ].join(' ');
    return PAGE_LEVEL_PATTERNS.some((p) => p.test(signals));
  }

  function isAuthPageByContext() {
    const signals = [
      effectiveUrl,
      window.location.pathname,
      document.title,
      document.querySelector('h1')?.textContent || '',
      document.querySelector('h2')?.textContent || '',
    ].join(' ');
    return AUTH_PAGE_PATTERNS.some((p) => p.test(signals));
  }

  function hasScamLandingSignals() {
    try {
      const text = [
        document.title || '',
        document.querySelector('h1')?.textContent || '',
        document.querySelector('h2')?.textContent || '',
        document.body?.innerText?.slice(0, 4000) || '',
      ].join(' ');
      return SCAM_LANDING_PATTERNS.some((p) => p.test(text));
    } catch {
      return false;
    }
  }

  let lastAnalysisTime = 0;
  let analysisInProgress = false;
  let overlayVisible = false;
  let mobileAlertActive = false;
  let autoScanFormsEnabled = true;
  let warningInputProtectionEnabled = true;
  let debounceTimer = null;
  let pageBlocked = false;
  let inputsLocked = false;
  let lockedInputEls = [];
  const lockedStateByEl = new WeakMap();
  let warningUnlockPending = false;

  const effectiveUrl = window.top !== window.self
    ? (document.referrer || window.location.href)
    : window.location.href;
  const effectiveDomain = (() => { try { return new URL(effectiveUrl).hostname; } catch { return window.location.hostname; } })();

  init();

  function init() {
    if (window.location.href.startsWith('chrome://') ||
        window.location.href.startsWith('chrome-extension://') ||
        window.location.href.startsWith('about:')) return;

    chrome.storage.local.get([AUTO_SCAN_FORMS_KEY, WARNING_INPUT_PROTECTION_KEY], (data) => {
      autoScanFormsEnabled = data[AUTO_SCAN_FORMS_KEY] !== false;
      warningInputProtectionEnabled = data[WARNING_INPUT_PROTECTION_KEY] !== false;
    });

    chrome.storage.onChanged.addListener((changes, areaName) => {
      if (areaName !== 'local') return;
      if (changes[AUTO_SCAN_FORMS_KEY]) {
        autoScanFormsEnabled = changes[AUTO_SCAN_FORMS_KEY].newValue !== false;
      }
      if (changes[WARNING_INPUT_PROTECTION_KEY]) {
        warningInputProtectionEnabled = changes[WARNING_INPUT_PROTECTION_KEY].newValue !== false;
        if (!warningInputProtectionEnabled) {
          unlockSensitiveInputs();
          removeWarningUnlockModal();
        }
      }
    });

    chrome.runtime.sendMessage({ type: 'GET_MOBILE_STATE' }, (resp) => {
      if (chrome.runtime.lastError) return;
      if (resp?.active) {
        mobileAlertActive = true;
        showMobileAlertBanner(resp.message);
      }
    });

    chrome.runtime.onMessage.addListener(onBackgroundMessage);
    setupDOMObserver();

    setTimeout(checkAndMaybeTrigger, 1500);
    setTimeout(checkAndMaybeTrigger, 3500);
    setTimeout(checkAndMaybeTrigger, 6000);
  }

  function setupDOMObserver() {
    let mutationDebounce = null;

    const observer = new MutationObserver(() => {
      clearTimeout(mutationDebounce);
      mutationDebounce = setTimeout(checkAndMaybeTrigger, 800);

      if (inputsLocked) {
        try {
          lockSensitiveInputs();
        } catch {
          // ignore
        }
      }
    });

    observer.observe(document.body || document.documentElement, {
      childList: true,
      subtree: true,
    });
  }

  function checkAndMaybeTrigger() {
    if (pageBlocked) return;

    if (!autoScanFormsEnabled) return;

    const scan = scanPage();

    // Treat any kind of user-input surface as a signal to run at least one
    // analysis so that generic forms (e.g., Google Forms, surveys, wizards)
    // still get scanned even when field names are obfuscated.
    const hasAnyUserInput =
      scan.allFields.length > 0 ||
      document.querySelector('form,input,textarea,select,[contenteditable="true"],[role="textbox"]');

    const shouldScan = scan.hasSensitive
      || scan.hasLoginForm
      || scan.hasCardForm
      || scan.hasCredentialForm
      || scan.hasUsernameOnlyForm
      || scan.hasCardLikeForm
      || scan.hasPaymentIframe
      || scan.hasAuthIframe
      || hasScamLandingSignals()
      || (isPaymentPageByContext() && scan.allFields.length > 0)
      || (isAuthPageByContext() && scan.allFields.length > 0)
      || hasAnyUserInput;

    if (shouldScan) {
      clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => runAnalysis(), DEBOUNCE_MS);
    }
  }

  function onBackgroundMessage(message) {
    if (message.type === 'MOBILE_ALERT') {
      mobileAlertActive = message.active;
      if (message.active) showMobileAlertBanner(message.message);
      else removeMobileAlertBanner();
    }

    if (message.type === 'TRIGGER_ANALYSIS') {
      runAnalysis(true);
    }

    if (message.type === 'BLOCK_PAGE') {
      unlockSensitiveInputs();
      removeWarningUnlockModal();
      showScamBlockPage(message.flags || [], message.blockMessage, message.blockTitle, message.riskScore, message.riskLevel, message.riskBreakdown || []);
    }

    if (message.type === 'CLEAR_BLOCK_PAGE') {
      removeScamBlockPage();
    }
  }

  function isSensitiveElement(el) {
    try {
      if (!el) return false;
      const tag = String(el.tagName || '').toLowerCase();
      if (!['input', 'textarea', 'select'].includes(tag)) return false;
      if (tag === 'input') {
        const t = String(el.type || '').toLowerCase();
        if (['hidden', 'submit', 'button', 'reset', 'image', 'file'].includes(t)) return false;
      }

      const info = extractFieldInfo(el);
      return Boolean(info?.sensitive);
    } catch {
      return false;
    }
  }

  function lockSensitiveInputs() {
    if (!warningInputProtectionEnabled) return;
    if (pageBlocked) return;

    const elements = Array.from(document.querySelectorAll('input, textarea, select'));
    const sensitiveEls = elements.filter(isSensitiveElement);

    lockedInputEls = sensitiveEls;
    inputsLocked = true;

    sensitiveEls.forEach((el) => {
      if (!lockedStateByEl.has(el)) {
        lockedStateByEl.set(el, {
          disabled: Boolean(el.disabled),
          readOnly: Boolean(el.readOnly),
          tabIndex: typeof el.tabIndex === 'number' ? el.tabIndex : null,
          styleFilter: el.style.filter || '',
          styleWebkitFilter: el.style.webkitFilter || '',
          stylePointerEvents: el.style.pointerEvents || '',
          ariaDisabled: el.getAttribute('aria-disabled'),
        });
      }

      try {
        el.blur();
      } catch {
        // ignore
      }

      el.disabled = true;
      el.readOnly = true;
      el.setAttribute('aria-disabled', 'true');
      el.style.pointerEvents = 'none';
      el.style.filter = 'blur(6px)';
      el.style.webkitFilter = 'blur(6px)';
    });

    showWarningDimmer();
  }

  function unlockSensitiveInputs() {
    if (!inputsLocked) return;

    lockedInputEls.forEach((el) => {
      const prev = lockedStateByEl.get(el);
      if (!prev) return;

      try {
        el.disabled = Boolean(prev.disabled);
        el.readOnly = Boolean(prev.readOnly);
        if (prev.ariaDisabled == null) el.removeAttribute('aria-disabled');
        else el.setAttribute('aria-disabled', prev.ariaDisabled);
        el.style.pointerEvents = prev.stylePointerEvents;
        el.style.filter = prev.styleFilter;
        el.style.webkitFilter = prev.styleWebkitFilter;
      } catch {
        // ignore
      }
    });

    lockedInputEls = [];
    inputsLocked = false;

    warningUnlockPending = false;
    removeWarningDimmer();
  }

  function showWarningDimmer() {
    if (!warningInputProtectionEnabled) return;
    if (pageBlocked) return;
    const existing = document.getElementById('fs-warning-dimmer');
    if (existing) {
      existing.style.background = 'rgba(0,0,0,0.45)';
      existing.style.backdropFilter = 'blur(2px)';
      existing.style.webkitBackdropFilter = 'blur(2px)';
      return;
    }

    const dim = document.createElement('div');
    dim.id = 'fs-warning-dimmer';
    dim.style.position = 'fixed';
    dim.style.inset = '0';
    dim.style.zIndex = '2147483643';
    dim.style.background = 'rgba(0,0,0,0.45)';
    dim.style.backdropFilter = 'blur(2px)';
    dim.style.webkitBackdropFilter = 'blur(2px)';
    dim.style.pointerEvents = 'auto';
    dim.style.cursor = 'not-allowed';

    const block = (e) => {
      try {
        e.preventDefault();
        e.stopPropagation();
        if (typeof e.stopImmediatePropagation === 'function') e.stopImmediatePropagation();
      } catch {
        // ignore
      }
      return false;
    };

    // Block most interactions with the underlying page while inputs are locked.
    ['click', 'dblclick', 'mousedown', 'mouseup', 'pointerdown', 'pointerup', 'touchstart', 'touchend'].forEach((evt) => {
      dim.addEventListener(evt, block, true);
    });

    document.documentElement.appendChild(dim);
  }

  function removeWarningDimmer() {
    const dim = document.getElementById('fs-warning-dimmer');
    if (!dim) return;

    // If inputs are still locked, keep an invisible interaction shield so the
    // user can view the page but cannot click through.
    if (inputsLocked && warningInputProtectionEnabled && !pageBlocked) {
      dim.style.background = 'transparent';
      dim.style.backdropFilter = 'none';
      dim.style.webkitBackdropFilter = 'none';
      dim.style.cursor = 'not-allowed';
      return;
    }

    dim.remove();
  }

  function removeWarningUnlockModal() {
    document.getElementById('fs-warning-unlock')?.remove();
  }

  function showWarningUnlockModal() {
    if (!warningInputProtectionEnabled) return;
    if (document.getElementById('fs-warning-unlock')) return;

    const overlay = document.createElement('div');
    overlay.id = 'fs-warning-unlock';
    overlay.innerHTML = `
      <div style="position:fixed;inset:0;z-index:2147483644;background:rgba(0,0,0,0.62);display:flex;align-items:center;justify-content:center;padding:18px;">
        <div style="width:min(620px,96vw);background:linear-gradient(180deg, rgba(13,3,27,0.96) 0%, rgba(13,3,27,0.86) 100%);border:1px solid rgba(255,255,255,0.14);border-radius:16px;box-shadow:0 18px 70px rgba(0,0,0,0.65);backdrop-filter:blur(10px);overflow:hidden;">
          <div style="padding:14px 14px;border-bottom:1px solid rgba(255,255,255,0.10);background:linear-gradient(135deg,#f59e0b 0%,#d97706 50%,#b45309 100%);display:flex;align-items:center;justify-content:space-between;gap:12px;">
            <div style="font-size:12px;font-weight:900;letter-spacing:0.12em;text-transform:uppercase;color:rgba(255,255,255,0.92);">Medium Risk Protection</div>
            <button id="fs-warning-unlock-close" style="appearance:none;-webkit-appearance:none;background:rgba(0,0,0,0.22);border:1px solid rgba(255,255,255,0.18);color:#F9F6EE;width:30px;height:30px;border-radius:12px;cursor:pointer;font-size:18px;line-height:1;flex-shrink:0;display:flex;align-items:center;justify-content:center;">×</button>
          </div>
          <div style="padding:14px;">
            <div style="font-size:13px;line-height:1.5;color:rgba(255,255,255,0.86);margin-bottom:10px;">Sensitive inputs are blurred and locked to reduce accidental data entry on this page.</div>
            <div style="font-size:12px;line-height:1.5;color:rgba(255,255,255,0.68);margin-bottom:10px;">To continue, type: <strong style=\"color:rgba(255,255,255,0.92)\">I understand the risks</strong></div>
            <input id="fs-warning-unlock-text" type="text" autocomplete="off" spellcheck="false" style="width:100%;background:rgba(255,255,255,0.06);border:1px solid rgba(255,255,255,0.12);border-radius:12px;padding:12px 12px;color:#F9F6EE;font-family:'Lexend Deca',system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif;font-size:13px;outline:none;" />
            <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:12px;">
              <button id="fs-warning-unlock-btn" style="appearance:none;-webkit-appearance:none;background:linear-gradient(135deg,#f59e0b 0%,#d97706 50%,#b45309 100%);color:#fff;border:none;border-radius:12px;padding:12px 16px;font-size:13px;font-weight:800;cursor:pointer;">Unlock inputs</button>
              <button id="fs-warning-keep-locked" style="appearance:none;-webkit-appearance:none;background:rgba(255,255,255,0.06);color:#F9F6EE;border:1px solid rgba(255,255,255,0.14);border-radius:12px;padding:12px 16px;font-size:13px;font-weight:700;cursor:pointer;">Keep locked</button>
            </div>
            <div id="fs-warning-unlock-error" style="margin-top:10px;font-size:12px;color:rgba(245,158,11,0.95);display:none;">Please type the exact phrase to unlock.</div>
          </div>
        </div>
      </div>`;

    document.documentElement.appendChild(overlay);

    const close = () => {
      removeWarningUnlockModal();
      removeWarningDimmer();
    };

    overlay.querySelector('#fs-warning-unlock-close')?.addEventListener('click', close);
    overlay.querySelector('#fs-warning-keep-locked')?.addEventListener('click', close);
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay.firstElementChild) close();
    });

    overlay.querySelector('#fs-warning-unlock-btn')?.addEventListener('click', () => {
      const val = String(overlay.querySelector('#fs-warning-unlock-text')?.value || '').trim();
      const error = overlay.querySelector('#fs-warning-unlock-error');
      if (val.toLowerCase() !== 'i understand the risks') {
        if (error) error.style.display = 'block';
        return;
      }

      unlockSensitiveInputs();
      removeWarningUnlockModal();
    });

    setTimeout(() => {
      try {
        overlay.querySelector('#fs-warning-unlock-text')?.focus();
      } catch {
        // ignore
      }
    }, 40);
  }

  function runAnalysis(force = false) {
    if (pageBlocked) return;
    if (!effectiveUrl || effectiveUrl.startsWith('chrome://') || effectiveUrl.startsWith('chrome-extension://')) return;

    const now = Date.now();
    if (!force && now - lastAnalysisTime < REANALYZE_INTERVAL) return;
    if (analysisInProgress) return;

    analysisInProgress = true;
    lastAnalysisTime = now;

    const scan = scanPage();

    try {
      console.log('[SherLock][content] Sensitive field summary for page', {
        url: effectiveUrl,
        domain: effectiveDomain,
        sensitiveFields: scan.sensitiveFields,
        sensitiveTypes: [...new Set(scan.sensitiveFields.map((f) => f.sensitiveType).filter(Boolean))],
      });
    } catch (e) {
      // console logging should never break analysis
    }
    showScanningBadge();

    try {
      // Wrap sendMessage to avoid "Extension context invalidated" errors when the
      // extension is reloaded or the page is in the middle of navigation (common
      // on SPA-style hosts like Google Forms).
      chrome.runtime.sendMessage(
        {
          type: 'ANALYZE_PAGE',
          payload: {
            // We no longer send full HTML to the model; analysis relies on
            // structured summaries instead.
            html: '',
            url: effectiveUrl,
            domain: effectiveDomain,
            forms: scan.forms,
            inputSummary: {
              sensitiveFields: scan.sensitiveFields,
              totalFields: scan.allFields.length,
              sensitiveCount: scan.sensitiveFields.length,
              sensitiveTypes: [...new Set(scan.sensitiveFields.map((f) => f.sensitiveType).filter(Boolean))],
              hasSensitiveInputs: scan.hasSensitive,
              hasLoginForm: scan.hasLoginForm,
              hasCardForm: scan.hasCardForm,
              hasCredentialForm: scan.hasCredentialForm,
              hasUsernameOnlyForm: scan.hasUsernameOnlyForm,
              hasCardLikeForm: scan.hasCardLikeForm,
              hasPaymentIframe: scan.hasPaymentIframe,
              hasAuthIframe: scan.hasAuthIframe,
              iframeSignals: scan.iframeSignals,
              hasScamLandingSignals: hasScamLandingSignals(),
            },
          },
        },
        (response) => {
          analysisInProgress = false;
          hideScanningBadge();

          try {
            if (chrome.runtime.lastError) {
              // If the background script failed, just stop quietly.
              return;
            }
          } catch {
            return;
          }

          const result = response?.result;
          if (!result) {
            return;
          }

          if (result.blocked) {
            showScamBlockPage(
              result.flags || [],
              result.blockMessage,
              result.blockTitle,
              result.riskScore,
              result.riskLevel,
              result.riskBreakdown || []
            );
            return;
          }

          if (result.flags?.length > 0) {
            showFlagOverlay(result.flags, result.riskScore, result.riskLevel);
          }
        }
      );
    } catch (e) {
      // If the extension context is invalidated mid-call, fail gracefully.
      analysisInProgress = false;
      hideScanningBadge();
    }
  }

  function scanPage() {
    const allInputs = Array.from(document.querySelectorAll('input, textarea, select'));
    const forms = Array.from(document.querySelectorAll('form'));
    const iframes = Array.from(document.querySelectorAll('iframe'));
    const sensitiveFields = [];
    const allFields = [];

    let hasPasswordField = false;
    let hasUsernameField = false;
    let hasCardAutocomplete = false;
    let hasCardLikeField = false;

    allInputs.forEach((input) => {
      if (['hidden', 'submit', 'button', 'reset', 'image'].includes(input.type)) return;

      const fieldInfo = extractFieldInfo(input);
      allFields.push(fieldInfo);
      if (fieldInfo.sensitive) sensitiveFields.push(fieldInfo);

      if (input.type === 'password') hasPasswordField = true;

      const ac = (input.getAttribute('autocomplete') || '').toLowerCase();
      if (['username', 'email'].includes(ac)) hasUsernameField = true;
      if (ac.startsWith('cc-') || ac === 'transaction-amount') hasCardAutocomplete = true;

      const textToCheck = `${fieldInfo.name} ${fieldInfo.id} ${fieldInfo.placeholder || ''} ${fieldInfo.label || ''} ${fieldInfo.autocomplete || ''}`;

      if (USERNAME_LIKE_PATTERNS.test(textToCheck) || ['email'].includes(fieldInfo.type)) {
        hasUsernameField = true;
      }
      if (CARD_LIKE_PATTERNS.test(textToCheck)) {
        hasCardLikeField = true;
      }

      if (['text', 'email'].includes(input.type) && input.closest('form')) {
        const siblingPassword = input.closest('form').querySelector('input[type="password"]');
        if (siblingPassword) hasUsernameField = true;
      }
    });

    const iframeSignals = iframes.map((iframe) => {
      const iframeText = [
        iframe.src || '',
        iframe.name || '',
        iframe.title || '',
        iframe.id || '',
        iframe.getAttribute('aria-label') || '',
      ].join(' ');

      const looksLikePayment = PAGE_LEVEL_PATTERNS.some((p) => p.test(iframeText))
        || /stripe|braintree|checkout|payment|card|pay/i.test(iframeText);
      const looksLikeAuth = AUTH_PAGE_PATTERNS.some((p) => p.test(iframeText))
        || /auth|login|signin|verify|otp|password/i.test(iframeText);

      return {
        src: iframe.src || '',
        title: iframe.title || '',
        name: iframe.name || '',
        looksLikePayment,
        looksLikeAuth,
      };
    });

    const hasPaymentIframe = iframeSignals.some((f) => f.looksLikePayment);
    const hasAuthIframe = iframeSignals.some((f) => f.looksLikeAuth);

    const formSummaries = forms.map((form) => ({
      action: form.action || effectiveUrl,
      method: form.method || 'GET',
      id: form.id,
      fieldCount: form.querySelectorAll('input, textarea, select').length,
    }));

    return {
      hasSensitive: sensitiveFields.length > 0,
      hasLoginForm: hasPasswordField,
      hasCardForm: hasCardAutocomplete,
      hasCredentialForm: hasPasswordField && hasUsernameField,
      hasUsernameOnlyForm: hasUsernameField && !hasPasswordField,
      hasCardLikeForm: hasCardLikeField,
      hasPaymentIframe,
      hasAuthIframe,
      iframeSignals,
      sensitiveFields,
      allFields,
      forms: formSummaries,
    };
  }

  function extractFieldInfo(input) {
    const name = (input.name || '').toLowerCase();
    const id = (input.id || '').toLowerCase();
    const placeholder = (input.placeholder || '').toLowerCase();
    const label = getLabel(input).toLowerCase();
    const autocomplete = (input.getAttribute('autocomplete') || '').toLowerCase();
    const type = (input.type || 'text').toLowerCase();
    const textToCheck = `${name} ${id} ${placeholder} ${label} ${autocomplete}`;

    let sensitive = false;
    let sensitiveType = null;

    if (SENSITIVE_INPUT_TYPES.includes(type)) {
      sensitive = true;
      sensitiveType = type === 'password' ? 'password' : 'phone';
    }
    if (SENSITIVE_AUTOCOMPLETE.includes(autocomplete)) {
      sensitive = true;
      sensitiveType = autocomplete;
    }
    for (const [key, pattern] of Object.entries(SENSITIVE_PATTERNS)) {
      if (pattern.test(textToCheck)) {
        sensitive = true;
        sensitiveType = key;
        break;
      }
    }

    return {
      type,
      name,
      id,
      placeholder: input.placeholder,
      label: getLabel(input),
      autocomplete,
      sensitive,
      sensitiveType,
    };
  }

  function getLabel(input) {
    // 1) Standard HTML label[for=id]
    if (input.id) {
      try {
        const label = document.querySelector(`label[for="${CSS.escape(input.id)}"]`);
        if (label && label.textContent) return label.textContent.trim();
      } catch (e) {}
    }

    // 2) Wrapped in a <label> element
    const parentLabel = input.closest('label');
    if (parentLabel && parentLabel.textContent) {
      return parentLabel.textContent.trim();
    }

    // 3) aria-label directly on the input
    const ariaLabel = input.getAttribute('aria-label');
    if (ariaLabel) return ariaLabel.trim();

    // 4) Google Forms pattern: aria-labelledby references heading divs above input
    try {
      const ariaLabelledBy = input.getAttribute('aria-labelledby');
      if (ariaLabelledBy) {
        const ids = ariaLabelledBy.split(/\s+/).filter(Boolean);
        const parts = [];
        ids.forEach((id) => {
          const el = document.getElementById(id);
          if (el && el.textContent) {
            parts.push(el.textContent.trim());
          }
        });
        if (parts.length) {
          return parts.join(' ').trim();
        }
      }
    } catch (e) {}

    // 5) Fallback: look for nearby heading / question text in container hierarchy
    try {
      let container =
        input.closest('.AgroKb') || // Google Forms question block
        input.closest('.rFrNMe') || // inner field wrapper on Forms
        input.parentElement;

      while (container) {
        // Look at previous sibling for heading-like content
        const prev = container.previousElementSibling;
        if (prev && prev.textContent) {
          const text = prev.textContent.trim();
          if (text) return text;
        }
        container = container.parentElement;
      }
    } catch (e) {}

    return '';
  }

  function showMobileAlertBanner(message) {
    if (document.getElementById('fs-mobile-banner')) return;
    const banner = document.createElement('div');
    banner.id = 'fs-mobile-banner';
    banner.innerHTML = `
      <div style="position:fixed;top:0;left:0;right:0;z-index:2147483647;background:linear-gradient(135deg,#cf352e 0%,#8b1a16 100%);color:#F9F6EE;font-family:'Georgia',serif;padding:12px 20px;display:flex;align-items:center;gap:12px;box-shadow:0 4px 20px rgba(207,53,46,0.5);border-bottom:2px solid rgba(249,246,238,0.3);">
        <div style="font-size:22px;flex-shrink:0;">📱</div>
        <div style="flex:1;">
          <div style="font-size:12px;font-weight:bold;letter-spacing:0.08em;text-transform:uppercase;opacity:0.8;margin-bottom:2px;">SherLock Mobile Alert</div>
          <div style="font-size:14px;">${escapeHtml(message || 'Your mobile device flagged this session as suspicious. Do not enter financial info.')}</div>
        </div>
        <button id="fs-banner-dismiss" style="background:rgba(255,255,255,0.2);border:1px solid rgba(255,255,255,0.4);color:#F9F6EE;padding:4px 12px;border-radius:4px;cursor:pointer;font-size:12px;flex-shrink:0;">Dismiss</button>
      </div>`;
    document.body.prepend(banner);
    document.getElementById('fs-banner-dismiss')?.addEventListener('click', () => banner.remove());
  }

  function removeMobileAlertBanner() {
    document.getElementById('fs-mobile-banner')?.remove();
  }

  function showScanningBadge() {
    if (document.getElementById('fs-scan-badge') || pageBlocked) return;
    const badge = document.createElement('div');
    badge.id = 'fs-scan-badge';
    badge.innerHTML = `
      <style>@keyframes fs-pulse{0%,100%{opacity:1}50%{opacity:0.55}}@keyframes fs-spin{to{transform:rotate(360deg)}}</style>
      <div style="position:fixed;bottom:20px;right:20px;z-index:2147483646;background:#0d031b;border:1px solid rgba(207,53,46,0.45);border-radius:8px;color:#F9F6EE;padding:9px 15px;font-family:'Georgia',serif;font-size:13px;display:flex;align-items:center;gap:10px;box-shadow:0 4px 20px rgba(0,0,0,0.5);animation:fs-pulse 1.5s infinite;">
        <div style="width:13px;height:13px;border:2px solid #cf352e;border-top-color:transparent;border-radius:50%;animation:fs-spin 0.8s linear infinite;flex-shrink:0;"></div>
        SherLock scanning…
      </div>`;
    document.body.appendChild(badge);
  }

  function hideScanningBadge() {
    document.getElementById('fs-scan-badge')?.remove();
  }

  function showScamBlockPage(flags, message, title, riskScore = null, riskLevel = null, riskBreakdown = []) {
    document.getElementById('fs-flag-overlay')?.remove();
    hideScanningBadge();
    pageBlocked = true;

    const primaryDangerFlag = (flags || []).find((f) => f.severity === 'danger') || {};
    const blockTitle = title || primaryDangerFlag.title || 'Website Blocked';
    const blockMessage = message
      || primaryDangerFlag.description
      || 'SherLock blocked this page because it appears to be a scam or phishing website.';
    const details = primaryDangerFlag.details || 'Sensitive information could be at risk on this page.';
    const riskSummary = riskScore == null ? '' : `Layered risk score: ${riskScore}/100${riskLevel ? ` (${riskLevel.toUpperCase()})` : ''}.`;
    const breakdownSummary = Array.isArray(riskBreakdown) && riskBreakdown.length
      ? riskBreakdown
        .slice()
        .sort((a, b) => Number(b?.points || 0) - Number(a?.points || 0))
        .slice(0, 3)
        .map((item) => String(item?.label || '').trim())
        .filter(Boolean)
        .join(' • ')
      : '';

    if (document.getElementById('fs-block-page')) {
      const titleEl = document.getElementById('fs-block-title');
      const msgEl = document.getElementById('fs-block-message');
      const detailsEl = document.getElementById('fs-block-details');
      const scoreEl = document.getElementById('fs-block-risk');
      const breakdownEl = document.getElementById('fs-block-breakdown');
      if (titleEl) titleEl.textContent = blockTitle;
      if (msgEl) msgEl.textContent = blockMessage;
      if (detailsEl) detailsEl.textContent = details;
      if (scoreEl) scoreEl.textContent = riskSummary;
      if (breakdownEl) breakdownEl.textContent = breakdownSummary;
      return;
    }

    document.documentElement.style.overflow = 'hidden';
    document.body.style.overflow = 'hidden';

    const overlay = document.createElement('div');
    overlay.id = 'fs-block-page';
    const dangerIcon = `
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
        <path d="M12 2l8.66 5v10L12 22l-8.66-5V7L12 2z" stroke="currentColor" stroke-width="1.8"/>
        <path d="M12 7.2v6.4" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>
        <path d="M12 17.2h.01" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"/>
      </svg>`;

    overlay.innerHTML = `
      <style>
        @keyframes fs-fadeIn { from { opacity: 0 } to { opacity: 1 } }
        @keyframes fs-riseIn { from { transform: translateY(10px); opacity: 0 } to { transform: translateY(0); opacity: 1 } }
        #fs-block-page { animation: fs-fadeIn .18s ease-out; }
        #fs-block-page .fs-card { animation: fs-riseIn .22s ease-out; }
        #fs-block-page .fs-btn:active { transform: translateY(1px); }
        #fs-block-page{color:#F9F6EE;}
        #fs-block-page, #fs-block-page *{box-sizing:border-box;color:inherit;font-family:'Lexend Deca',system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif;}
        #fs-block-page button{color:inherit;}
      </style>
      <div style="position:fixed;inset:0;z-index:2147483647;background:radial-gradient(1200px 700px at 20% 10%, rgba(207,53,46,0.22), transparent 55%), radial-gradient(900px 600px at 90% 90%, rgba(139,26,22,0.22), transparent 55%), linear-gradient(180deg,#070510 0%,#0d031b 100%);color:#F9F6EE;font-family:'Lexend Deca',system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif;display:flex;align-items:center;justify-content:center;padding:24px;">
        <div style="padding:1px;border-radius:18px;background:linear-gradient(135deg, rgba(207,53,46,0.95) 0%, rgba(139,26,22,0.95) 50%, rgba(207,53,46,0.30) 100%);box-shadow:0 24px 90px rgba(0,0,0,0.70);">
          <div class="fs-card" style="width:min(820px,96vw);background:rgba(15,10,28,0.72);border:1px solid rgba(255,255,255,0.10);border-radius:18px;box-shadow:inset 0 1px 0 rgba(255,255,255,0.06);overflow:hidden;">
          <div style="display:flex;align-items:center;gap:12px;padding:18px 18px;border-bottom:1px solid rgba(255,255,255,0.10);background:linear-gradient(135deg,#cf352e 0%,#8b1a16 100%);">
            <div style="width:44px;height:44px;border-radius:12px;background:rgba(0,0,0,0.18);border:1px solid rgba(255,255,255,0.18);display:flex;align-items:center;justify-content:center;color:#ffe2df;flex-shrink:0;">
              ${dangerIcon}
            </div>
            <div style="flex:1;min-width:0;">
              <div style="font-size:11px;letter-spacing:0.14em;text-transform:uppercase;color:rgba(255,255,255,0.86);font-weight:700;">SherLock Protection</div>
              <h1 id="fs-block-title" style="margin:4px 0 0 0;font-size:26px;line-height:1.15;letter-spacing:-0.01em;">${escapeHtml(blockTitle)}</h1>
            </div>
          </div>

          <div style="padding:18px;background:rgba(5,3,12,0.55);">
            ${riskScore == null ? '' : `<div id="fs-block-risk" style="font-size:12px;color:rgba(255,255,255,0.78);margin-bottom:12px;padding:10px 12px;border:1px solid rgba(207,53,46,0.22);border-radius:12px;background:rgba(255,255,255,0.03);">${escapeHtml(riskSummary)}</div>`}

            <div id="fs-block-message" style="font-size:15px;line-height:1.55;color:rgba(255,255,255,0.88);margin-bottom:10px;">
              ${escapeHtml(blockMessage)}
            </div>

            <div id="fs-block-details" style="font-size:13px;line-height:1.55;color:rgba(255,255,255,0.70);margin-bottom:10px;">
              ${escapeHtml(details)}
            </div>

            <div id="fs-block-breakdown" style="font-size:12px;line-height:1.55;color:rgba(255,255,255,0.58);margin-bottom:16px;">${escapeHtml(breakdownSummary)}</div>

            <div style="font-size:12px;color:rgba(255,255,255,0.66);background:rgba(255,255,255,0.04);border:1px solid rgba(255,255,255,0.08);border-radius:12px;padding:12px 14px;margin-bottom:16px;">
              Domain: ${escapeHtml(effectiveDomain)}<br>
              Advice: close this page and do not enter passwords, card numbers, banking details, or verification codes.
            </div>

            <div style="display:flex;gap:10px;flex-wrap:wrap;">
              <button class="fs-btn" id="fs-back-button" style="appearance:none;-webkit-appearance:none;background:linear-gradient(135deg,#cf352e 0%,#8b1a16 100%);color:#fff;border:none;border-radius:12px;padding:12px 16px;font-size:13px;font-weight:700;cursor:pointer;">Go Back</button>
              <button class="fs-btn" id="fs-close-tab-button" style="appearance:none;-webkit-appearance:none;background:rgba(255,255,255,0.06);color:#F9F6EE;border:1px solid rgba(255,255,255,0.14);border-radius:12px;padding:12px 16px;font-size:13px;font-weight:600;cursor:pointer;">Close Tab</button>
            </div>
          </div>
        </div>
      </div>`;

    document.documentElement.appendChild(overlay);

    document.getElementById('fs-back-button')?.addEventListener('click', () => {
      history.back();
    });

    document.getElementById('fs-close-tab-button')?.addEventListener('click', () => {
      try {
        chrome.runtime.sendMessage({ type: 'CLOSE_TAB' }, () => {
          // Ignore response; background will attempt to close the tab.
        });
      } catch (e) {
        // ignore
      }
    });
  }

  function removeScamBlockPage() {
    pageBlocked = false;
    document.getElementById('fs-block-page')?.remove();
    document.documentElement.style.overflow = '';
    document.body.style.overflow = '';
  }

  function showFlagOverlay(flags, riskScore = null, riskLevel = null) {
    if (pageBlocked) return;

    document.getElementById('fs-flag-overlay')?.remove();
    overlayVisible = true;

    const hasDanger = flags.some((f) => f.severity === 'danger');
    const accent = hasDanger ? '#cf352e' : '#e07b00';
    const accentSoft = hasDanger ? 'rgba(207,53,46,0.18)' : 'rgba(224,123,0,0.16)';

    const warningHatUrl = (() => {
      try {
        return chrome.runtime.getURL('icons/SherlockHat.png');
      } catch {
        return '';
      }
    })();

    const iconShield = `
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
        <path d="M12 2l8.66 5v10L12 22l-8.66-5V7L12 2z" stroke="currentColor" stroke-width="1.8"/>
      </svg>`;
    const iconAlert = `
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
        <path d="M12 9v4" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>
        <path d="M12 16.5h.01" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"/>
        <path d="M10.3 4.6l-8.3 14.4h20L13.7 4.6a2 2 0 0 0-3.4 0z" stroke="currentColor" stroke-width="1.6"/>
      </svg>`;
    const iconPhone = `
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
        <path d="M8.5 3.5h7A2.5 2.5 0 0 1 18 6v12a2.5 2.5 0 0 1-2.5 2.5h-7A2.5 2.5 0 0 1 6 18V6A2.5 2.5 0 0 1 8.5 3.5z" stroke="currentColor" stroke-width="1.8"/>
        <path d="M10 18.2h4" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>
      </svg>`;

    const iconByType = {
      mobile_alert: iconPhone,
      fake_site: iconShield,
      content_mismatch: iconAlert,
      layered_risk: iconAlert,
    };

    const flagsHTML = flags.map((flag) => {
      const sc = flag.severity === 'danger' ? '#cf352e' : '#e07b00';
      const icon = iconByType[flag.type] || iconAlert;
      return `
        <div style="border:1px solid rgba(255,255,255,0.10);border-left:3px solid ${sc};border-radius:12px;padding:11px 12px;margin-bottom:10px;background:rgba(255,255,255,0.03);">
          <div style="display:flex;align-items:center;gap:10px;margin-bottom:6px;">
            <div style="width:24px;height:24px;border-radius:8px;background:rgba(255,255,255,0.03);border:1px solid rgba(255,255,255,0.08);display:flex;align-items:center;justify-content:center;color:${sc};flex-shrink:0;">${icon}</div>
            <div style="flex:1;min-width:0;">
              <div style="font-size:12px;font-weight:700;color:rgba(255,255,255,0.86);letter-spacing:0.02em;">${escapeHtml(flag.title || flag.type)}</div>
            </div>
            <span style="font-size:9px;padding:2px 8px;border-radius:999px;background:${sc}26;color:${sc};border:1px solid ${sc}40;font-weight:800;text-transform:uppercase;letter-spacing:0.12em;">${escapeHtml(String(flag.severity || '').toUpperCase())}</span>
          </div>
          <div style="font-size:13px;color:rgba(255,255,255,0.78);line-height:1.5;">${escapeHtml(flag.description || '')}</div>
          ${flag.details ? `<div style="font-size:12.5px;color:rgba(255,255,255,0.62);margin-top:8px;line-height:1.55;">${escapeHtml(flag.details)}</div>` : ''}
        </div>`;
    }).join('');

    const overlay = document.createElement('div');
    overlay.id = 'fs-flag-overlay';
    const headerBg = hasDanger
      ? 'linear-gradient(135deg,#cf352e 0%,#8b1a16 100%)'
      : 'linear-gradient(135deg,#f59e0b 0%,#d97706 50%,#b45309 100%)';
    overlay.innerHTML = `
      <style>
        @keyframes fs-slideIn{from{transform:translateY(12px);opacity:0}to{transform:translateY(0);opacity:1}}
        #fs-flag-overlay{color:#F9F6EE;}
        #fs-flag-overlay, #fs-flag-overlay *{box-sizing:border-box;color:inherit;font-family:'Lexend Deca',system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif;}
        #fs-flag-overlay button{color:inherit;}
        #fs-flag-overlay .fs-card::-webkit-scrollbar{width:10px}
        #fs-flag-overlay .fs-card::-webkit-scrollbar-thumb{background:rgba(255,255,255,0.10);border-radius:999px}
      </style>
      <div class="fs-card" style="position:fixed;bottom:18px;right:18px;z-index:2147483645;width:360px;max-height:78vh;overflow-y:auto;background:radial-gradient(600px 240px at 20% 10%, ${accentSoft}, transparent 60%), linear-gradient(180deg, rgba(13,3,27,0.96) 0%, rgba(13,3,27,0.82) 100%);border:1px solid rgba(255,255,255,0.12);border-radius:16px;color:#F9F6EE;font-family:'Lexend Deca',system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif;box-shadow:0 10px 45px rgba(0,0,0,0.55);backdrop-filter:blur(10px);animation:fs-slideIn 0.22s ease-out;">
        <div style="padding:14px 14px;border-bottom:1px solid rgba(255,255,255,0.10);display:flex;align-items:center;gap:12px;background:${headerBg};">
          <div style="width:38px;height:38px;background:rgba(0,0,0,0.18);border:1px solid rgba(255,255,255,0.18);border-radius:14px;display:flex;align-items:center;justify-content:center;color:${accent};flex-shrink:0;overflow:hidden;padding:4px;">
            ${hasDanger ? iconShield : (warningHatUrl ? `<img src="${warningHatUrl}" alt="SherLock" style="width:100%;height:100%;display:block;object-fit:contain;"/>` : iconShield)}
          </div>
          <div style="flex:1;min-width:0;">
            <div style="font-size:15px;font-weight:800;letter-spacing:0.01em;font-family:'Lexend Deca',system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif;">SherLock Alert</div>
            <div style="font-size:12px;font-weight:700;color:rgba(255,255,255,0.82);">${flags.length} issue${flags.length !== 1 ? 's' : ''} detected</div>
          </div>
          <button id="fs-close-overlay" style="background:rgba(0,0,0,0.22);border:1px solid rgba(255,255,255,0.18);color:#F9F6EE;width:30px;height:30px;border-radius:12px;cursor:pointer;font-size:18px;line-height:1;flex-shrink:0;display:flex;align-items:center;justify-content:center;">×</button>
        </div>
        <div style="padding:14px;">
          ${riskScore == null ? '' : `<div style="font-size:13px;color:rgba(255,255,255,0.80);margin-bottom:12px;padding:10px 12px;border:1px solid rgba(255,255,255,0.10);border-radius:12px;background:rgba(255,255,255,0.03);">Layered risk score: <strong>${escapeHtml(String(riskScore))}/100</strong>${riskLevel ? ` • ${escapeHtml(String(riskLevel).toUpperCase())}` : ''}</div>`}
          ${flagsHTML}
          <div style="font-size:10.5px;color:rgba(255,255,255,0.45);text-align:center;margin-top:8px;">Do not enter financial information on this page</div>
        </div>
      </div>`;

    document.body.appendChild(overlay);

    const normalized = String(riskLevel || '').toLowerCase();
    if (normalized === 'warning' && warningInputProtectionEnabled) {
      lockSensitiveInputs();
      warningUnlockPending = true;
    } else {
      unlockSensitiveInputs();
      removeWarningUnlockModal();
    }

    document.getElementById('fs-close-overlay')?.addEventListener('click', () => {
      overlay.remove();
      if (warningUnlockPending && inputsLocked && warningInputProtectionEnabled && !pageBlocked) {
        showWarningUnlockModal();
      }
    });
  }

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

})();
