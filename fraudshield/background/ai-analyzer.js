// FraudShield — AI Analyzer
// Groq/OpenAI for content analysis; Gemini for official domain verification.

const GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions";
const GROQ_MODEL = "llama-3.3-70b-versatile";
const OPENAI_API_URL = "https://api.openai.com/v1/chat/completions";
const OPENAI_MODEL = "gpt-4.1-mini";
const GEMINI_BASE = "https://generativelanguage.googleapis.com/v1beta/models";

let cachedConfig = null;

async function getConfig() {
  if (cachedConfig) return cachedConfig;

  try {
    const url = chrome.runtime.getURL('config.json');
    const resp = await fetch(url);
    if (!resp.ok) {
      console.debug("[FraudShield] config.json not found or not readable; using empty config.");
      cachedConfig = {};
      return cachedConfig;
    }
    const raw = await resp.json();
    cachedConfig = raw || {};
    return cachedConfig;
  } catch (err) {
    console.debug("[FraudShield] Failed to load config.json:", err && err.message ? err.message : err);
    cachedConfig = {};
    return cachedConfig;
  }
}

// ─── Official Domain Verification (Gemini) ────────────────────────────────────
// Returns { isOfficial: boolean }. On error or LLM unsure, treat as not official (fail secure).
export async function verifyOfficialDomain(domain) {
  const config = await getConfig();
  const apiKey = config.gemini_api_key || null;
  const model = config.gemini_model || "gemini-1.5-flash";

  if (!apiKey) {
    console.debug("[FraudShield] No Gemini API key; treating domain as not verified official.");
    return { isOfficial: false };
  }

  const timeoutMs = 15000;
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

  const prompt = `You are a domain legitimacy checker. Answer ONLY with JSON, no other text.

Is this domain an official or well-known entity for the service it appears to represent?
Domain: ${domain}

Consider: Is it the real company/brand domain (e.g. accounts.google.com = official Google), or a lookalike/phishing domain (e.g. accounts-google-security.com)?
If you are unsure or the domain looks suspicious, answer false.

Respond with exactly: {"isOfficial": true} or {"isOfficial": false}`;

  try {
    const url = `${GEMINI_BASE}/${model}:generateContent?key=${encodeURIComponent(apiKey)}`;
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        contents: [{ role: "user", parts: [{ text: prompt }] }],
        generationConfig: {
          maxOutputTokens: 64,
          temperature: 0,
        },
      }),
      signal: controller.signal,
    });
    clearTimeout(timeoutId);

    if (!response.ok) {
      const errText = await response.text().catch(() => "");
      console.debug("[FraudShield] Gemini API error:", response.status, errText);
      return { isOfficial: false };
    }

    const data = await response.json();
    const text = data.candidates?.[0]?.content?.parts?.[0]?.text?.trim() || "";
    const clean = text.replace(/```json|```/g, "").trim();
    const parsed = JSON.parse(clean);
    const isOfficial = parsed.isOfficial === true;
    return { isOfficial };
  } catch (err) {
    clearTimeout(timeoutId);
    console.debug("[FraudShield] Gemini official-domain check failed:", err && err.message ? err.message : err);
    return { isOfficial: false };
  }
}

// ─── URL-Only Analysis (Pass 1 — fast, no HTML needed) ───────────────────────
export async function analyzeURL({ url, hostname, pathname }) {
  const prompt = `You are a URL and domain fraud detection system. Analyze this URL for signs of phishing, spoofing, or scam patterns. This check happens BEFORE the page loads, based only on the URL.

URL: ${url}
HOSTNAME: ${hostname}
PATH: ${pathname}

Check for:
1. Brand spoofing in the domain: Does it look like a known financial brand but misspelled or altered? (e.g. "paypa1.com", "secure-paypal-login.net", "bankofamerica-secure.com", "chasebank-verify.com")
2. Suspicious TLD combos: Legitimate bank domains use .com/.gov/.ca — not .xyz, .tk, .top, .club, .info for financial services
3. Subdomain abuse: Is a brand name used as a subdomain of an unrelated domain? (e.g. "paypal.com.evil.net")
4. Excessive hyphens or numbers replacing letters (0 for o, 1 for l, etc.)
5. Known phishing path patterns: /login, /verify, /confirm, /secure, /update-account combined with a suspicious domain
6. IP addresses used as domain (direct IP access to financial-looking paths)
7. Legitimate major financial domains should NOT be flagged: chase.com, paypal.com, bankofamerica.com, wellsfargo.com, tdbank.com, scotiabank.com, rbc.com, bmo.com, cibc.com, etc.

Return STRICT JSON only. Do not include markdown or extra text:
{
  "flagged": boolean,
  "severity": "safe" | "warning" | "danger",
  "spoofedBrand": "brand name if spoofed, else null",
  "title": "short title if flagged, else null",
  "description": "one sentence if flagged, else null",
  "details": "specific URL indicators that are suspicious, or null if safe"
}`;

  const response = await callModel(prompt);
  return parseJSON(response);
}

// ─── Content / Input Mismatch Analysis ───────────────────────────────────────
export async function analyzePageWithAI({ html, url, domain, inputSummary, forms }) {
  const prompt = `You are a financial fraud detection system. Analyze the following webpage and determine if there is a mismatch between what the website claims to be and what data it is collecting.

WEBSITE URL: ${url}
DOMAIN: ${domain}

STRUCTURAL FORM SIGNALS (detected by field type, not name — reliable even if names are obfuscated):
- Has login form (password field present): ${inputSummary.hasLoginForm || false}
- Has credential form (username + password): ${inputSummary.hasCredentialForm || false}
- Has card payment form (cc-* autocomplete): ${inputSummary.hasCardForm || false}

INPUT FIELDS FOUND ON PAGE:
${JSON.stringify(inputSummary, null, 2)}

FORM DETAILS:
${JSON.stringify(forms, null, 2)}

PAGE HTML SNIPPET (first 6000 chars):
${html}

Your task:
1. Based on the structural signals above, identify what type of sensitive information is being collected (login credentials, credit card, banking info, government ID, tax ID, crypto wallet seed phrase, etc.).
2. Determine whether this domain is a legitimate and appropriate place to collect that type of information.
   - Be especially strict for generic or third-party hosting domains such as Google Forms (docs.google.com, forms.gle), survey tools, document sharing platforms, and generic link shorteners. These should almost never collect banking details, passwords for other sites, 2FA/OTP codes, card numbers, government IDs, or tax IDs.
   - Example: A Google Form asking for bank logins, card numbers, SSNs, or 2FA codes should be treated as highly suspicious and likely fraudulent.
3. Flag if sensitive data is being collected on a suspicious, mismatched, or non-authoritative domain, even if the form visually looks professional or branded.
4. Legitimate major sites collecting login credentials on their own domain (e.g., bank login page on the bank's official domain) should NOT be flagged.

Return STRICT JSON only. Do not include markdown or extra text:
{
  "flagged": boolean,
  "severity": "safe" | "warning" | "danger",
  "dataTypesDetected": ["list of sensitive data types found"],
  "title": "short title if flagged, else null",
  "description": "one sentence explanation if flagged, else null",
  "details": "detailed explanation of why this is suspicious, or null if safe",
  "legitimacyAssessment": "brief assessment of whether this domain is appropriate for the data being collected"
}`;

  const response = await callModel(prompt);
  return parseJSON(response);
}

// ─── Fake Site Detection ──────────────────────────────────────────────────────
export async function detectFakeSite({ url, domain, html }) {
  const prompt = `You are a phishing and fake website detection system. Analyze this website and determine if it is a spoofed, fake, or phishing version of a legitimate website.

WEBSITE URL: ${url}
DOMAIN: ${domain}

PAGE HTML SNIPPET:
${html}

Check for:
1. Domain spoofing
2. Subdomain tricks
3. Visual cloning
4. Homograph attacks
5. URL path tricks
6. Mismatch between displayed branding in HTML and actual domain
7. Presence of login forms or financial forms on suspicious domains impersonating trusted brands

Return STRICT JSON only. Do not include markdown or extra text:
{
  "flagged": boolean,
  "severity": "safe" | "warning" | "danger",
  "spoofedBrand": "name of brand being spoofed, or null",
  "title": "short title if flagged, else null",
  "description": "one sentence explanation if flagged, else null",
  "details": "detailed technical explanation of spoofing indicators found, or null if safe",
  "confidence": "low" | "medium" | "high"
}`;

  const response = await callModel(prompt);
  return parseJSON(response);
}

// ─── Model Call ──────────────────────────────────────────────────────────────
async function callModel(prompt) {
  // Network / model failures should NEVER break the extension.
  // If anything goes wrong (including timeouts), we fall back to a "safe" result.
  const timeoutMs = 20000;
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const config = await getConfig();
    const provider = (config.provider || 'openai').toLowerCase();

    let apiKey;
    let apiUrl;
    let model;

    if (provider === 'groq') {
      apiKey = config.groq_api_key || null;
      apiUrl = config.groq_api_url || GROQ_API_URL;
      model = config.groq_model || GROQ_MODEL;
    } else {
      apiKey = config.openai_api_key || null;
      apiUrl = config.openai_api_url || OPENAI_API_URL;
      model = config.openai_model || OPENAI_MODEL;
    }

    if (!apiKey) {
      console.debug("[FraudShield] No API key configured in config.json; skipping remote analysis and treating as safe.");
      return JSON.stringify({
        flagged: false,
        severity: "safe",
        title: null,
        description: null,
        details: null,
        legitimacyAssessment: "No API key configured; skipping AI analysis.",
      });
    }

    const response = await fetch(apiUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model,
        messages: [
          {
            role: "system",
            content: "You are a cybersecurity fraud detection AI.",
          },
          {
            role: "user",
            content: prompt,
          },
        ],
        max_tokens: 1000,
        temperature: 0.1,
      }),
      signal: controller.signal,
    });

    if (!response.ok) {
      const errText = await response.text().catch(() => "");
      throw new Error(`Model API error ${response.status}: ${errText || response.statusText}`);
    }

    const data = await response.json();
    return data.choices?.[0]?.message?.content || "";
  } catch (err) {
    // Swallow DOMException AbortError / network errors and degrade gracefully.
    console.debug("[FraudShield] Model call failed, treating as safe:", err && err.message ? err.message : err);
    // Return JSON string so callers still get a valid object through parseJSON.
    return JSON.stringify({
      flagged: false,
      severity: "safe",
      title: null,
      description: null,
      details: null,
      legitimacyAssessment: "Model call failed or timed out; treating as safe.",
    });
  } finally {
    clearTimeout(timeoutId);
  }
}

// ─── Safe JSON parse ──────────────────────────────────────────────────────────
function parseJSON(text) {
  try {
    const clean = text.replace(/```json|```/g, "").trim();
    return JSON.parse(clean);
  } catch {
    console.error("[FraudShield] JSON parse failed:", text);
    return {
      flagged: false,
      severity: "safe",
      title: null,
      description: null,
      details: null,
    };
  }
}