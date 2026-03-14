// FraudShield — AI Analyzer
// Using GPT-OSS-120B hosted OpenAI-compatible endpoint

import OpenAI from "openai";

const MODEL = "openai/gpt-oss-120b";

const client = new OpenAI({
  baseURL: "https://shift-herein-opinion-banner.trycloudflare.com/v1",
  apiKey: "EMPTY", // not required but OpenAI SDK expects a value
});


// ─── URL-Only Analysis (Pass 1 — fast, no HTML needed) ───────────────────────
export async function analyzeURL({ url, hostname, pathname }) {

  const prompt = `You are a URL and domain fraud detection system. Analyze this URL for signs of phishing, spoofing, or scam patterns. This check happens BEFORE the page loads, based only on the URL.

URL: ${url}
HOSTNAME: ${hostname}
PATH: ${pathname}

Check for:
1. Brand spoofing in the domain
2. Suspicious TLD combos
3. Subdomain abuse
4. Excessive hyphens or numbers replacing letters
5. Known phishing path patterns
6. IP addresses used as domain
7. Legitimate financial domains should NOT be flagged

Respond ONLY with JSON:
{
  "flagged": boolean,
  "severity": "safe" | "warning" | "danger",
  "spoofedBrand": "brand name or null",
  "title": "short title",
  "description": "one sentence",
  "details": "specific indicators"
}`;

  const response = await callModel(prompt);
  return parseJSON(response);
}



// ─── Content / Input Mismatch Analysis ───────────────────────────────────────
export async function analyzePageWithAI({ html, url, domain, inputSummary, forms }) {

  const prompt = `You are a financial fraud detection system.

WEBSITE URL: ${url}
DOMAIN: ${domain}

STRUCTURAL FORM SIGNALS:
Login form: ${inputSummary.hasLoginForm || false}
Credential form: ${inputSummary.hasCredentialForm || false}
Card form: ${inputSummary.hasCardForm || false}

INPUT FIELDS:
${JSON.stringify(inputSummary, null, 2)}

FORM DETAILS:
${JSON.stringify(forms, null, 2)}

PAGE HTML (first part):
${html}

Determine if sensitive data collection is legitimate.

Respond ONLY with JSON:
{
  "flagged": boolean,
  "severity": "safe" | "warning" | "danger",
  "dataTypesDetected": [],
  "title": "short title",
  "description": "one sentence",
  "details": "why suspicious",
  "legitimacyAssessment": "brief explanation"
}`;

  const response = await callModel(prompt);
  return parseJSON(response);
}



// ─── Fake Site Detection ─────────────────────────────────────────────────────
export async function detectFakeSite({ url, domain, html }) {

  const prompt = `You are a phishing and fake website detection system.

URL: ${url}
DOMAIN: ${domain}

HTML SNIPPET:
${html}

Detect spoofing or impersonation.

Respond ONLY with JSON:
{
  "flagged": boolean,
  "severity": "safe" | "warning" | "danger",
  "spoofedBrand": "brand or null",
  "title": "short title",
  "description": "one sentence",
  "details": "technical indicators",
  "confidence": "low" | "medium" | "high"
}`;

  const response = await callModel(prompt);
  return parseJSON(response);
}



// ─── Model Call ──────────────────────────────────────────────────────────────
async function callModel(prompt) {

  const completion = await client.chat.completions.create({
    model: MODEL,
    messages: [
      {
        role: "system",
        content: "You are a cybersecurity fraud detection AI."
      },
      {
        role: "user",
        content: prompt
      }
    ],
    temperature: 0.1,
    max_tokens: 1000
  });

  return completion.choices?.[0]?.message?.content || "";
}



// ─── Safe JSON parse ─────────────────────────────────────────────────────────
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
      details: null
    };
  }
}