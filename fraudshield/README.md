# 🛡️ FraudShield Chrome Extension

Real-time financial fraud detection for your browser. Three-flag system to protect users from scammers, fake websites, and unsafe data collection.

---

## 🚦 The Three Detection Flags

### Flag 1 — 📱 Mobile Alert
Your paired mobile app sends a signal to the extension when it detects you are in a conversation with a suspected scammer who is directing you to enter financial information somewhere. The extension receives this signal continuously via polling and immediately displays a red banner warning on any website you visit.

### Flag 2 — ⚠️ Input Analysis (Content Mismatch)
The extension monitors every page for sensitive input fields. When it detects fields asking for credit card numbers, bank account details, SSNs, passwords, crypto wallet addresses, or other sensitive financial data — it sends the page HTML to Claude AI. The AI determines:
- What type of sensitive data is being collected
- Whether the domain/URL is a legitimate and appropriate place to collect that data
- Whether something like a Google Form, random domain, or unrelated website is harvesting financial credentials

### Flag 3 — 🎭 Fake Site Detection
The extension sends page HTML and URL to Claude AI to check for:
- Domain spoofing (paypa1.com, bank0famerica.com)
- Subdomain tricks (paypal.evil-site.com)
- Visual cloning of major financial brands on unrelated domains
- Homograph attacks (Unicode lookalike characters)
- URL path tricks (evil.com/paypal.com/login)

---

## 📦 Installation

1. Open Chrome and navigate to `chrome://extensions`
2. Enable **Developer Mode** (top right toggle)
3. Click **Load Unpacked**
4. Select the `fraudshield` folder
5. The FraudShield icon appears in your toolbar

---

## ⚙️ Configuration

Click the FraudShield icon → Settings (⚙) gear icon.

### Required: Anthropic API Key
- Get yours at [console.anthropic.com](https://console.anthropic.com)
- The extension uses `claude-sonnet-4-20250514` for analysis
- All analysis happens server-side via the Anthropic API

### Optional: Mobile Relay
To receive mobile alerts:
1. Deploy the relay server (see `server-mock/relay-server.js`)
2. Enter your relay server URL in settings
3. Generate or enter a pair code
4. Configure your mobile app to POST alerts to the relay

---

## 📱 Mobile Integration

### Relay Server Setup
Deploy `server-mock/relay-server.js` to any Node.js host:

```bash
npm install express cors
node relay-server.js
```

### Mobile App API
Your mobile app sends alerts to:
```
POST https://your-relay.com/alert?code=FS-XXXX
Content-Type: application/json

{
  "active": true,
  "message": "User may be directed to a fraudulent website"
}
```

To clear the alert:
```
POST https://your-relay.com/alert?code=FS-XXXX
{ "active": false }
```

The Chrome extension polls `GET /poll?code=FS-XXXX` every 5 seconds.

---

## 🏗️ Architecture

```
Chrome Extension
├── manifest.json              — Extension config
├── background/
│   ├── service-worker.js      — Orchestrator: polling, AI calls, state
│   └── ai-analyzer.js         — Claude API integration
├── content/
│   └── content.js             — Page scanner: detects inputs, shows overlays
├── popup/
│   ├── popup.html             — Extension popup UI
│   ├── popup.css              — Themed styles (#cf352e / #0d031b / #F9F6EE)
│   └── popup.js               — Popup logic
└── server-mock/
    └── relay-server.js        — Mobile relay reference server
```

### Data Flow
```
Page loads
    └─► content.js scans for sensitive inputs
        └─► Found → sends HTML + form data to service-worker
            └─► service-worker calls Claude API (ai-analyzer.js)
                ├─► Flag 2: Content mismatch analysis
                └─► Flag 3: Fake site detection
                    └─► Results sent back to content.js → overlay shown
                        └─► Badge updated on toolbar icon

Mobile app detects scam conversation
    └─► POSTs to relay server
        └─► service-worker polls relay every 5s
            └─► Broadcasts banner to all open tabs
```

---

## 🔐 Privacy

- No page content is stored. HTML is analyzed in real-time and discarded.
- API key is stored locally in Chrome's encrypted storage.
- The relay server stores only the alert state (active/inactive + message) keyed by pair code. No conversation content is transmitted.

---

## 🎨 Theme Colors
- `#cf352e` — Crimson alert red
- `#0d031b` — Deep void background
- `#F9F6EE` — Warm ivory text
