// FraudShield — Mobile Relay Server (Reference Implementation)
// A simple Express.js server that acts as the bridge between the mobile app
// and the Chrome extension.
//
// Deploy this anywhere (Heroku, Railway, Render, VPS, etc.)
// Then point your Chrome extension settings to this URL.
//
// Install: npm install express cors
// Run:     node relay-server.js

const express = require('express');
const cors = require('cors');
const app = express();

app.use(cors());
app.use(express.json());

// In-memory store: { [pairCode]: { active, message, timestamp } }
const alerts = {};

// ─── POST /alert — Mobile app sends an alert ──────────────────────────────────
// Called by your mobile app when it detects a scam conversation
// Body: { "active": true, "message": "User seems to be directed to a fake site" }
app.post('/alert', (req, res) => {
  const { code } = req.query;
  const { active, message } = req.body;

  if (!code) return res.status(400).json({ error: 'Missing pair code' });

  alerts[code] = {
    active: Boolean(active),
    message: message || '',
    timestamp: Date.now(),
  };

  console.log(`[Alert] Code: ${code} | Active: ${active} | Message: ${message}`);
  res.json({ success: true });
});

// ─── GET /poll — Chrome extension polls for alerts ────────────────────────────
// The extension hits this every 5 seconds
app.get('/poll', (req, res) => {
  const { code } = req.query;
  if (!code) return res.status(400).json({ error: 'Missing pair code' });

  const alert = alerts[code] || { active: false, message: '' };

  // Auto-expire alerts older than 10 minutes
  if (alert.timestamp && Date.now() - alert.timestamp > 10 * 60 * 1000) {
    delete alerts[code];
    return res.json({ alert: { active: false } });
  }

  res.json({ alert });
});

// ─── DELETE /alert — Clear an alert ──────────────────────────────────────────
app.delete('/alert', (req, res) => {
  const { code } = req.query;
  if (!code) return res.status(400).json({ error: 'Missing pair code' });
  delete alerts[code];
  res.json({ success: true });
});

// ─── GET /health — Health check ───────────────────────────────────────────────
app.get('/health', (req, res) => res.json({ status: 'ok', uptime: process.uptime() }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`FraudShield Relay Server running on port ${PORT}`);
  console.log('');
  console.log('Endpoints:');
  console.log('  POST   /alert?code=FS-XXXX   — Send alert from mobile app');
  console.log('  GET    /poll?code=FS-XXXX    — Extension polls this');
  console.log('  DELETE /alert?code=FS-XXXX   — Clear alert');
  console.log('  GET    /health               — Health check');
});
