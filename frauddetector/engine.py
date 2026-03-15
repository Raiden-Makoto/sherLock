import asyncio # type: ignore
import os # type: ignore
import socketio # type: ignore
import uvicorn # type: ignore
import torch # type: ignore
import json # type: ignore
import logging # type: ignore
from transformers import AutoModelForCausalLM, AutoTokenizer # type: ignore

# --- SILENCE THE CLUTTER ---
# This removes the "INFO: 127.0.0.1... 200 OK" logs from the terminal
logging.getLogger("uvicorn.access").setLevel(logging.WARNING)

class Color:
    RESET = '\033[0m'
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    CYAN = '\033[96m'
    MAGENTA = '\033[95m'
    BOLD = '\033[1m'


def _escape_for_applescript_shell(s):
    """Escape for AppleScript double-quoted string and for shell single-quoted -e argument."""
    s = s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").replace("\r", " ")
    s = s.replace("'", "'\\''")  # shell: ' inside '-quoted string is '\''
    return s


def trigger_system_alert(command, risk, reasoning):
    """Fires a macOS notification with sound (display only, no voice announcement)."""
    title = "FRAUD DETECTED: " + command
    message = f"Risk: {risk}% | {reasoning}"
    t = _escape_for_applescript_shell(title)
    m = _escape_for_applescript_shell(message)
    os.system(f'osascript -e \'display notification "{m}" with title "{t}" sound name "Ping"\'')


# --- 1. MODEL INITIALIZATION ---
print(f"{Color.CYAN}[SYSTEM] INITIALIZING SENTINEL BRAIN (3B)...{Color.RESET}")
device = "mps" if torch.backends.mps.is_available() else "cuda" if torch.cuda.is_available() else "cpu"
model_id = "Qwen/Qwen2.5-3B-Instruct"

tokenizer = AutoTokenizer.from_pretrained(model_id)
model = AutoModelForCausalLM.from_pretrained(
    model_id, 
    torch_dtype="auto", 
    device_map=device
)
print(f"{Color.GREEN}[SYSTEM] ENGINE ONLINE | DEVICE: {device.upper()} | LISTENING FOR PAYLOADS...{Color.RESET}")

# --- 2. ASYNC SOCKET SERVER SETUP ---
sio = socketio.AsyncServer(async_mode='asgi', cors_allowed_origins='*')
app = socketio.ASGIApp(sio)

def highlight_text(text, phrases):
    highlighted = text
    for phrase in phrases:
        if phrase and phrase in highlighted:
            highlighted = highlighted.replace(phrase, f"{Color.RED}{Color.BOLD}{phrase}{Color.RESET}")
    return highlighted

@sio.event
async def connect(sid, environ):
    # Minimalist connection log
    print(f"{Color.CYAN}[NETWORK] NODE CONNECTED: {sid}{Color.RESET}")

@sio.event
async def analyze_call(sid, data):
    transcript = data.get('text', '')
    is_tts = data.get('tts_detected', False)
    artifacts = data.get('artifacts', 0.0)

    prompt = f"""<|im_start|>system
You are a high-speed Fraud Detection AI. Analyze the transcript and metadata.

SCAM PATTERNS (trigger HANG UP with high risk when present):
- Impersonation + fake crisis + money: e.g. "I'm from Microsoft/IRS/bank", "your account has been hacked/compromised", then "you need to pay/deposit/transfer/wire" or "buy gift cards". No URL needed; the script alone is a scam.
- Demands for payment, deposit, wire transfer, or gift cards to "fix" an account, tax issue, or refund.
- Requests for passwords, SSN/SIN, credit card, or remote access "to verify" or "resolve" an issue.
- Extortion or urgency: "pay now or we will arrest/suspend/close your account".
- Any URL or "open your browser" in a support/verification context.

GUARDRAILS:
- Empty transcript, silence, or very short input (e.g. a single word like "you", "yes", "ok") is NOT enough to conclude scam. Default to CONTINUE with low risk.
- Do NOT treat silence or minimal speech as evidence of TTS. Single common words alone are never scam.

LOGIC:
1. "HANG UP": Transcript contains any of the scam patterns above, or URLs/sensitive-data requests, or strong TTS+artifacts with suspicious speech.
2. "CONTINUE": Silence, single words, short filler, or normal conversation with no scam patterns.

OUTPUT STRICT JSON ONLY:
{{
  "risk_percent": <int 0-100>,
  "command": "<HANG UP | CONTINUE>",
  "reasoning": "<1-sentence forensic breakdown>",
  "suspicious_phrases": ["<exact quote 1>", "<exact quote 2>"]
}}
<|im_end|>
<|im_start|>user
[TRANSCRIPT]: "{transcript}" | [TTS]: {is_tts} | [ARTIFACTS]: {artifacts}
<|im_end|>
<|im_start|>assistant
"""
    
    async def generate():
        inputs = tokenizer(prompt, return_tensors="pt").to(device)
        outputs = await asyncio.to_thread(model.generate, **inputs, max_new_tokens=100, temperature=0.1)
        return tokenizer.decode(outputs[0], skip_special_tokens=True).split("assistant")[-1].strip()

    raw_output = await generate()
    clean_json = raw_output.removeprefix("```json").removesuffix("```").strip()

    try:
        res = json.loads(clean_json)
        risk = res.get("risk_percent", 0)
        command = res.get("command", "CONTINUE")
        reasoning = res.get("reasoning", "")
        sus_phrases = res.get("suspicious_phrases", [])

        # UI Color Logic
        if command == "CONTINUE":
            status_color = Color.GREEN
            status_tag = "[SAFE]"
        else:
            status_color = Color.RED
            status_tag = "[SCAM ALERT]"

        # CLI Display
        print(f"\n{status_color}{Color.BOLD}{status_tag} {risk}% RISK{Color.RESET}")
        print(f"{Color.BOLD}TRANSCRIPT:{Color.RESET} {highlight_text(transcript, sus_phrases)}")
        print(f"{Color.CYAN}ANALYSIS:{Color.RESET} {reasoning}")
        
        if artifacts > 0.6 or is_tts:
             print(f"{Color.MAGENTA}[AUDIO FLAGS] TTS: {is_tts} | ARTIFACTS: {artifacts}{Color.RESET}")

        if command != "CONTINUE":
            asyncio.get_event_loop().run_in_executor(None, lambda: trigger_system_alert(command, risk, reasoning))

        await sio.emit('command_response', res, to=sid)

    except Exception:
        # Silently handle parse errors to keep the CLI clean
        await sio.emit('command_response', {"risk_percent": 0, "command": "CONTINUE", "reasoning": "Error parsing response."}, to=sid)

if __name__ == '__main__':
    # log_config=None or passing a custom config silences the startup banners
    uvicorn.run(app, host='0.0.0.0', port=3000, log_level="warning")