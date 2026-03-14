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


def trigger_system_alert(command, risk, reasoning):
    """Fires a macOS notification with sound (display only, no voice announcement)."""
    title = "FRAUD DETECTED: " + command
    message = f"Risk: {risk}% | {reasoning}"
    os.system(f'osascript -e \'display notification "{message}" with title "{title}" sound name "Basso"\'')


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

GUARDRAILS (obey strictly):
- Empty transcript, silence, or very short input (e.g. a single word like "you", "yes", "ok") is NOT enough to conclude scam. Default to CONTINUE with low risk.
- Do NOT treat silence or minimal speech as evidence of TTS. TTS/artifacts flags are only meaningful when there is substantial spoken content to analyze.
- Only output HANG UP when the transcript contains clear scam indicators: URLs, requests for passwords/payment/SIN, extortion language, or multiple suspicious phrases in a substantive sentence. Single common words are never by themselves scam.

LOGIC:
1. "HANG UP": Only when transcript has real content AND clear scam/extortion/URL/sensitive-data language, or strong TTS+artifacts with substantive suspicious speech.
2. "CONTINUE": Default choice for silence, single words, short filler, or normal conversation with no concrete scam cues.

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
            trigger_system_alert(command, risk, reasoning)

        await sio.emit('command_response', res, to=sid)

    except Exception:
        # Silently handle parse errors to keep the CLI clean
        await sio.emit('command_response', {"risk_percent": 0, "command": "CONTINUE", "reasoning": "Error parsing response."}, to=sid)

if __name__ == '__main__':
    # log_config=None or passing a custom config silences the startup banners
    uvicorn.run(app, host='0.0.0.0', port=3000, log_level="warning")