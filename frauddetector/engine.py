import asyncio # type: ignore
import os # type: ignore
import socketio # type: ignore
import uvicorn # type: ignore
import torch # type: ignore
import json # type: ignore
import logging # type: ignore
from transformers import AutoModelForCausalLM, AutoTokenizer # type: ignore
# --- SILENCE CLUTTER ---
logging.getLogger("uvicorn.access").setLevel(logging.WARNING)

class Color:
    RESET = '\033[0m'
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    CYAN = '\033[96m'
    MAGENTA = '\033[95m'
    BOLD = '\033[1m'

# --- 1. NOTIFICATION LOGIC ---
def trigger_system_alert(command, risk, reasoning):
    """Fires a macOS notification and an audible voice alert."""
    title = "SENTINEL: " + command
    message = f"Risk: {risk}% | {reasoning}"
    
    # AppleScript for the visual pop-up
    os.system(f'osascript -e \'display notification "{message}" with title "{title}" sound name "Basso"\'')
    
    # Audible alert if it's a high-risk command
    if command in ["HANG UP", "ACTIVATE EXTENSION"]:
        # The 'say' command speaks through the system speakers
        os.system(f'say "Alert. {command}. {reasoning}" &')

# --- 2. MODEL INITIALIZATION ---
print(f"{Color.CYAN}[SYSTEM] LOADING QWEN 2.5 (3B) ON MPS...{Color.RESET}")
device = "mps" if torch.backends.mps.is_available() else "cpu"
model_id = "Qwen/Qwen2.5-3B-Instruct"

tokenizer = AutoTokenizer.from_pretrained(model_id)
model = AutoModelForCausalLM.from_pretrained(model_id, torch_dtype="auto", device_map=device)
print(f"{Color.GREEN}[SYSTEM] ENGINE ONLINE & READY{Color.RESET}")

# --- 3. SOCKET SERVER ---
sio = socketio.AsyncServer(async_mode='asgi', cors_allowed_origins='*')
app = socketio.ASGIApp(sio)

@sio.event
async def analyze_call(sid, data):
    transcript = data.get('text', '')
    is_tts = data.get('tts_detected', False)
    artifacts = data.get('artifacts', 0.0)

    prompt = f"""<|im_start|>system
You are a Fraud Detection AI. Analyze the transcript and metadata.
COMMANDS:
- "ACTIVATE EXTENSION": URL mentioned or data collection starting.
- "HANG UP": Confirmed scam, threats, or high synthetic audio risk.
- "CONTINUE": Safe human conversation.
OUTPUT STRICT JSON ONLY.
<|im_end|>
<|im_start|>user
[TRANSCRIPT]: "{transcript}" | [TTS]: {is_tts} | [ARTIFACTS]: {artifacts}
<|im_end|>
<|im_start|>assistant
"""
    
    inputs = tokenizer(prompt, return_tensors="pt").to(device)
    outputs = await asyncio.to_thread(model.generate, **inputs, max_new_tokens=100, temperature=0.1)
    raw_output = tokenizer.decode(outputs[0], skip_special_tokens=True).split("assistant")[-1].strip()

    try:
        res = json.loads(raw_output.removeprefix("```json").removesuffix("```").strip())
        cmd = res['command']
        risk = res['risk_percent']
        reason = res['reasoning']

        # 1. Print to Terminal (for the demo)
        status = f"{Color.RED}[SCAM]" if cmd == "HANG UP" else f"{Color.YELLOW}[ACTION]" if cmd == "ACTIVATE EXTENSION" else f"{Color.GREEN}[SAFE]"
        print(f"\n{status} {risk}% RISK | {reason}{Color.RESET}")

        # 2. Trigger System Alert if it's not a safe 'CONTINUE'
        if cmd != "CONTINUE":
            trigger_system_alert(cmd, risk, reason)

        # 3. Emit back to iPhone
        await sio.emit('command_response', res, to=sid)

    except:
        pass

if __name__ == '__main__':
    uvicorn.run(app, host='0.0.0.0', port=3000, log_level="error")