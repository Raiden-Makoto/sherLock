import asyncio # type: ignore
import socketio # type: ignore
import uvicorn # type: ignore
import torch # type: ignore
import json # type: ignore
from transformers import AutoModelForCausalLM, AutoTokenizer # type: ignore

# --- ANSI COLOR CODES ---
class Color:
    RESET = '\033[0m'
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    CYAN = '\033[96m'
    MAGENTA = '\033[95m'
    BOLD = '\033[1m'

# --- 1. MODEL INITIALIZATION ---
print(f"{Color.CYAN}[SYSTEM] LOADING QWEN 2.5 (1.5B)...{Color.RESET}")
device = "mps" if torch.backends.mps.is_available() else "cuda" if torch.cuda.is_available() else "cpu"
model_id = "Qwen/Qwen2.5-1.5B-Instruct"

tokenizer = AutoTokenizer.from_pretrained(model_id)
model = AutoModelForCausalLM.from_pretrained(
    model_id, 
    torch_dtype="auto", 
    device_map=device
)
print(f"{Color.GREEN}[SYSTEM] ENGINE READY ON: {device.upper()}{Color.RESET}")

# --- 2. ASYNC SOCKET SERVER SETUP ---
sio = socketio.AsyncServer(async_mode='asgi', cors_allowed_origins='*')
app = socketio.ASGIApp(sio)

def highlight_text(text, phrases):
    """Wraps suspicious phrases in ANSI Red for CLI display."""
    highlighted = text
    for phrase in phrases:
        if phrase and phrase in highlighted:
            highlighted = highlighted.replace(phrase, f"{Color.RED}{Color.BOLD}{phrase}{Color.RESET}")
    return highlighted

@sio.event
async def connect(sid, environ):
    print(f"\n{Color.CYAN}[NETWORK] CONNECTION ESTABLISHED: {sid}{Color.RESET}")

@sio.event
async def analyze_call(sid, data):
    transcript = data.get('text', '')
    is_tts = data.get('tts_detected', False)
    artifacts = data.get('artifacts', 0.0)
    
    print(f"\n{Color.BOLD}[NETWORK] INCOMING PAYLOAD RECEIVED{Color.RESET}")

    prompt = f"""<|im_start|>system
You are a Forensic Linguist and Fraud Detection Expert analyzing a live call.
Analyze the transcript and audio metadata for psychological manipulation, technical anomalies, and known scam patterns.

CRITERIA & RED FLAGS:
1. Authority & Power: Impersonating CRA, IRS, Amazon, Bank Fraud Dept, Police, etc.
2. Cognitive Load: Urgency ("Immediate action required", "Act now", "Account terminated").
3. Payment/Info Extraction: Demanding Gift cards, Bitcoin, Wire transfer, SIN, PIN, or remote access.
4. Technical Mismatch: If 'TTS Detected' is True, it's likely a robocall. If 'Spectral Artifacts' > 0.6, it's synthetic/VOIP. Both drastically increase risk.

OUTPUT ONLY VALID JSON:
{{
  "risk_percent": <int 0-100>,
  "command": "<CONTINUE | HANG UP | USE LAPTOP>",
  "reasoning": "<1-sentence forensic breakdown>",
  "suspicious_phrases": ["<exact quote from transcript>", "<another exact quote>"]
}}
<|im_end|>
<|im_start|>user
[TRANSCRIPT]: "{transcript}"
[TTS]: {is_tts}
[ARTIFACTS]: {artifacts}
<|im_end|>
<|im_start|>assistant
"""
    
    def generate():
        inputs = tokenizer(prompt, return_tensors="pt").to(device)
        outputs = model.generate(**inputs, max_new_tokens=150, temperature=0.1)
        return tokenizer.decode(outputs[0], skip_special_tokens=True).split("assistant")[-1].strip()

    raw_output = await asyncio.to_thread(generate)
    clean_json = raw_output.removeprefix("```json").removesuffix("```").strip()

    try:
        res = json.loads(clean_json)
        risk = res.get("risk_percent", 0)
        command = res.get("command", "CONTINUE")
        reasoning = res.get("reasoning", "No clear reasoning provided.")
        sus_phrases = res.get("suspicious_phrases", [])

        # Format the CLI Output
        if risk < 40:
            status_color = Color.GREEN
            status_tag = "[SAFE]"
        elif risk < 75:
            status_color = Color.YELLOW
            status_tag = "[WARN]"
        else:
            status_color = Color.RED
            status_tag = "[SCAM]"

        # Highlight the original transcript for the terminal
        colored_transcript = highlight_text(transcript, sus_phrases)
        
        print(f"{Color.BOLD}TRANSCRIPT:{Color.RESET} {colored_transcript}")
        
        if artifacts > 0.6 or is_tts:
            print(f"{Color.MAGENTA}[METADATA ALERT] TTS: {is_tts} | Artifacts: {artifacts}{Color.RESET}")

        print(f"{status_color}{Color.BOLD}{status_tag} RISK: {risk}% | CMD: {command}{Color.RESET}")
        print(f"{Color.CYAN}ANALYSIS:{Color.RESET} {reasoning}")

        # Emit the clean JSON object back to the client
        await sio.emit('command_response', res, to=sid)

    except json.JSONDecodeError:
        print(f"{Color.RED}[ERROR] PARSE FAILED. Raw Output:{Color.RESET}\n{raw_output}")
        await sio.emit('command_response', {
            "risk_percent": 0, 
            "command": "CONTINUE", 
            "reasoning": "Error parsing AI response.",
            "suspicious_phrases": []
        }, to=sid)

if __name__ == '__main__':
    uvicorn.run(app, host='0.0.0.0', port=3000)