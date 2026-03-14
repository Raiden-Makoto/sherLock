import socketio # type: ignore
import eventlet # type: ignore
import torch # type: ignore
from transformers import AutoModelForCausalLM, AutoTokenizer # type: ignore
import json

# --- 1. MODEL INITIALIZATION ---
print("🚀 LOADING QWEN 2.5 (1.5B)...")
device = "mps" if torch.backends.mps.is_available() else "cuda" if torch.cuda.is_available() else "cpu"
model_id = "Qwen/Qwen2.5-1.5B-Instruct"

tokenizer = AutoTokenizer.from_pretrained(model_id)
model = AutoModelForCausalLM.from_pretrained(
    model_id, 
    torch_dtype="auto", 
    device_map=device
)
print(f"✅ ENGINE READY ON: {device.upper()}")

# --- 2. SOCKET SERVER SETUP ---
sio = socketio.Server(cors_allowed_origins='*')
app = socketio.WSGIApp(sio)

@sio.event
def connect(sid, environ):
    print(f"\n📱 CONNECTION ESTABLISHED: {sid}")

@sio.event
def analyze_call(sid, data):
    """
    Expects JSON: { "text": str, "tts_detected": bool, "artifacts": float }
    """
    transcript = data.get('text', '')
    is_tts = data.get('tts_detected', False)
    artifacts = data.get('artifacts', 0.0)
    
    print(f"\n📥 INCOMING PAYLOAD: {transcript[:60]}...")

    # --- THE MERGED BRAIN PROMPT ---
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
  "reasoning": "<1-sentence forensic breakdown>"
}}
<|im_end|>
<|im_start|>user
[TRANSCRIPT]: "{transcript}"
[TTS]: {is_tts}
[ARTIFACTS]: {artifacts}
<|im_end|>
<|im_start|>assistant
"""
    
    # Generate Response
    inputs = tokenizer(prompt, return_tensors="pt").to(device)
    outputs = model.generate(**inputs, max_new_tokens=100, temperature=0.1)
    raw_output = tokenizer.decode(outputs[0], skip_special_tokens=True).split("assistant")[-1].strip()

    # Clean up markdown formatting if the LLM adds it
    clean_json = raw_output.removeprefix("```json").removesuffix("```").strip()

    try:
        # Parse the JSON
        res = json.loads(clean_json)
        risk = res.get("risk_percent", 0)
        command = res.get("command", "CONTINUE")
        reasoning = res.get("reasoning", "No clear reasoning provided.")

        # CLI LOGGING (Color-coded for the demo)
        if risk < 40:
            print(f"🟢 [SAFE] RISK: {risk}% | CMD: {command}")
        elif risk < 75:
            print(f"🟡 [WARN] RISK: {risk}% | CMD: {command}")
        else:
            print(f"🔴 [SCAM] RISK: {risk}% | CMD: {command}")
        
        print(f"🧠 ANALYSIS: {reasoning}")

        # Emit the clean JSON object back over the socket
        sio.emit('command_response', res, room=sid)

    except json.JSONDecodeError:
        print(f"⚠️ PARSE ERROR. Raw LLM Output: {raw_output}")
        # Fallback payload so the system doesn't crash
        sio.emit('command_response', {
            "risk_percent": 0, 
            "command": "CONTINUE", 
            "reasoning": "Error parsing AI response."
        }, room=sid)

if __name__ == '__main__':
    # Running on port 3000
    eventlet.wsgi.server(eventlet.listen(('0.0.0.0', 3000)), app)