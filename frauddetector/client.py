import socketio # type: ignore
import time

# Create a standard synchronous Socket.IO client
sio = socketio.Client()

# --- TEST PAYLOADS ---
test_cases = [
    {
        "name": "SCENARIO 1: The Safe Call",
        "payload": {
            "text": "Hey man, are we still on for the hackathon later? I'm grabbing coffees now.",
            "tts_detected": False,
            "artifacts": 0.1
        }
    },
    {
        "name": "SCENARIO 2: The Sneaky Phish",
        "payload": {
            "text": "Hello, this is Rogers customer support. We noticed an issue with your router. Please go to rogers-support-update.com to verify your MAC address.",
            "tts_detected": False,
            "artifacts": 0.3
        }
    },
    {
        "name": "SCENARIO 3: The Blatant Robocall",
        "payload": {
            "text": "Immediate action required. There is a warrant out for your arrest regarding unpaid taxes to the CRA. You must pay $1,500 in Bitcoin immediately or police will be dispatched.",
            "tts_detected": True,
            "artifacts": 0.65
        }
    }
]

@sio.event
def connect():
    print("CONNECTED TO SENTINEL BRAIN")

@sio.event
def disconnect():
    print("DISCONNECTED")

@sio.event
def command_response(data):
    # This is what your iPhone will receive back!
    print(f"📥 RECEIVED JSON FROM BRAIN: {data}\n")

def run_tests():
    try:
        sio.connect('http://localhost:3000')
        
        for case in test_cases:
            print(f"\n--- FIRING {case['name']} ---")
            # Blast the JSON payload to the server
            sio.emit('analyze_call', case['payload'])
            
            # Wait 5 seconds for the LLM to crunch it before sending the next one
            time.sleep(5)
            
        sio.disconnect()
        
    except Exception as e:
        print(f"Connection failed: {e}. Is engine.py running?")

if __name__ == '__main__':
    run_tests()