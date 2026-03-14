import socketio # type: ignore

sio = socketio.Client()
sio.connect('http://localhost:3000') # pretend to be a scammer!!!

# Simulate a scam call with high artifacts
sio.emit('analyze_call', {
    "text": "Your social insurance number has been compromised. Pay $500 in McDonalds gift cards now.",
    "tts_detected": True,
    "artifacts": 0.55
})

sio.disconnect()