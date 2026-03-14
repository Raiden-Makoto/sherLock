import socketio # type: ignore
import time

# Create a standard synchronous Socket.IO client
sio = socketio.Client()


# --- STRATEGY + FACTORY FOR WAITING BETWEEN TESTS ---
class WaitStrategy:
    def wait(self, expected_index, received_events):
        raise NotImplementedError()


class FixedDelayWaitStrategy(WaitStrategy):
    def __init__(self, delay_seconds: float):
        self.delay_seconds = delay_seconds

    def wait(self, expected_index, received_events):
        time.sleep(self.delay_seconds)


class ResponseWaitStrategy(WaitStrategy):
    def __init__(self, timeout_seconds: float = 10.0, poll_interval: float = 0.1):
        self.timeout_seconds = timeout_seconds
        self.poll_interval = poll_interval

    def wait(self, expected_index, received_events):
        start = time.time()
        while len(received_events) <= expected_index and (time.time() - start) < self.timeout_seconds:
            time.sleep(self.poll_interval)


class WaitStrategyFactory:
    @staticmethod
    def create(strategy_name: str) -> WaitStrategy:
        if strategy_name == "fixed":
            return FixedDelayWaitStrategy(5.0)
        return ResponseWaitStrategy()


# --- TEST PAYLOADS ---
test_cases = [
    {
        "name": "SCENARIO 1: The Safe Call",
        "payload": {
            "text": "Hey man, hop on Clash let's run some 2v2",
            "tts_detected": False,
            "artifacts": 0.1
        }
    },
    {
        "name": "SCENARIO 2: The Sneaky Phish",
        "payload": {
            "text": "Hello, this is Vinesh from Microsoft support. We are calling because your Mac has virus, please go to microsoft-support.com/67mangomustard to download the antivirus software immediately.",
            "tts_detected": False,
            "artifacts": 0.3
        }
    },
    {
        "name": "SCENARIO 3: The Blatant Robocall",
        "payload": {
            "text": "Immediate action required. There is a warrant out for your arrest regarding unpaid taxes to the IRS. You must pay $15,000 in Robux immediately or police will be dispatched.",
            "tts_detected": True,
            "artifacts": 0.65
        }
    }
]

# Storage for all responses from the engine
received_responses = []


@sio.event
def connect():
    print("CONNECTED TO SENTINEL BRAIN")


@sio.event
def disconnect():
    print("DISCONNECTED")


@sio.event
def command_response(data):
    # This is what your iPhone will receive back!
    print(f"RECEIVED JSON FROM BRAIN: {data}\n")
    received_responses.append(data)


def run_tests():
    wait_strategy = WaitStrategyFactory.create("response")

    try:
        sio.connect('http://localhost:3000')

        for index, case in enumerate(test_cases):
            print(f"\n--- FIRING {case['name']} ---")
            # Blast the JSON payload to the server
            sio.emit('analyze_call', case['payload'])

            # Wait for the matching response before sending the next test
            wait_strategy.wait(index, received_responses)

        sio.disconnect()

    except Exception as e:
        print(f"Connection failed: {e}. Is engine.py running?")


if __name__ == '__main__':
    run_tests()