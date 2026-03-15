import Foundation
import AVFoundation
import WhisperKit
import CoreML
import Accelerate
import SocketIO

class SentinelBridge {
    private let audioEngine = AVAudioEngine()
    private var whisper: WhisperKit?
    private var audioBuffer = [Float]()
    
    // Whisper MUST have 16kHz. 160,000 samples = 10 seconds.
    private let targetRate: Double = 16000
    private let windowSize: Int = 16000 * 15

    private let manager = SocketManager(socketURL: URL(string: "http://127.0.0.1:3000")!, config: [.log(false)])
    private var socket: SocketIOClient!

    init() {
        socket = manager.defaultSocket
        socket.on(clientEvent: .connect) { _, _ in print("✅ Network Pipeline Ready") }
        socket.connect()
    }

    func start() async {
        // 1. HARD PERMISSION CHECK
        if #available(macOS 14.0, *) {
            let status = AVCaptureDevice.authorizationStatus(for: .audio)
            if status != .authorized {
                print("❌ [PERMISSION ERROR] Mic access denied. Go to System Settings > Privacy > Microphone.")
                // Note: In a CLI, you often have to run this from Terminal to get the prompt.
            }
        }

        print("🎙️ Initializing WhisperKit...")
        whisper = try? await WhisperKit(model: "medium")
        print("✅ WhisperKit Ready.")

        let inputNode = audioEngine.inputNode
        let sourceFormat = inputNode.inputFormat(forBus: 0)
        
        // 2. Setup Explicit Converter (Hardware Rate -> 16kHz)
        let targetFormat = AVAudioFormat(standardFormatWithSampleRate: targetRate, channels: 1)!
        guard let converter = AVAudioConverter(from: sourceFormat, to: targetFormat) else {
            print("❌ [FATAL] Could not create rate converter.")
            return
        }

        inputNode.installTap(onBus: 0, bufferSize: 4096, format: sourceFormat) { buffer, _ in
            let inputFrameCount = Double(buffer.frameLength)
            let outputFrameCount = Int(ceil(inputFrameCount * (self.targetRate / sourceFormat.sampleRate)))
            
            guard let outBuffer = AVAudioPCMBuffer(pcmFormat: targetFormat, frameCapacity: AVAudioFrameCount(outputFrameCount)) else { return }
            
            var error: NSError?
            converter.convert(to: outBuffer, error: &error) { _, outStatus in
                outStatus.pointee = .haveData
                return buffer
            }

            if let channelData = outBuffer.floatChannelData?[0] {
                let frames = Array(UnsafeBufferPointer(start: channelData, count: Int(outBuffer.frameLength)))
                self.audioBuffer.append(contentsOf: frames)
            }

            // Trigger every 10s of 16kHz audio
            if self.audioBuffer.count >= self.windowSize {
                let chunk = Array(self.audioBuffer.prefix(self.windowSize))
                self.audioBuffer.removeAll(keepingCapacity: true)

                Task.detached(priority: .userInitiated) {
                    var options = DecodingOptions()
                    options.temperature = 0.0
                    options.suppressBlank = true

                    if let result = try? await self.whisper?.transcribe(audioArray: chunk, decodeOptions: options) {
                        let text = result.first?.text.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                        if !text.isEmpty && !text.lowercased().contains("silence") {
                            print("\n[TRANSCRIPT] \(text)")
                            self.socket.emit("analyze_call", ["text": text])
                        }
                    }
                }
            }
        }

        do {
            try audioEngine.start()
            print("🚀 SENTINEL ACTIVE: Capturing at \(sourceFormat.sampleRate)Hz -> Resampling to 16kHz.")
        } catch {
            print("❌ [ERROR] Engine start failed: \(error.localizedDescription)")
        }
    }
}

let bridge = SentinelBridge()
Task { await bridge.start() }
RunLoop.main.run()
