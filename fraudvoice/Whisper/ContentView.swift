import SwiftUI
import WhisperKit
import AVFoundation

struct ContentView: View {

    @State private var resultText = "Waiting..."
    @StateObject private var socketService = SocketService()

    @State private var whisper: WhisperKit?

    var body: some View {

        VStack {

            Text(resultText)
                .padding()

            Button("Analyze Audio") {
                Task {
                    await runWhisper()
                }
            }

        }
        .onAppear {
            socketService.connect()

            Task {
                await loadModel()
            }
        }
    }

    func loadModel() async {
        do {
            resultText = "Loading model..."

            whisper = try await WhisperKit(
                model: "openai_whisper-tiny"
            )

            resultText = "Model ready"

        } catch {
            resultText = "Model load error: \(error.localizedDescription)"
        }
    }

    func runWhisper() async {

        guard let whisper else {
            resultText = "Model not ready"
            return
        }

        guard let url = Bundle.main.url(forResource: "sample", withExtension: "mp3") else {
            resultText = "Audio not found"
            return
        }

        do {

            let asset = AVURLAsset(url: url)
            let duration = CMTimeGetSeconds(try await asset.load(.duration))

            var startTime: Double = 0
            var fullTranscript = ""

            while startTime < duration {

                let endTime = min(startTime + 10, duration)

                let chunkURL = try await exportChunk(
                    sourceURL: url,
                    start: startTime,
                    end: endTime
                )
                

                let result = try await whisper.transcribe(audioPath: chunkURL.path)

                if let text = result.first?.text {

                    fullTranscript += text + " "
                    resultText = fullTranscript

                    socketService.sendCallData(
                        transcript: text,
                        tts: false,
                        artifacts: 0.2
                    )
                }

                startTime += 10
            }

        } catch {
            resultText = "Error: \(error.localizedDescription)"
        }
    }
    
    func exportChunk(sourceURL: URL, start: Double, end: Double) async throws -> URL {

        let asset = AVURLAsset(url: sourceURL)

        let export = AVAssetExportSession(
            asset: asset,
            presetName: AVAssetExportPresetAppleM4A
        )!

        let outputURL = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString + ".m4a")

        export.outputURL = outputURL
        export.outputFileType = .m4a

        let startTime = CMTime(seconds: start, preferredTimescale: 600)
        let duration = CMTime(seconds: end - start, preferredTimescale: 600)

        export.timeRange = CMTimeRange(start: startTime, duration: duration)

        try await export.export(to: outputURL, as: .m4a)

        return outputURL
    }
}
