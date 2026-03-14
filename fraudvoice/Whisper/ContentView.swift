import SwiftUI
import WhisperKit

struct ContentView: View {

    @State private var resultText = "Waiting..."
    @StateObject private var socketService = SocketService()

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
        }
    }

    func runWhisper() async {

        do {

            let whisper = try await WhisperKit(
                model: "openai_whisper-tiny"
            )

            guard let url = Bundle.main.url(forResource: "sample", withExtension: "mp3") else {
                resultText = "Audio not found"
                return
            }

            let result = try await whisper.transcribe(audioPath: url.path)

            if let text = result.first?.text {

                resultText = text

                socketService.sendCallData(
                    transcript: text,
                    tts: false,
                    artifacts: 0.2
                )
            }

        } catch {
            resultText = "Error: \(error.localizedDescription)"
        }
    }
}
