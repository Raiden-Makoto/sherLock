//
//  SocketService.swift
//  Whisper
//
//  Created by Paniz on 2026-03-14.
//

import Foundation
import Combine
import SocketIO

class SocketService: ObservableObject {

    private let manager = SocketManager(
        socketURL: URL(string: "http://192.168.1.15:5000")!,
        config: [.log(true), .compress]
    )

    lazy var socket = manager.defaultSocket

    func connect() {
        socket.connect()
    }

    func sendCallData(transcript: String, tts: Bool, artifacts: Float) {

        let payload: [String: Any] = [
            "text": transcript,
            "tts_detected": tts,
            "artifacts": artifacts
        ]

        print("Sending:", payload)

        socket.emit("analyze_call", payload)
    }
}
