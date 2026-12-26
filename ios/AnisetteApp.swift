import Anisette
import SwiftUI

@main
struct AnisetteApp: App {
    var body: some Scene {
        WindowGroup {
            ServerView()
        }
    }
}

private struct ServerView: View {
    @Environment(\.scenePhase) private var phase
    @StateObject private var controller = ServerController()

    var body: some View {
        VStack(spacing: 16) {
            Text("Anisette").font(.title)
            Text(controller.message).textSelection(.enabled)
            Button(!controller.running ? "Start server" : "Stop server") {
                if !controller.running {
                    controller.start()
                } else {
                    controller.stop()
                }
            }
            .buttonStyle(.borderedProminent)
            Text("Keep this app in the foreground. The server stops when the app enters the background.")
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
        .padding()
        .onChange(of: phase) { newPhase in
            if newPhase == .background {
                controller.stop()
            }
        }
        .onDisappear { controller.stop() }
    }
}

@MainActor
private final class ServerController: ObservableObject {
    @Published private(set) var message = "Stopped"
    private var server: OpaquePointer?
    var running: Bool { server != nil }

    func start() {
        do {
            let directory = try FileManager.default.url(
                for: .applicationSupportDirectory, in: .userDomainMask,
                appropriateFor: nil, create: true
            ).appendingPathComponent("Anisette", isDirectory: true)
            server = directory.path.withCString { anisette_start($0) }
            message = !running ? "Could not start the server on port 6969." : "http://127.0.0.1:6969"
        } catch {
            message = error.localizedDescription
        }
    }

    func stop() {
        if let handle = server {
            server = nil
            anisette_stop(handle)
        }
        message = "Stopped"
    }
}
