# Anisette v3 server

This server implements the [Anisette v3 protocol](https://github.com/Dadoum/anisette-v3-server) using [PortableADI](https://tangled.org/dadoum.zone/antarctic/tree/main/mac-adi-for-everywhere).

## Run natively

Choose the executable for the host CPU. ARM here means 64-bit ARM (AArch64). On Linux and macOS, run the following commands from the directory containing the downloaded file. On Windows use PowerShell.

| Host | Start command |
| --- | --- |
| Apple silicon Mac | `./anisette-macos-arm64` |
| Intel Mac (x86-64) | `./anisette-macos-x86_64` |
| Linux ARM64 | `./anisette-linux-arm64` |
| Linux x86-64 | `./anisette-linux-x86_64` |
| Windows ARM64 | `.\anisette-windows-arm64.exe` |
| Windows x86-64 | `.\anisette-windows-x86_64.exe` |

If a download lost its executable bit, run `chmod +x` with the filename on macOS or Linux. The default URL is `http://127.0.0.1:6969`. Open `http://127.0.0.1:6969/v3/client_info` to see the active profile. Stop with Ctrl-C.

## Client profile

Every platform serves the same fixed [iloader](https://github.com/nab138/iloader/blob/08e70ac62884192c762ca3c930ca48624575b71f/src-tauri/src/account.rs) and [isideload](https://github.com/nab138/isideload/blob/7be689364efb775ac95dc2cc742a96b6e8acaee1/isideload/src/anisette/remote_v3/mod.rs) profile. The model, OS version, build and user agent are public constants. The server and Docker launcher skip host detection and ignore Mac profile environment variables. Existing commands with `--fallback` still work.

## iPhone and iPad (experimental)

The iOS build is a static library for an app. It runs on the device at `http://127.0.0.1:6969`. The [SwiftUI example](ios/AnisetteApp.swift) starts it on demand and stops it when the app enters the background. This suits an embedded client or foreground testing. For iLoader on another device or continuous hosting, use a desktop or Linux server.

1. On a Mac with Xcode and rustup, run `sh ios/build.sh` to create `target/Anisette.xcframework`. Alternatively unpack `anisette-ios-arm64.zip` for the prebuilt framework and Swift file.
2. Create an iOS SwiftUI app in Xcode targeting iOS 16 or later. Replace the template app entry point with `AnisetteApp.swift`. Add `Anisette.xcframework` to the app target under **Frameworks, Libraries, and Embedded Content** and choose **Do Not Embed** because it is static.
3. Select an ARM64 device or Apple silicon simulator. For a physical device select your signing team. Run the app, tap **Start server** and inspect `http://127.0.0.1:6969/v3/client_info` from the host app while it is active.

The server uses the app's private Application Support directory. The iOS build uses the platform TLS stack. The [C header](ios/Headers/Anisette.h) exposes start and stop functions for integration into an existing app. A successful start returns an opaque handle. Stop that handle exactly once.

## Build from source

Use stable Rust and Cargo. On Windows install the Windows build tools for your architecture.

```sh
cargo run --release --locked
```

To build for an Intel Mac from Apple silicon with rustup and the macOS SDK:

```sh
rustup target add x86_64-apple-darwin
cargo build --release --locked --target x86_64-apple-darwin
cp target/x86_64-apple-darwin/release/anisbackallright anisette-macos-x86_64
```

The [vendor](vendor) directory includes both ADI crates. Native and Docker builds use these local sources directly. A fresh build still downloads ordinary Cargo dependencies and any missing toolchain components.

## Optional Docker deployment

Build the image or load the matching Linux image archive. Run it from the project folder using a local Docker engine.

```sh
docker build -t anisette:local .
sh docker-run.sh
```

To use a prebuilt image, replace the build step with `docker load -i anisette-linux-arm64.tar` or `docker load -i anisette-linux-amd64.tar`. On Windows with Docker Desktop in Linux mode, run `docker run --rm -v anisette-state:/state -p 127.0.0.1:6969:6969 anisette:local`.

## Network access

For a phone, put a private HTTPS reverse proxy on the host that forwards all paths to the loopback URL and supports WebSocket upgrades. Enter the proxy's base URL in the client. The service has no built-in authentication or TLS. Restrict access to trusted devices and disable request and response body logging. To change the listen address, set `ANISETTE_BIND` to an IP and port.

## Client compatibility

- `GET /` returns the ten legacy v1 headers for the server's own identity, including a newly requested OTP. Anyone with access to this URL can request these headers.
- `GET /v3/client_info` returns the client description and user agent for clients without a profile override. Use this path for Render health checks. In iloader, enter the base URL without a trailing slash, for example `https://your-service.onrender.com`.
- `WS /v3/provisioning_session` exchanges JSON text messages. The client relays provisioning data from Apple and has 30 seconds to answer each prompt.
- `POST /v3/get_headers` takes a JSON object containing Base64 `identifier` and `adi_pb`. It returns the OTP, machine ID and routing headers.

Use a fresh v3 provisioning session when switching from the Android backend. The client must preserve the returned `adi_pb` as an opaque secret along with its identifier. Each v3 request uses its own state. The server never selects a v3 visitor's identity for the root endpoint.

### Automatic server provisioning

The first `GET /` opens the server's private state. If the server has no provisioned identity, it creates a random UUID and uses the Mac backend to complete anonymous provisioning over HTTPS with Apple. No Apple ID, password or client state is needed. Concurrent requests share the first attempt. If it fails, the root route returns HTTP 503 and waits at least a minute between attempts. Check the server log for the failed stage. The v3 routes operate independently.

Use `/v3/client_info` for Render health checks. A `HEAD /` probe also skips provisioning. Startup alone does not contact Apple.

- **Native:** The default directory is `.anisette` under the working directory. Use `ANISETTE_DATA_DIR` to select a private writable directory. On Unix it must be accessible only to its owner (mode 0700). On Windows restrict its ACL to the service user.
- **Docker:** The launcher mounts the named volume `anisette-state` at `/state`. The server creates `/state/device` inside it. The container runs as UID 65532. Give each server instance its own private directory.
- **Render:** The default filesystem is ephemeral. If Render discards the state, the next root request provisions a new identity. Mount a persistent disk with a private writable directory or supply a dedicated identity below to keep it across deployments.

Keep the state directory private. It contains unencrypted provisioning data. The server locks it while running and reuses the identity across restarts. A corrupt or inaccessible store fails closed.

**Optional override:** `ANISETTE_V1_STATE` takes precedence over the automatic store. Set it as a runtime secret containing the JSON body for `/v3/get_headers` from a dedicated provisioning session on this backend, with Base64 `identifier` (16 decoded bytes) and `adi_pb`. Invalid overrides stop startup. Keep secrets out of source control, build arguments and logs.

The upstream Mac backend is experimental. Local checks used synthetic data. Live Apple provisioning and sign-in through a v3 client are unverified.

## Credits and licenses

- Dadoum's [mac-adi-for-everywhere](https://tangled.org/dadoum.zone/antarctic/tree/main/mac-adi-for-everywhere) and [adi](https://tangled.org/dadoum.zone/apple-crates/tree/main/adi) provide the ADI implementation and interface. Both crates use the [Mozilla Public License 2.0](https://www.mozilla.org/MPL/2.0/). The [license text](vendor/MPL-2.0.txt) accompanies the bundled source.
  - [adi](vendor/adi) comes from `apple-crates` at `c4eb6ccbc90dbccf1fb8e6b4aacdb818f99eba22`.
  - [mac-adi-for-everywhere](vendor/mac-adi-for-everywhere) comes from `antarctic` at `4235e994d812aecd8cc5143da63395082e9fab9c`.
  - The Rust sources are unchanged. The manifests resolve inherited workspace settings locally and omit the upstream examples and their development dependencies.
- [iloader](https://github.com/nab138/iloader/blob/main/LICENSE) (© 2025 nab138) and [isideload](https://github.com/nab138/isideload/blob/main/LICENSE) (© 2026 nab138) publish the client profile under the MIT License.
- Dadoum's [anisette-v3-server](https://github.com/Dadoum/anisette-v3-server) served as the protocol reference. Its repository lists no license.

These credits describe the upstream projects. This repository has no separate license for its own server code.
