// swift-tools-version: 5.9
import PackageDescription

// Clean-room Amazfit Helio Strap (Zepp OS) BLE protocol: ECDH/AES auth, 2021 chunked transport, history
// fetch + record decoders, and the mapping onto NOOP's Streams. Pure value types, zero CoreBluetooth.
let package = Package(
    name: "HelioProtocol",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [.library(name: "HelioProtocol", targets: ["HelioProtocol"])],
    dependencies: [.package(path: "../WhoopProtocol")],
    targets: [
        .target(name: "HelioProtocol", dependencies: ["WhoopProtocol"]),
        .testTarget(name: "HelioProtocolTests", dependencies: ["HelioProtocol"]),
    ]
)
