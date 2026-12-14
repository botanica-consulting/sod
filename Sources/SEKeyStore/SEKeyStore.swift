import Foundation
import SSHWire

/// Errors from a key backend, with human-readable messages for CLI stderr.
public enum KeyBackendError: Error, CustomStringConvertible {
    case unavailable(String)
    case create(String)
    case load(String)
    case sign(String)

    public var description: String {
        switch self {
        case .unavailable(let m): return "secure enclave unavailable: \(m)"
        case .create(let m): return "key creation failed: \(m)"
        case .load(let m): return "key load failed: \(m)"
        case .sign(let m): return "signing failed: \(m)"
        }
    }
}

/// The seam between the wire/agent code and the actual key material. The real
/// conformer talks to the Secure Enclave (Touch ID on `sign`); the mock uses a
/// plain in-process ML-DSA-65 key (no SE, no Touch ID) for development and tests.
public protocol KeyBackend {
    /// 1 = Secure Enclave, 2 = mock. Stored in the handle file so an agent only
    /// serves handles its own backend can use.
    var kind: UInt8 { get }
    var isMock: Bool { get }

    /// Create an ML-DSA-65 key and return its handle and FIPS 204 public key.
    func createKey() throws -> (handle: Data, publicKey: Data)

    /// Sign `data` with the handle's key. `reason` is shown on the Touch ID prompt (real backend);
    /// the mock ignores it.
    func sign(handle: Data, publicKey: Data, data: Data, reason: String) throws -> Data
}

/// v2 stores the public key alongside the device-wrapped key so listing never requires
/// opening a presence-protected key. Both backends check the binding before signing.
public enum HandleFile {
    public static let magic = Data("SOD-HANDLE-v2".utf8)
    public static let kindSecureEnclave: UInt8 = 1
    public static let kindMock: UInt8 = 2

    public static func encode(kind: UInt8, publicKey: Data, handle: Data) -> Data {
        magic + Data([kind]) + publicKey + handle
    }

    public static func isHandleFile(_ data: Data) -> Bool { decode(data) != nil }

    public static func decode(_ data: Data) -> (kind: UInt8, publicKey: Data, handle: Data)? {
        let end = magic.count + 1 + SSHWire.publicKeySize
        guard data.count > end, data.starts(with: magic) else { return nil }
        let body = data.dropFirst(magic.count)
        guard let kind = body.first, kind == kindSecureEnclave || kind == kindMock else { return nil }
        return (kind, Data(body.dropFirst().prefix(SSHWire.publicKeySize)), Data(data.dropFirst(end)))
    }
}

/// Expand a leading `~` against the real home directory (in-process, defensively).
public func expandTilde(_ path: String) -> String {
    if path == "~" { return NSHomeDirectory() }
    if path.hasPrefix("~/") { return NSHomeDirectory() + String(path.dropFirst(1)) }
    return path
}

/// Build-time backend selection. The mock is compiled in ONLY when SE_SSH_MOCK is
/// defined (gated on an env var in Package.swift), so a normal build cannot use it.
public enum Backends {
    public static func active() -> KeyBackend {
        #if SE_SSH_MOCK
        return MockMLDSA65Backend()
        #else
        return SecureEnclaveBackend()
        #endif
    }

    public static var isMock: Bool {
        #if SE_SSH_MOCK
        return true
        #else
        return false
        #endif
    }

    /// Single source of truth for the dev-build warning printed by the CLIs.
    public static let mockWarning =
        "WARNING built with SE_SSH_MOCK — uses a plain in-process ML-DSA-65 key, NOT the Secure Enclave (development only)"
}
