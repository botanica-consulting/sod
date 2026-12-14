#if SE_SSH_MOCK
import Foundation
import CryptoKit

/// Development-only software keys. Handles contain a private seed. The mock is absent
/// from production builds and the production agent rejects mock handles.
public struct MockMLDSA65Backend: KeyBackend {
    public init() {}
    public var kind: UInt8 { HandleFile.kindMock }
    public var isMock: Bool { true }

    public func createKey() throws -> (handle: Data, publicKey: Data) {
        let k = try MLDSA65.PrivateKey()
        return (k.seedRepresentation, k.publicKey.rawRepresentation)
    }

    public func sign(handle: Data, publicKey: Data, data: Data, reason: String) throws -> Data {
        _ = reason  // no prompt in the mock
        do {
            let key = try MLDSA65.PrivateKey(seedRepresentation: handle, publicKey: nil)
            guard key.publicKey.rawRepresentation == publicKey else {
                throw KeyBackendError.sign("public key does not match the stored handle")
            }
            return try key.signature(for: data)
        } catch { throw KeyBackendError.sign("\(error)") }
    }
}
#endif
