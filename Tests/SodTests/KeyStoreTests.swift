#if SE_SSH_MOCK
import Foundation
import SEKeyStore
import SSHWire

/// HandleFile codec + HandleScanner. Mock-gated: uses MockMLDSA65Backend, no SE/Touch ID.
func runKeyStoreSuite(_ h: Harness) {
    // HandleFile encode/decode round-trip for both kinds.
    for kind in [HandleFile.kindSecureEnclave, HandleFile.kindMock] {
        let handle = Data((0..<40).map { UInt8($0 & 0xff) })
        let raw = Data(repeating: 42, count: SSHWire.publicKeySize)
        let file = HandleFile.encode(kind: kind, publicKey: raw, handle: handle)
        h.ok(HandleFile.isHandleFile(file), "isHandleFile accepts encoded (kind \(kind))")
        if let dec = HandleFile.decode(file) {
            h.eqData(dec.publicKey, raw, "decoded public key")
            h.eq(dec.kind, kind, "decoded kind (kind \(kind))")
            h.eqData(dec.handle, handle, "decoded handle (kind \(kind))")
        } else {
            h.fail("decode returned nil (kind \(kind))")
        }
    }

    // Reject foreign / magic-only / a real pubkey line.
    h.ok(!HandleFile.isHandleFile(Data("not a handle".utf8)), "isHandleFile rejects foreign")
    h.ok(!HandleFile.isHandleFile(Data(HandleFile.magic)), "isHandleFile rejects magic-only (no kind byte)")
    h.ok(HandleFile.decode(Data("ssh-ed25519 AAAAC3Nza...".utf8)) == nil, "decode rejects a real pubkey line")

    for magic in ["SOD-HANDLE-v1", "SE-SSH-HANDLE-v1"] {
        let old = Data(magic.utf8) + Data([1]) + Data(repeating: 42, count: 4000)
        h.ok(HandleFile.decode(old) == nil, "reject P-256 handle")
    }
    let truncated = HandleFile.magic + Data([1]) + Data(repeating: 0, count: SSHWire.publicKeySize)
    h.ok(HandleFile.decode(truncated) == nil, "reject missing private handle")

    // HandleScanner: write a mock key + .pub, resolve by file and by directory.
    let dir = h.tempDir()
    let mock = MockMLDSA65Backend()
    let created = try! mock.createKey()
    h.throwsErr("refuse mismatched public half") {
        let different = try mock.createKey()
        _ = try mock.sign(handle: created.handle, publicKey: different.publicKey, data: Data(), reason: "test")
    }
    let keyPath = dir + "/id"
    try! HandleFile.encode(kind: mock.kind, publicKey: created.publicKey, handle: created.handle).write(
        to: URL(fileURLWithPath: keyPath))
    let line = SSHWire.publicKeyLine(raw: created.publicKey, comment: "alice@host") + "\n"
    try! Data(line.utf8).write(to: URL(fileURLWithPath: keyPath + ".pub"))

    let byFile = HandleScanner.resolve(provider: keyPath, kind: mock.kind)
    h.eq(byFile.count, 1, "resolve file -> 1 handle")
    h.eq(byFile.first?.comment ?? "", "alice@host", "comment from .pub 3rd field")
    h.eq(HandleScanner.resolve(provider: dir, kind: mock.kind).count, 1, "resolve dir -> 1 handle")
    // Kind mismatch -> nothing (an SE agent must not serve mock handles, and vice-versa).
    h.eq(
        HandleScanner.resolve(provider: keyPath, kind: HandleFile.kindSecureEnclave).count, 0,
        "resolve filters by kind")
}
#endif
