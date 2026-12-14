import CryptoKit  // test-only: produce ML-DSA-65 signatures; SSHWire itself imports none of this
import Foundation
import SSHWire

extension Harness {
    /// The pure SSHWire suite (no Secure Enclave / Touch ID); always runs.
    func runWireSuite() {
        runPrimitives()
        runByteReader()
        do { try runPubKey() } catch { fail("pubkey section threw \(error)") }
        do { try runSignature() } catch { fail("signature section threw \(error)") }
        do { try runFraming() } catch { fail("framing section threw \(error)") }
        runParseRequests()
    }

    func runPrimitives() {
        eqData(SSHWire.uint32(0x0102_0304), Data([1, 2, 3, 4]), "uint32 big-endian")
        eqData(SSHWire.uint32(0), Data([0, 0, 0, 0]), "uint32 zero")
        eqData(SSHWire.uint32(.max), Data([0xff, 0xff, 0xff, 0xff]), "uint32 max")

        eqData(SSHWire.string(Data([0xaa, 0xbb])), Data([0, 0, 0, 2, 0xaa, 0xbb]), "string bytes")
        eqData(SSHWire.string("abc"), Data([0, 0, 0, 3, 0x61, 0x62, 0x63]), "string utf8")
        eqData(SSHWire.string(Data()), Data([0, 0, 0, 0]), "string empty")

    }

    func runByteReader() {
        do {
            var r = ByteReader(SSHWire.uint32(42) + SSHWire.string("hi"))
            eq(try r.readUInt32(), 42, "reader uint32")
            eq(String(decoding: try r.readString(), as: UTF8.self), "hi", "reader string")
            ok(r.isAtEnd, "reader at end")
        } catch { fail("byte reader round-trip threw \(error)") }

        throwsErr("reader truncated uint32") {
            var r = ByteReader(Data([0, 0, 0])); _ = try r.readUInt32()
        }
        throwsErr("reader truncated string") {
            var r = ByteReader(Data([0, 0, 0, 5, 1, 2])); _ = try r.readString()
        }
    }

    func runPubKey() throws {
        let key = try MLDSA65.PrivateKey().publicKey.rawRepresentation
        let blob = SSHWire.publicKeyBlob(raw: key)
        var reader = ByteReader(blob)
        eq(try reader.readString(), Data("ssh-mldsa-65".utf8), "public key type")
        eq(try reader.readString(), key, "raw FIPS 204 key")
        ok(reader.isAtEnd && SSHWire.isPublicKeyBlob(blob), "complete public key")
        ok(!SSHWire.isPublicKeyBlob(blob + Data([0])), "reject trailing data")
        ok(!SSHWire.isPublicKeyBlob(SSHWire.publicKeyBlob(raw: key.dropLast())), "reject short key")
        let line = "ssh-mldsa-65 " + blob.base64EncodedString()
        eq(SSHWire.publicKeyLine(raw: key, comment: ""), line, "public line without comment")
        eq(SSHWire.publicKeyLine(raw: key, comment: "test"), line + " test", "public line with comment")
    }

    func runSignature() throws {
        let key = try MLDSA65.PrivateKey()
        let message = Data("sod signature".utf8)
        let signature = try key.signature(for: message)
        var reader = ByteReader(try SSHWire.signatureBlob(raw: signature))
        eq(try reader.readString(), Data("ssh-mldsa-65".utf8), "signature type")
        let raw = try reader.readString()
        ok(reader.isAtEnd && raw.count == 3309, "exact signature framing")
        ok(key.publicKey.isValidSignature(raw, for: message), "raw signature verifies")
        ok(!key.publicKey.isValidSignature(raw, for: message + Data([0])), "reject altered message")
        throwsErr("reject short signature") { _ = try SSHWire.signatureBlob(raw: signature.dropLast()) }
    }

    func runFraming() throws {
        let ids = [
            SSHWire.AgentIdentity(keyBlob: Data([1, 2, 3]), comment: "alpha"),
            SSHWire.AgentIdentity(keyBlob: Data([9, 8]), comment: "beta"),
        ]
        let (t12, p12) = try SSHWire.splitFramed(SSHWire.identitiesAnswer(ids))
        eq(t12, UInt8(12), "identities answer type")
        var r = ByteReader(p12)
        eq(try r.readUInt32(), 2, "identities count")
        eqData(try r.readString(), Data([1, 2, 3]), "identity 0 blob")
        eq(String(decoding: try r.readString(), as: UTF8.self), "alpha", "identity 0 comment")
        eqData(try r.readString(), Data([9, 8]), "identity 1 blob")
        eq(String(decoding: try r.readString(), as: UTF8.self), "beta", "identity 1 comment")
        ok(r.isAtEnd, "identities fully consumed")

        let (t14, p14) = try SSHWire.splitFramed(SSHWire.signResponse(signatureBlob: Data([0xde, 0xad])))
        eq(t14, UInt8(14), "sign response type")
        var r14 = ByteReader(p14)
        eqData(try r14.readString(), Data([0xde, 0xad]), "sign response payload")

        let (t5, p5) = try SSHWire.splitFramed(SSHWire.failure())
        eq(t5, UInt8(5), "failure type")
        ok(p5.isEmpty, "failure empty payload")

        let (t6, p6) = try SSHWire.splitFramed(SSHWire.success())
        eq(t6, UInt8(6), "success type")
        ok(p6.isEmpty, "success empty payload")
    }

    func runParseRequests() {
        eq(SSHWire.parseRequest(type: 11, payload: Data()), .requestIdentities, "parse request-identities")
        eq(SSHWire.parseRequest(type: 9, payload: Data()), .removeAllIdentities, "parse remove-all (-D)")

        let signReq = SSHWire.string(Data([0xaa])) + SSHWire.string(Data([0xbb, 0xcc])) + SSHWire.uint32(0)
        eq(
            SSHWire.parseRequest(type: 13, payload: signReq),
            .signRequest(keyBlob: Data([0xaa]), data: Data([0xbb, 0xcc]), flags: 0), "parse sign-request")

        eq(SSHWire.parseRequest(type: 99, payload: Data()), .unsupported(type: 99), "parse unknown -> unsupported")
        eq(
            SSHWire.parseRequest(type: 13, payload: Data([0, 0, 0, 5, 1, 2])),
            .unsupported(type: 13), "parse malformed sign -> unsupported")

        // smartcard messages (ssh-add -s / -e); provider reinterpreted as an SE handle path,
        // PIN field parsed-and-discarded
        let add = SSHWire.string("/path/to/key") + SSHWire.string("")
        eq(
            SSHWire.parseRequest(type: 20, payload: add),
            .addSmartcardKey(provider: "/path/to/key"), "parse add-smartcard (-s)")
        // constrained add (ssh-add -h/-t/-c): provider recovered, routed to its own case
        // (the agent refuses it — we don't enforce the trailing constraints).
        let addc = SSHWire.string("/p") + SSHWire.string("pin") + Data([0, 0, 0, 0])
        eq(
            SSHWire.parseRequest(type: 26, payload: addc),
            .addSmartcardKeyConstrained(provider: "/p"), "parse add-smartcard-constrained -> distinct case")
        let rem = SSHWire.string("/path/to/key") + SSHWire.string("")
        eq(
            SSHWire.parseRequest(type: 21, payload: rem),
            .removeSmartcardKey(provider: "/path/to/key"), "parse remove-smartcard (-e)")

        // session-bind@openssh.com (SSH_AGENTC_EXTENSION = 27): hostkey, session-id, signature,
        // and the trailing is_forwarding bool we route on.
        let hk = Data([0xde, 0xad, 0xbe, 0xef])
        let bindBody =
            SSHWire.string("session-bind@openssh.com") + SSHWire.string(hk)
            + SSHWire.string(Data([0x11])) + SSHWire.string(Data([0x22]))
        eq(
            SSHWire.parseRequest(type: 27, payload: bindBody + Data([0])),
            .sessionBind(hostKey: hk, isForwarding: false), "parse session-bind (not forwarding)")
        eq(
            SSHWire.parseRequest(type: 27, payload: bindBody + Data([1])),
            .sessionBind(hostKey: hk, isForwarding: true), "parse session-bind (forwarding)")
        // a non-session-bind extension is not handled -> unsupported (still FAILURE)
        eq(
            SSHWire.parseRequest(type: 27, payload: SSHWire.string("query@openssh.com")),
            .unsupported(type: 27), "parse foreign extension -> unsupported")

        runClassifySignedData()
    }

    func runClassifySignedData() {
        // SSHSIG blob: magic "SSHSIG" + namespace string + (rest) -> namespace extracted.
        let sshsig = Data("SSHSIG".utf8) + SSHWire.string("git") + SSHWire.string("")
        eq(SSHWire.classifySignedData(sshsig), .sshsig(namespace: "git"), "classify SSHSIG namespace (git)")
        // SSH userauth blob: string session-id, then byte 50 (SSH2_MSG_USERAUTH_REQUEST).
        let userauth = SSHWire.string(Data(repeating: 0xab, count: 32)) + Data([50]) + SSHWire.string("alon")
        eq(SSHWire.classifySignedData(userauth), .sshUserAuth, "classify SSH userauth")
        // Anything else -> other (here a userauth-shaped blob whose tag byte isn't 50).
        let other = SSHWire.string(Data(repeating: 0xab, count: 32)) + Data([99])
        eq(SSHWire.classifySignedData(other), .other, "classify unknown payload -> other")
    }
}
