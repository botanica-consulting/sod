import ArgumentParser
import Foundation
import SEKeyStore
import SSHWire

private let tool = "sd ssh-keygen"
private func elog(_ msg: String) { FileHandle.standardError.write(Data("\(tool): \(msg)\n".utf8)) }
private func errExit(_ msg: String) -> Never { elog(msg); exit(1) }

private func shortHostname() -> String {
    var name = ProcessInfo.processInfo.hostName
    if name.hasSuffix(".local") { name = String(name.dropLast(6)) }
    return name
}

private func writeFile(_ path: String, _ data: Data, mode: Int) throws {
    let fm = FileManager.default
    let parent = (path as NSString).deletingLastPathComponent
    if !parent.isEmpty {
        try fm.createDirectory(
            atPath: parent, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
    }
    guard
        fm.createFile(
            atPath: path, contents: data,
            attributes: [.posixPermissions: NSNumber(value: mode)])
    else {
        throw KeyBackendError.create("could not write \(path)")
    }
}

private func fingerprint(_ blob: Data) -> String { sshKeyFingerprint(blob) }

public struct Keygen: ParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "ssh-keygen",
        abstract: "Create a Secure-Enclave ML-DSA-65 SSH key.",
        discussion: """
            Writes two files:
              <keyfile>       opaque Secure-Enclave handle (consumed only by sod; no usable secret)
              <keyfile>.pub   standard "ssh-mldsa-65 ..." public-key line

            The private key is generated inside the Secure Enclave and never leaves it;
            Touch ID is required for every signature. Only -t ssh-mldsa-65 is supported in sod 0.3; -b and -N are rejected.
            """
    )

    @Option(
        name: .customShort("f"),
        help: ArgumentHelp("Output keyfile (default ~/.ssh/id_sod_mldsa65).", valueName: "keyfile"))
    var file: String?

    @Option(name: .customShort("C"), help: ArgumentHelp("Comment for the public-key line.", valueName: "comment"))
    var comment: String?

    @Option(
        name: .customShort("t"),
        help: ArgumentHelp("Key type — only 'ssh-mldsa-65'.", valueName: "type"))
    var type: String?

    @Flag(name: .customShort("y"), help: "Read a handle file (-f) and print its public-key line.")
    var extractPublic = false

    @Option(
        name: .customShort("b"),
        help: ArgumentHelp("Unsupported (ML-DSA-65 has fixed parameters).", visibility: .private))
    var bits: String?

    @Option(
        name: .customShort("N"),
        help: ArgumentHelp("Unsupported (Touch ID replaces the passphrase).", visibility: .private))
    var passphrase: String?

    public init() {}

    public func validate() throws {
        if let comment, comment.contains(where: \.isNewline) {
            throw ValidationError("the public-key comment must fit on one line")
        }
        if let t = type, t.lowercased() != "ssh-mldsa-65" {
            throw ValidationError("only '-t ssh-mldsa-65' is supported; got '\(t)'")
        }
        if bits != nil {
            throw ValidationError("-b is not supported (ML-DSA-65 has fixed parameters)")
        }
        if passphrase != nil {
            throw ValidationError("-N is not supported (Touch ID presence replaces the passphrase)")
        }
    }

    public func run() throws {
        let path = expandTilde(file ?? "~/.ssh/id_sod_mldsa65")

        if extractPublic { extractPub(path: path); return }

        if Backends.isMock { elog(Backends.mockWarning) }
        let cmt = comment ?? "\(NSUserName())@\(shortHostname())"

        // Refuse to clobber a file that isn't one of our handles (e.g. a real private key).
        let fm = FileManager.default
        if !fm.fileExists(atPath: path), fm.fileExists(atPath: path + ".pub") {
            errExit("a public key already exists at \(path).pub; choose a fresh path with -f")
        }
        if fm.fileExists(atPath: path) {
            let existing = fm.contents(atPath: path) ?? Data()
            guard HandleFile.isHandleFile(existing) else {
                errExit(
                    "refusing to overwrite '\(path)': not a sod handle file "
                        + "(looks like a real key or other file). Remove it first to replace it.")
            }
            // Existing handle: confirm overwrite, like ssh-keygen.
            FileHandle.standardOutput.write(Data("\(path) already exists.\nOverwrite (y/n)? ".utf8))
            let answer = readLine() ?? ""
            guard answer.lowercased().hasPrefix("y") else { return }  // declined: exit 0, change nothing
        }

        let backend = Backends.active()
        let created: (handle: Data, publicKey: Data)
        do { created = try backend.createKey() } catch { errExit("\(error)") }

        do {
            try writeFile(
                path, HandleFile.encode(kind: backend.kind, publicKey: created.publicKey, handle: created.handle),
                mode: 0o600)
        } catch { errExit("\(error)") }
        let pubLine = SSHWire.publicKeyLine(raw: created.publicKey, comment: cmt)
        do {
            try writeFile(path + ".pub", Data((pubLine + "\n").utf8), mode: 0o644)
        } catch {
            try? FileManager.default.removeItem(atPath: path)  // don't leave a handle with no .pub
            errExit("\(error)")
        }

        let blob = SSHWire.publicKeyBlob(raw: created.publicKey)
        print("Your identification has been saved in \(path)")
        print("Your public key has been saved in \(path).pub")
        print("The key fingerprint is:")
        print("\(fingerprint(blob)) \(cmt)")
        if backend.isMock { print("(backend: MOCK — development only, not the Secure Enclave)") }
    }

    /// `-y`: reconstruct the public key from a stored handle and print its `.pub` line.
    /// Never prompts (reading the public key does not require Touch ID).
    private func extractPub(path: String) {
        let fm = FileManager.default
        guard let data = fm.contents(atPath: path), let decoded = HandleFile.decode(data) else {
            errExit("expected a sod 0.3 ML-DSA-65 handle: \(path)")
        }
        let backend = Backends.active()
        guard backend.kind == decoded.kind else {
            errExit(
                "handle is for a different backend (kind \(decoded.kind)); this build uses "
                    + "\(backend.isMock ? "the mock backend" : "the Secure Enclave")")
        }
        print(SSHWire.publicKeyLine(raw: decoded.publicKey, comment: comment ?? ""))
    }
}
