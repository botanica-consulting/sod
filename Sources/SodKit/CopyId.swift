import ArgumentParser
import Foundation
import SEKeyStore

/// Normalize the identity to one explicit .pub path. ssh-copy-id's optional -i
/// argument otherwise permits it to select an unrelated key from the agent.
public func sshCopyIdArgs(_ args: [String], defaultPub: String) throws -> (publicKeyPath: String, arguments: [String]) {
    var remaining = args
    var path = defaultPub
    var insertion = 0
    if let index = remaining.firstIndex(where: { $0 == "-i" || $0.hasPrefix("-i") }) {
        insertion = index
        let option = remaining.remove(at: index)
        if option == "-i" {
            guard index < remaining.count, !remaining[index].hasPrefix("-") else {
                throw ValidationError("pass the ML-DSA-65 public key file after -i")
            }
            path = remaining.remove(at: index)
        } else {
            path = String(option.dropFirst(2))
        }
    }
    if !path.hasSuffix(".pub") { path += ".pub" }
    remaining.insert(contentsOf: ["-i", path], at: insertion)
    return (path, remaining)
}

/// `sd ssh-copy-id` — a thin wrapper over the system `ssh-copy-id(1)` that defaults the
/// identity to your sod public key, so authorizing the Secure-Enclave key on a server is
/// one step. Everything else is forwarded untouched.
public struct CopyId: ParsableCommand {
    public static let configuration = CommandConfiguration(
        commandName: "ssh-copy-id",
        abstract: "Authorize your sod key on a server (wraps ssh-copy-id).",
        discussion: """
            A thin wrapper over the system ssh-copy-id(1): it defaults the identity to your
            sod public key (~/.ssh/id_sod_mldsa65.pub) and forwards every other argument untouched. So

              sd ssh-copy-id user@host

            is shorthand for `ssh-copy-id -i ~/.ssh/id_sod_mldsa65.pub user@host` — it appends the
            Secure-Enclave public key to the server's authorized_keys. Pass any ssh-copy-id
            option (-f, -p port, -o ssh_option, …), or your own -i to override the default.
            """
    )

    @Argument(
        parsing: .captureForPassthrough,
        help: ArgumentHelp(
            "Arguments forwarded to ssh-copy-id, e.g. [user@]host (plus -p, -o, -f …).",
            valueName: "ssh-copy-id-args"))
    var passthrough: [String] = []

    public init() {}

    public func run() throws {
        let tool = "/usr/bin/ssh-copy-id"
        guard FileManager.default.isExecutableFile(atPath: tool) else {
            FileHandle.standardError.write(Data("sd ssh-copy-id: \(tool) not found\n".utf8))
            throw ExitCode.failure
        }

        let invocation = try sshCopyIdArgs(passthrough, defaultPub: expandTilde("~/.ssh/id_sod_mldsa65.pub"))
        let pub = invocation.publicKeyPath
        guard let contents = try? String(contentsOfFile: pub, encoding: .utf8),
            contents.split(whereSeparator: \.isNewline).count == 1,
            parsePubKeyTypeBlob(contents) != nil
        else {
            throw ValidationError("expected one ssh-mldsa-65 public key in \(pub)")
        }

        let p = Process()
        p.executableURL = URL(fileURLWithPath: tool)
        p.arguments = invocation.arguments
        // Inherit this terminal (stdin/out/err) so ssh-copy-id can prompt for the password.
        do {
            try p.run()
        } catch {
            FileHandle.standardError.write(Data("sd ssh-copy-id: could not run \(tool): \(error)\n".utf8))
            throw ExitCode.failure
        }
        p.waitUntilExit()
        if p.terminationStatus != 0 { throw ExitCode(p.terminationStatus) }
    }
}
