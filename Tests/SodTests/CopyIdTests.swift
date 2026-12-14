import SodKit

func runCopyIdSuite(_ h: Harness) {
    do {
        h.eq(
            try sshCopyIdArgs(["host"], defaultPub: "/default.pub").arguments, ["-i", "/default.pub", "host"], "default"
        )
        h.eq(
            try sshCopyIdArgs(["-f", "-p", "2222", "-i", "/k", "host"], defaultPub: "/default.pub").arguments,
            ["-f", "-p", "2222", "-i", "/k.pub", "host"], "preserve force mode before a public-only identity")
        h.eq(
            try sshCopyIdArgs(["-i/k.pub", "host"], defaultPub: "/default.pub").arguments,
            ["-i", "/k.pub", "host"], "attached identity")
        h.throwsErr("missing identity") { _ = try sshCopyIdArgs(["-i"], defaultPub: "/default.pub") }
    } catch { h.fail("copy-id arguments: \(error)") }
}
