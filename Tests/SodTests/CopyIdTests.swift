import SodKit

func runCopyIdSuite(_ h: Harness) {
    do {
        h.eq(try sshCopyIdArgs(["host"], defaultPub: "/default.pub"), ["-i", "/default.pub", "host"], "default")
        h.eq(
            try sshCopyIdArgs(["-p", "2222", "-i", "/k", "host"], defaultPub: "/default.pub"),
            ["-i", "/k.pub", "-p", "2222", "host"], "normalize identity and preserve port")
        h.eq(
            try sshCopyIdArgs(["-i/k.pub", "host"], defaultPub: "/default.pub"),
            ["-i", "/k.pub", "host"], "attached identity")
        h.throwsErr("missing identity") { _ = try sshCopyIdArgs(["-i"], defaultPub: "/default.pub") }
    } catch { h.fail("copy-id arguments: \(error)") }
}
