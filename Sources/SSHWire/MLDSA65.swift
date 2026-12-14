import Foundation

extension SSHWire {
    // draft-sfluhrer-ssh-mldsa-08 §§4, 6–8. Both blobs consist of two SSH strings.
    public static let keyType = "ssh-mldsa-65"
    public static let publicKeySize = 1952
    public static let signatureSize = 3309

    public static func publicKeyBlob(raw: Data) -> Data {
        string(keyType) + string(raw)
    }

    public static func isPublicKeyBlob(_ blob: Data) -> Bool {
        var reader = ByteReader(blob)
        guard (try? reader.readString()) == Data(keyType.utf8),
            (try? reader.readString())?.count == publicKeySize
        else { return false }
        return reader.isAtEnd
    }

    public static func publicKeyLine(raw: Data, comment: String) -> String {
        let base = "\(keyType) \(publicKeyBlob(raw: raw).base64EncodedString())"
        return comment.isEmpty ? base : "\(base) \(comment)"
    }

    public static func signatureBlob(raw: Data) throws -> Data {
        guard raw.count == signatureSize else { throw WireError.malformed("invalid ML-DSA-65 signature length") }
        return string(keyType) + string(raw)
    }
}
