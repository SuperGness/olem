// Check the public key in Info.plist independently of Sparkle's signing input.
import CryptoKit
import Foundation

let args = CommandLine.arguments
guard args.count == 4,
      let signature = Data(base64Encoded: args[2]),
      let publicKey = Data(base64Encoded: args[3]) else { exit(2) }
let key = try Curve25519.Signing.PublicKey(rawRepresentation: publicKey)
let data = try Data(contentsOf: URL(fileURLWithPath: args[1]), options: .mappedIfSafe)
guard key.isValidSignature(signature, for: data) else {
    FileHandle.standardError.write(Data("Sparkle public key mismatch\n".utf8))
    exit(1)
}
