// Copyright 2024-2025 Apple Inc. and the Swift Homomorphic Encryption project authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import _CryptoExtras
import ArgumentParser
import Crypto
import Foundation

let discussion =
    """
    암호화된 keyword JSON 을 복호화하여 PIRProcessDatabase / Bloom prefilter 입력용 textproto 로 변환한다.

    입력 형식:
        {"rows": [{"keyword": "<base64(AES-256-CBC(PKCS7) 암호문)>", "value": "1"}, ...]}

    출력 형식 (data/url_list_test.txtpb 와 동일):
        rows: [{ keyword: "<평문>", value: "1" }, ...]

    key/iv 는 옵션 또는 환경변수 PIR_KEY_HEX / PIR_IV_HEX 로 전달한다.
    """

struct EncryptedKeywordDatabase: Decodable {
    struct Row: Decodable {
        let keyword: String
        let value: String?
    }

    let rows: [Row]
}

enum DecryptError: Error, CustomStringConvertible {
    case invalidBase64
    case invalidBlockLength(Int)
    case invalidUTF8

    var description: String {
        switch self {
        case .invalidBase64:
            "base64 디코딩 실패"
        case let .invalidBlockLength(count):
            "암호문 길이(\(count))가 16바이트 블록의 배수가 아님"
        case .invalidUTF8:
            "복호화 결과가 UTF-8 문자열이 아님"
        }
    }
}

@main
struct DecryptKeywordDatabase: ParsableCommand {
    static let configuration: CommandConfiguration = .init(
        commandName: "DecryptKeywordDatabase",
        abstract: "암호화된 keyword JSON 을 PIR 입력용 textproto 로 변환",
        discussion: discussion)

    @Argument(help: "암호화된 JSON 파일 경로")
    var inputFile: String

    @Argument(help: "출력 .txtpb 경로 (예: data/pir.txtpb)")
    var outputFile: String

    @Option(help: "AES-256 key (hex). 생략 시 $PIR_KEY_HEX")
    var keyHex: String?

    @Option(help: "AES-CBC IV (hex). 생략 시 $PIR_IV_HEX")
    var ivHex: String?

    mutating func run() throws {
        let environment = ProcessInfo.processInfo.environment
        guard let keyHex = keyHex ?? environment["PIR_KEY_HEX"],
              let ivHex = ivHex ?? environment["PIR_IV_HEX"]
        else {
            throw ValidationError("key/iv 가 필요합니다 (--key-hex/--iv-hex 또는 PIR_KEY_HEX/PIR_IV_HEX)")
        }
        guard let keyBytes = Self.bytes(hex: keyHex), keyBytes.count == 32 else {
            throw ValidationError("key 는 32바이트 hex 여야 합니다")
        }
        guard let ivBytes = Self.bytes(hex: ivHex), ivBytes.count == 16 else {
            throw ValidationError("iv 는 16바이트 hex 여야 합니다")
        }
        let key = SymmetricKey(data: keyBytes)
        let iv = try AES._CBC.IV(ivBytes: ivBytes)

        let input = try Data(contentsOf: URL(fileURLWithPath: inputFile))
        let database = try JSONDecoder().decode(EncryptedKeywordDatabase.self, from: input)

        var entries: [(keyword: String, value: String)] = []
        var seen = Set<String>()
        var failed = 0
        var duplicated = 0
        for (index, row) in database.rows.enumerated() {
            let keyword: String
            do {
                keyword = try Self.decrypt(row.keyword, key: key, iv: iv)
            } catch {
                failed += 1
                Self.printError("warning: row \(index) 복호화 실패 (\(row.keyword)): \(error)")
                continue
            }
            guard !keyword.isEmpty else {
                failed += 1
                continue
            }
            guard seen.insert(keyword).inserted else {
                duplicated += 1
                continue
            }
            entries.append((keyword, row.value ?? "1"))
        }

        let body = entries.map { entry in
            """
                {
                    keyword: "\(Self.escape(entry.keyword))",
                    value: "\(Self.escape(entry.value))"
                }
            """
        }.joined(separator: ",\n")
        try "rows: [\n\(body)]\n".write(toFile: outputFile, atomically: true, encoding: .utf8)

        print("""
            total=\(database.rows.count) written=\(entries.count) \
            failed=\(failed) duplicated=\(duplicated) -> \(outputFile)
            """)
        if entries.isEmpty {
            throw ExitCode.failure
        }
    }

    static func decrypt(_ base64: String, key: SymmetricKey, iv: AES._CBC.IV) throws -> String {
        guard let ciphertext = Data(base64Encoded: base64) else {
            throw DecryptError.invalidBase64
        }
        // swift-crypto 의 CBC 구현은 블록 길이가 맞지 않으면 trap 하므로 미리 검사한다.
        guard !ciphertext.isEmpty, ciphertext.count.isMultiple(of: 16) else {
            throw DecryptError.invalidBlockLength(ciphertext.count)
        }
        let plaintext = try AES._CBC.decrypt(ciphertext, using: key, iv: iv)
        guard let keyword = String(data: plaintext, encoding: .utf8) else {
            throw DecryptError.invalidUTF8
        }
        return keyword.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func bytes(hex: String) -> [UInt8]? {
        let hex = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard hex.count.isMultiple(of: 2) else {
            return nil
        }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(hex.count / 2)
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else {
                return nil
            }
            bytes.append(byte)
            index = next
        }
        return bytes
    }

    static func escape(_ value: String) -> String {
        value.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
    }

    static func printError(_ message: String) {
        FileHandle.standardError.write(Data((message + "\n").utf8))
    }
}
