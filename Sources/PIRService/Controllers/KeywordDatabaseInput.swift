import _CryptoExtras
import Crypto
import Foundation
import HomomorphicEncryptionProtobuf
import Logging
import PrivateInformationRetrieval
import PrivateInformationRetrievalProtobuf

/// PROCESS 입력(`inputDatabase`)을 읽는다.
///
/// - `.json`: `{"rows": [{"keyword": "...", "value": "1"}]}`
/// - 그 외(`.txtpb`, `.binpb`): 평문 `KeywordDatabase` protobuf.
///
/// `decryptionKeyFile` 이 있으면 keyword 는 모두 base64(AES-256-CBC 암호문)여야 하고 메모리에서만 복호화한다.
/// 없으면 모두 평문이어야 한다. 설정과 내용이 다르면 실패한다.
/// 오류와 로그에는 keyword 나 키 값을 남기지 않고 행 번호만 남긴다.
enum KeywordDatabaseInput {
    enum InputError: Error, LocalizedError, Equatable {
        case empty
        case missingDecryptionKeyFile
        case unexpectedPlaintext
        case unsupportedKeyFile(String)
        case invalidRows(reason: String, count: Int, firstRows: [Int])

        var errorDescription: String? {
            switch self {
            case .empty:
                "Input database has no rows"
            case .missingDecryptionKeyFile:
                "Input database is encrypted but 'decryptionKeyFile' is not set in the process configuration"
            case .unexpectedPlaintext:
                "'decryptionKeyFile' is set in the process configuration but the input database is not encrypted"
            case let .unsupportedKeyFile(reason):
                "Invalid decryption key file: \(reason)"
            case let .invalidRows(reason, count, firstRows):
                "\(count) row(s) in the input database are invalid (\(reason)), first rows: \(firstRows)"
            }
        }
    }

    /// 복호화 키 파일. `source` 같은 다른 필드는 무시한다.
    struct DecryptionKey: Sendable {
        private struct File: Decodable {
            enum CodingKeys: String, CodingKey {
                case algorithm
                case padding
                case keyHex = "key_hex"
                case ivHex = "iv_hex"
            }

            let algorithm: String
            let padding: String
            let keyHex: String
            let ivHex: String
        }

        /// Linux 의 swift-crypto 에서는 `SymmetricKey` 가 `Sendable` 이 아니라서 바이트로 보관한다.
        let key: [UInt8]
        let iv: [UInt8]

        init(contentsOf url: URL) throws {
            let file = try JSONDecoder().decode(File.self, from: Data(contentsOf: url))
            guard file.algorithm.uppercased() == "AES-256-CBC" else {
                throw InputError.unsupportedKeyFile("algorithm must be AES-256-CBC, found \(file.algorithm)")
            }
            guard file.padding.uppercased() == "PKCS7" else {
                throw InputError.unsupportedKeyFile("padding must be PKCS7, found \(file.padding)")
            }
            guard let key = [UInt8](hexEncoded: file.keyHex), key.count == 32 else {
                throw InputError.unsupportedKeyFile("key_hex must be 32 bytes in hex")
            }
            guard let iv = [UInt8](hexEncoded: file.ivHex), iv.count == 16 else {
                throw InputError.unsupportedKeyFile("iv_hex must be 16 bytes in hex")
            }
            self.key = key
            self.iv = iv
        }

        /// 복호화할 수 없으면 `nil`.
        func decrypt(_ base64: String) -> String? {
            // swift-crypto 의 CBC 구현은 블록 길이가 맞지 않으면 trap 하므로 미리 검사한다.
            guard let ciphertext = KeywordDatabaseInput.ciphertext(base64),
                  let iv = try? AES._CBC.IV(ivBytes: iv),
                  let plaintext = try? AES._CBC.decrypt(ciphertext, using: SymmetricKey(data: key), iv: iv)
            else {
                return nil
            }
            return String(data: plaintext, encoding: .utf8)
        }
    }

    private struct JSONDatabase: Decodable {
        struct Row: Decodable, Sendable {
            let keyword: String
            let value: String?
        }

        let rows: [Row]
    }

    static func load(
        from path: String,
        decryptionKeyFile: String?,
        logger: Logger) async throws -> [KeywordValuePair]
    {
        let database: [KeywordValuePair] = if path.lowercased().hasSuffix(".json") {
            try await loadJSON(from: path, decryptionKeyFile: decryptionKeyFile, logger: logger)
        } else if decryptionKeyFile != nil {
            throw InputError.unexpectedPlaintext
        } else {
            try Apple_SwiftHomomorphicEncryption_Pir_V1_KeywordDatabase(from: path).native()
        }
        guard !database.isEmpty else {
            throw InputError.empty
        }
        return database
    }

    private static func loadJSON(
        from path: String,
        decryptionKeyFile: String?,
        logger: Logger) async throws -> [KeywordValuePair]
    {
        let rows = try JSONDecoder().decode(
            JSONDatabase.self,
            from: Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe)).rows

        // URL 에는 base64 에 없는 '.' 이 있고 전화번호는 암호문 길이가 될 수 없어 평문과 암호문을 구분할 수 있다.
        // 일부 행만 암호문이 아니면 아래 복호화에서 행 번호와 함께 실패한다.
        guard !rows.isEmpty else {
            throw InputError.empty
        }
        let hasCiphertext = rows.contains { ciphertext($0.keyword) != nil }
        let key: DecryptionKey?
        if let decryptionKeyFile {
            guard hasCiphertext else {
                throw InputError.unexpectedPlaintext
            }
            key = try DecryptionKey(contentsOf: URL(fileURLWithPath: decryptionKeyFile))
            logger.info("Decrypting \(rows.count) keywords in memory")
        } else {
            guard !hasCiphertext else {
                throw InputError.missingDecryptionKeyFile
            }
            key = nil
        }

        let keywords = try await plaintextKeywords(rows: rows, key: key)
        var seen = Set<String>(minimumCapacity: rows.count)
        var database: [KeywordValuePair] = []
        database.reserveCapacity(rows.count)
        for (row, keyword) in zip(rows, keywords) where seen.insert(keyword).inserted {
            database.append(KeywordValuePair(keyword: Array(keyword.utf8), value: Array((row.value ?? "1").utf8)))
        }
        logger.info("Loaded \(database.count) keywords, skipped \(rows.count - database.count) duplicates")
        return database
    }

    /// 행 순서대로 평문 keyword 를 돌려준다. 하나라도 잘못된 행이 있으면 실패한다.
    private static func plaintextKeywords(rows: [JSONDatabase.Row], key: DecryptionKey?) async throws -> [String] {
        let chunkSize = 50000
        let chunks = try await withThrowingTaskGroup(of: (Int, [String?]).self) { group in
            for start in stride(from: 0, to: rows.count, by: chunkSize) {
                group.addTask {
                    let chunk = rows[start..<min(start + chunkSize, rows.count)]
                    return (start, chunk.map { row in
                        let keyword = (key.map { $0.decrypt(row.keyword) } ?? row.keyword)?
                            .trimmingCharacters(in: .whitespacesAndNewlines)
                        return keyword?.isEmpty == false ? keyword : nil
                    })
                }
            }
            var chunks: [Int: [String?]] = [:]
            for try await (start, keywords) in group {
                chunks[start] = keywords
            }
            return chunks
        }

        var keywords: [String] = []
        keywords.reserveCapacity(rows.count)
        var invalidCount = 0
        var firstInvalidRows: [Int] = []
        for start in stride(from: 0, to: rows.count, by: chunkSize) {
            for (offset, keyword) in (chunks[start] ?? []).enumerated() {
                if let keyword {
                    keywords.append(keyword)
                } else {
                    invalidCount += 1
                    if firstInvalidRows.count < 10 {
                        firstInvalidRows.append(start + offset + 1)
                    }
                }
            }
        }
        guard invalidCount == 0 else {
            throw InputError.invalidRows(
                reason: key == nil ? "empty keyword" : "cannot be decrypted or empty",
                count: invalidCount,
                firstRows: firstInvalidRows)
        }
        return keywords
    }

    /// base64 로 인코딩된 AES 블록이면 그 바이트, 아니면 `nil`.
    private static func ciphertext(_ keyword: String) -> Data? {
        guard keyword.utf8.count >= 24, keyword.utf8.count.isMultiple(of: 4), !keyword.utf8.contains(UInt8(ascii: ".")),
              let data = Data(base64Encoded: keyword), data.count.isMultiple(of: 16)
        else {
            return nil
        }
        return data
    }
}
