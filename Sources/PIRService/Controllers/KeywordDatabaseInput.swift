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
/// 잘못된 행은 행 번호(1부터)와 파일에 적힌 keyword 를 오류로 알린다. 복호화한 평문이나 키 값은 남기지 않는다.
enum KeywordDatabaseInput {
    /// 오류로 알릴 행. `keyword` 는 파일에 적힌 그대로이며(암호화된 목록이면 암호문) 읽을 수 없으면 `nil`.
    struct InvalidRow: Equatable, Sendable, CustomStringConvertible {
        private static let maxKeywordLength = 200

        let number: Int
        let keyword: String?
        let reason: String

        var description: String {
            guard let keyword else {
                return "row \(number): \(reason)"
            }
            let shown = keyword.prefix(Self.maxKeywordLength)
            let suffix = shown.endIndex == keyword.endIndex ? "" : "…"
            return "row \(number) \(String(shown).debugDescription)\(suffix): \(reason)"
        }
    }

    enum InputError: Error, LocalizedError, Equatable, CustomStringConvertible {
        static let maxReportedRows = 20

        case empty
        case missingDecryptionKeyFile
        case unexpectedPlaintext
        case unsupportedKeyFile(String)
        /// `rows` 는 앞에서부터 `maxReportedRows` 개까지만 담는다.
        case invalidRows(count: Int, rows: [InvalidRow])

        var description: String {
            errorDescription ?? "Invalid input database"
        }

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
            case let .invalidRows(count, rows):
                "\(count) row(s) in the input database are invalid: "
                    + rows.map(\.description).joined(separator: "; ")
                    + (count > rows.count ? "; and \(count - rows.count) more" : "")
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
        /// 형식이 틀린 행에서 멈추지 않고 잘못된 행을 모두 모으려고 디코딩 오류를 값으로 담는다.
        enum Row: Decodable, Sendable {
            enum CodingKeys: String, CodingKey {
                case keyword
                case value
            }

            case valid(keyword: String, value: String?)
            case invalid(keyword: String?, reason: String)

            init(from decoder: any Decoder) throws {
                guard let container = try? decoder.container(keyedBy: CodingKeys.self) else {
                    self = .invalid(keyword: nil, reason: "row is not an object")
                    return
                }
                guard let keyword = try? container.decode(String.self, forKey: .keyword) else {
                    self = .invalid(keyword: nil, reason: Self.problem(with: .keyword, in: container))
                    return
                }
                do {
                    self = try .valid(
                        keyword: keyword,
                        value: container.decodeIfPresent(String.self, forKey: .value))
                } catch {
                    self = .invalid(keyword: keyword, reason: Self.problem(with: .value, in: container))
                }
            }

            private static func problem(
                with key: CodingKeys,
                in container: KeyedDecodingContainer<CodingKeys>) -> String
            {
                let name = key.rawValue
                guard container.contains(key) else {
                    return "\(name) is missing"
                }
                if (try? container.decodeNil(forKey: key)) == true {
                    return "\(name) is null"
                }
                if let bool = try? container.decode(Bool.self, forKey: key) {
                    return "\(name) must be a string, found \(bool)"
                }
                if let number = try? container.decode(Decimal.self, forKey: key) {
                    return "\(name) must be a string, found \(number)"
                }
                if (try? container.nestedUnkeyedContainer(forKey: key)) != nil {
                    return "\(name) must be a string, found an array"
                }
                if (try? container.nestedContainer(keyedBy: CodingKeys.self, forKey: key)) != nil {
                    return "\(name) must be a string, found an object"
                }
                return "\(name) is not a valid string"
            }
        }

        let rows: [Row]
    }

    /// 버킷 하나에 항목 하나만 넣어도 들어가는 value 의 최대 바이트 수. `HashBucket` 직렬화 형식을 따른다.
    ///
    /// 넘으면 라이브러리가 복호화한 keyword 를 바이트로 오류에 남기므로 목록을 읽을 때 먼저 걸러낸다.
    static func maxValueSize(maxSerializedBucketSize: Int) -> Int {
        let slotCount = MemoryLayout<UInt8>.size
        let keywordHash = MemoryLayout<UInt64>.size
        let valueSize = MemoryLayout<UInt16>.size
        return maxSerializedBucketSize - slotCount - keywordHash - valueSize
    }

    /// - Parameter maxValueSize: `.json` 의 value 최대 바이트 수.
    static func load(
        from path: String,
        decryptionKeyFile: String?,
        maxValueSize: Int,
        logger: Logger) async throws -> [KeywordValuePair]
    {
        let database: [KeywordValuePair] = if path.lowercased().hasSuffix(".json") {
            try await loadJSON(
                from: path,
                decryptionKeyFile: decryptionKeyFile,
                maxValueSize: maxValueSize,
                logger: logger)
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
        maxValueSize: Int,
        logger: Logger) async throws -> [KeywordValuePair]
    {
        let rows = try JSONDecoder().decode(
            JSONDatabase.self,
            from: Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe)).rows

        guard !rows.isEmpty else {
            throw InputError.empty
        }
        // URL 에는 base64 에 없는 '.' 이 있고 전화번호는 암호문 길이가 될 수 없어 평문과 암호문을 구분할 수 있다.
        // 키 설정과 목록 전체가 어긋나면 그 사실만, 일부 행만 어긋나면 아래에서 그 행들을 알린다.
        let key: DecryptionKey?
        if let decryptionKeyFile {
            guard rows.contains(where: isCiphertext) else {
                throw InputError.unexpectedPlaintext
            }
            key = try DecryptionKey(contentsOf: URL(fileURLWithPath: decryptionKeyFile))
            logger.info("Decrypting \(rows.count) keywords in memory")
        } else {
            guard !rows.allSatisfy(isCiphertext) else {
                throw InputError.missingDecryptionKeyFile
            }
            key = nil
        }

        let keywords = try await plaintextKeywords(rows: rows, key: key, maxValueSize: maxValueSize)
        // String 은 유니코드 정규화 형식(NFC, NFD)만 다른 값을 같다고 보므로 바이트로 비교한다.
        var seen = Set<[UInt8]>(minimumCapacity: rows.count)
        var database: [KeywordValuePair] = []
        database.reserveCapacity(rows.count)
        for (row, plaintext) in zip(rows, keywords) {
            let keyword = Array(plaintext.utf8)
            guard case let .valid(_, value) = row, seen.insert(keyword).inserted else { continue }
            database.append(KeywordValuePair(keyword: keyword, value: Array((value ?? "1").utf8)))
        }
        logger.info("Loaded \(database.count) keywords, skipped \(rows.count - database.count) duplicates")
        return database
    }

    private static func isCiphertext(_ row: JSONDatabase.Row) -> Bool {
        guard case let .valid(keyword, _) = row else { return false }
        return ciphertext(keyword) != nil
    }

    /// 평문 keyword. 잘못된 행이면 `nil`.
    private static func plaintextKeyword(
        of row: JSONDatabase.Row,
        key: DecryptionKey?,
        maxValueSize: Int) -> String?
    {
        guard case let .valid(source, value) = row, (value?.utf8.count ?? 0) <= maxValueSize else { return nil }
        let plaintext: String?
        if let key {
            plaintext = key.decrypt(source)
        } else {
            plaintext = ciphertext(source) == nil ? source : nil
        }
        guard let keyword = plaintext?.trimmingCharacters(in: .whitespacesAndNewlines), !keyword.isEmpty else {
            return nil
        }
        return keyword
    }

    /// `plaintextKeyword(of:key:maxValueSize:)` 가 `nil` 인 행의 설명.
    private static func invalidRow(
        _ row: JSONDatabase.Row,
        number: Int,
        key: DecryptionKey?,
        maxValueSize: Int) -> InvalidRow
    {
        switch row {
        case let .invalid(keyword, reason):
            return InvalidRow(number: number, keyword: keyword, reason: reason)
        case let .valid(source, value):
            let reason = if let value, value.utf8.count > maxValueSize {
                "value is \(value.utf8.count) bytes, maximum is \(maxValueSize)"
            } else if source.allSatisfy(\.isWhitespace) {
                "keyword is empty"
            } else if let key {
                if ciphertext(source) == nil {
                    "keyword is not encrypted"
                } else if key.decrypt(source) == nil {
                    "keyword cannot be decrypted"
                } else {
                    "decrypted keyword is empty"
                }
            } else {
                "keyword looks encrypted but 'decryptionKeyFile' is not set"
            }
            return InvalidRow(number: number, keyword: source, reason: reason)
        }
    }

    /// 행 순서대로 평문 keyword 를 돌려준다. 하나라도 잘못된 행이 있으면 실패한다.
    private static func plaintextKeywords(
        rows: [JSONDatabase.Row],
        key: DecryptionKey?,
        maxValueSize: Int) async throws -> [String]
    {
        let chunkSize = 50000
        let chunks = await withTaskGroup(of: (Int, [String?]).self) { group in
            for start in stride(from: 0, to: rows.count, by: chunkSize) {
                group.addTask {
                    let chunk = rows[start..<min(start + chunkSize, rows.count)]
                    return (start, chunk.map { plaintextKeyword(of: $0, key: key, maxValueSize: maxValueSize) })
                }
            }
            var chunks: [Int: [String?]] = [:]
            for await (start, keywords) in group {
                chunks[start] = keywords
            }
            return chunks
        }

        var keywords: [String] = []
        keywords.reserveCapacity(rows.count)
        var invalidCount = 0
        var invalidRows: [InvalidRow] = []
        for start in stride(from: 0, to: rows.count, by: chunkSize) {
            for (offset, keyword) in (chunks[start] ?? []).enumerated() {
                if let keyword {
                    keywords.append(keyword)
                } else {
                    invalidCount += 1
                    if invalidRows.count < InputError.maxReportedRows {
                        let index = start + offset
                        invalidRows.append(invalidRow(
                            rows[index], number: index + 1, key: key, maxValueSize: maxValueSize))
                    }
                }
            }
        }
        guard invalidCount == 0 else {
            throw InputError.invalidRows(count: invalidCount, rows: invalidRows)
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
