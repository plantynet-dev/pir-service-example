import _CryptoExtras
import BloomFilterCore
import Crypto
import Foundation
import HomomorphicEncryption
import Hummingbird
import HummingbirdTesting
import Logging
@testable import PIRService
@testable import PIRServiceTesting
import PrivateInformationRetrieval
import Testing

/// PROCESS 입력 형식(암호화/평문 JSON, txtpb)과 PROCESS → RELOAD 사이의 prefilter 동작.
@Suite
struct ProcessDatabaseInputTests {
    /// 임시 데이터 디렉터리와 그 위에서 동작하는 ReloadService.
    final class Fixture: Sendable {
        static let keyHex = "706c616e74790000000000000000000000000000000000000000000000000000"
        static let ivHex = "706c616e747900000000000000000000"

        let root: URL
        let data: URL
        let usecaseName: String
        let usecaseStore = UsecaseStore()
        let prefilterStore = PrefilterStore()
        let service: ReloadService

        init(input: String, usecaseName: String = "com.example.url.filtering", keyFile: String? = "key.json") throws {
            self.root = FileManager.default.temporaryDirectory.appendingPathComponent("pir-test-\(UUID().uuidString)")
            self.data = root.appendingPathComponent("data")
            self.usecaseName = usecaseName
            try FileManager.default.createDirectory(at: data, withIntermediateDirectories: true)
            let serviceConfig = root.appendingPathComponent("service-config.json")
            try #"{"dataPath":"data","users":[],"usecases":[{"fileStem":"list","name":"\#(usecaseName)"}]}"#
                .write(to: serviceConfig, atomically: true, encoding: .utf8)
            let keyField = keyFile.map { #""decryptionKeyFile":"\#($0)","# } ?? ""
            try """
                {"inputDatabase":"\(input)",\(keyField)"outputDatabase":"list-SHARD_ID.bin",
                 "outputPirParameters":"list-SHARD_ID.params.txtpb","rlweParameters":"n_4096_logq_27_28_28_logt_5",
                 "sharding":{"shardCount":1},"trialsPerShard":1}
                """.write(to: data.appendingPathComponent("list-config.json"), atomically: true, encoding: .utf8)
            self.service = try ReloadService(
                configFile: serviceConfig,
                usecaseStore: usecaseStore,
                prefilterStore: prefilterStore,
                privacyPassState: PrivacyPassState(userAuthenticator: UserAuthenticator()),
                logger: Logger(label: "test"))
            try writeKey()
        }

        deinit {
            try? FileManager.default.removeItem(at: root)
        }

        func write(_ content: String, to name: String) throws {
            try content.write(to: data.appendingPathComponent(name), atomically: true, encoding: .utf8)
        }

        func writeKey(keyHex: String = keyHex, algorithm: String = "AES-256-CBC") throws {
            try write("""
                {"algorithm":"\(algorithm)","padding":"PKCS7","key_hex":"\(keyHex)","iv_hex":"\(Self.ivHex)",
                 "source":"test"}
                """, to: "key.json")
        }

        func writeRows(_ keywords: [String], to name: String = "list.json") throws {
            let rows = keywords.map { ["keyword": $0, "value": "1"] }
            try JSONSerialization.data(withJSONObject: ["rows": rows]).write(to: data.appendingPathComponent(name))
        }

        func prefilterOnDisk() throws -> BloomFilter {
            try BloomFilter.load(fromJSONAt: data.appendingPathComponent("list-prefilter.json"))
        }

        /// 산출물 파일 이름과 내용.
        func outputs() throws -> [String: Data] {
            var outputs: [String: Data] = [:]
            for name in try FileManager.default.contentsOfDirectory(atPath: data.path)
                where name.hasPrefix("list-") && name != "list-config.json"
            {
                outputs[name] = try Data(contentsOf: data.appendingPathComponent(name))
            }
            return outputs
        }

        func servedPrefilterData() async -> Data? {
            await prefilterStore.get(usecase: usecaseName)?.data
        }

        /// 실제 PIR 질의로 값을 조회한다.
        func query(_ keywords: [String]) async throws -> [String?] {
            let app = try await buildApplication(usecaseStore: usecaseStore, prefilterStore: prefilterStore)
            return try await app.test(.live) { client in
                var pirClient = PIRClient<MulPirClient<Bfv<UInt32>>>(connection: client)
                return try await pirClient.request(keywords: keywords.map { Array($0.utf8) }, usecase: usecaseName)
                    .map { $0.map { String(decoding: $0, as: UTF8.self) } }
            }
        }
    }

    static func encrypt(_ plaintext: String) throws -> String {
        let key = try SymmetricKey(data: #require([UInt8](hexEncoded: Fixture.keyHex)))
        let iv = try AES._CBC.IV(ivBytes: #require([UInt8](hexEncoded: Fixture.ivHex)))
        return try AES._CBC.encrypt(Data(plaintext.utf8), using: key, iv: iv).base64EncodedString()
    }

    @Test
    func encryptedJSON() async throws {
        let fixture = try Fixture(input: "list.json")
        // 마지막 항목은 중복
        try fixture.writeRows(["secret-a.com", "secret-b.com/x?y=1", "secret-a.com"].map(Self.encrypt))
        try await fixture.service.processDatabases()
        try await fixture.service.reloadConfiguration()

        #expect(try await fixture.query(["secret-a.com", "secret-b.com/x?y=1", "other.com"]) == ["1", "1", nil])
        let filter = try fixture.prefilterOnDisk()
        #expect(filter.contains("secret-a.com"))
        #expect(filter.contains("secret-b.com/x?y=1"))
        #expect(!filter.contains("other.com"))
        #expect(await fixture.servedPrefilterData() == filter.getData())

        // 평문이 어떤 파일에도 남지 않아야 한다.
        let files = try #require(FileManager.default.enumerator(at: fixture.root, includingPropertiesForKeys: nil))
            .allObjects.compactMap { $0 as? URL }
        var checked = 0
        for file in files {
            #expect(!file.lastPathComponent.hasPrefix(".pir-"))
            guard let content = try? Data(contentsOf: file) else { continue }
            #expect(content.range(of: Data("secret-".utf8)) == nil, "\(file.lastPathComponent)")
            checked += 1
        }
        #expect(checked >= 7)
    }

    @Test
    func plaintextJSON() async throws {
        let fixture = try Fixture(input: "list.json", keyFile: nil)
        try fixture.writeRows(["a.com", "b.com/x", "a.com"])
        try await fixture.service.reloadConfiguration()
        #expect(try await fixture.query(["a.com", "b.com/x", "c.com"]) == ["1", "1", nil])
        #expect(try fixture.prefilterOnDisk().contains("b.com/x"))
    }

    @Test
    func keepsKeywordsDifferingOnlyInUnicodeNormalization() async throws {
        let fixture = try Fixture(input: "list.json", keyFile: nil)
        let composed = "a.com/\u{AC00}"
        let decomposed = "a.com/\u{1100}\u{1161}"
        try fixture.writeRows([decomposed, composed, composed])
        try await fixture.service.reloadConfiguration()
        #expect(try await fixture.query([composed, decomposed]) == ["1", "1"])
        let filter = try fixture.prefilterOnDisk()
        #expect(filter.contains(composed))
        #expect(filter.contains(decomposed))
    }

    @Test
    func textProtoPrefilterMatchesDatabase() async throws {
        let fixture = try Fixture(input: "list.txtpb", keyFile: nil)
        // 이스케이프한 항목과 한 줄로 쓴 항목도 prefilter 에 DB 와 같은 값으로 들어가야 한다.
        try fixture.write(#"""
            rows: [{
                keyword: "a.com/?q=\"x\"",
                value: "1"
            },
            { keyword: "b.com", value: "1" }]
            """#, to: "list.txtpb")
        try await fixture.service.processDatabases()
        let filter = try fixture.prefilterOnDisk()
        #expect(filter.contains(#"a.com/?q="x""#))
        #expect(filter.contains("b.com"))
        #expect(!filter.contains(#"a.com/?q=\"x\""#))
    }

    @Test
    func prefilterChangesOnlyOnReload() async throws {
        let fixture = try Fixture(input: "list.json")
        try fixture.writeRows([Self.encrypt("old.com")])
        try await fixture.service.reloadConfiguration()
        let old = try #require(await fixture.servedPrefilterData())

        try fixture.writeRows(["new.com", "new2.com"].map(Self.encrypt))
        try await fixture.service.processDatabases()
        let new = try fixture.prefilterOnDisk().getData()
        #expect(new != old)
        // PROCESS 만으로는 PIR DB 도 prefilter 도 바뀌지 않는다.
        #expect(await fixture.servedPrefilterData() == old)
        let app = try await buildApplication(prefilterStore: fixture.prefilterStore)
        try await app.test(.live) { client in
            try await client.execute(uri: "/prefilter/data?usecase=\(fixture.usecaseName)", method: .get) { response in
                #expect(Data(buffer: response.body) == old)
            }
        }
        #expect(try await fixture.query(["old.com", "new.com"]) == ["1", nil])

        try await fixture.service.reloadConfiguration()
        #expect(await fixture.servedPrefilterData() == new)
        #expect(try await fixture.query(["old.com", "new.com"]) == [nil, "1"])
    }

    @Test
    func failedReloadKeepsDatabaseAndPrefilterInSync() async throws {
        let fixture = try Fixture(input: "list.json", keyFile: nil)
        try fixture.writeRows(["old.com"])
        try await fixture.service.reloadConfiguration()
        let old = try #require(await fixture.servedPrefilterData())

        try fixture.writeRows(["new.com", "new2.com"])
        try await fixture.service.processDatabases()

        // 뒤에 오는 usecase 를 읽지 못하면 앞의 usecase 도 바뀌지 않아야 한다.
        try fixture.write("not a params file", to: "broken-0.params.txtpb")
        try """
            {"dataPath":"data","users":[],"usecases":[{"fileStem":"list","name":"\(fixture.usecaseName)"},
             {"fileStem":"broken","name":"com.example.broken"}]}
            """.write(
            to: fixture.root.appendingPathComponent("service-config.json"), atomically: true, encoding: .utf8)
        await #expect(throws: (any Error).self) {
            try await fixture.service.reloadConfiguration()
        }
        #expect(await fixture.servedPrefilterData() == old)
        #expect(try await fixture.query(["old.com", "new.com"]) == ["1", nil])
    }

    @Test
    func invalidInputKeepsPreviousOutputs() async throws {
        typealias InputError = KeywordDatabaseInput.InputError
        let fixture = try Fixture(input: "list.json")
        let valid = try ["a.com", "b.com"].map(Self.encrypt)
        try fixture.writeRows(valid)
        try await fixture.service.processDatabases()
        let previous = try fixture.outputs()
        #expect(previous.count == 4)

        func expectFailure(_ expected: InputError) async throws {
            await #expect(throws: expected) { try await fixture.service.processDatabases() }
            #expect(try fixture.outputs() == previous)
        }
        func rows(_ rows: (Int, String?, String)...) -> InputError {
            .invalidRows(count: rows.count, rows: rows.map { .init(number: $0.0, keyword: $0.1, reason: $0.2) })
        }

        // 손상된 행, 평문이 섞인 행
        try fixture.writeRows(valid + ["9ZmF0b2Jhc2U2NGNoYXJz", "plain.com"])
        try await expectFailure(rows(
            (3, "9ZmF0b2Jhc2U2NGNoYXJz", "keyword is not encrypted"),
            (4, "plain.com", "keyword is not encrypted")))
        try fixture.writeRows([])
        try await expectFailure(.empty)

        // 키가 설정됐는데 전체가 평문이거나, 전체가 깨져 암호문이 하나도 없는 경우
        try fixture.writeRows(["plain-a.com", "plain-b.com"])
        try await expectFailure(.unexpectedPlaintext)
        try fixture.writeRows(["9ZmF0b2Jhc2U2NGNoYXJz"])
        try await expectFailure(.unexpectedPlaintext)

        // 다른 키
        try fixture.writeRows(valid)
        try fixture.writeKey(keyHex: String(repeating: "ab", count: 32))
        try await expectFailure(rows(
            (1, valid[0], "keyword cannot be decrypted"),
            (2, valid[1], "keyword cannot be decrypted")))
        try fixture.writeKey(keyHex: "abcd")
        try await expectFailure(.unsupportedKeyFile("key_hex must be 32 bytes in hex"))
        try fixture.writeKey(algorithm: "AES-128-CBC")
        try await expectFailure(.unsupportedKeyFile("algorithm must be AES-256-CBC, found AES-128-CBC"))
    }

    @Test
    func encryptedInputRequiresKeyFile() async throws {
        let fixture = try Fixture(input: "list.json", keyFile: nil)
        let encrypted = try Self.encrypt("a.com")
        try fixture.writeRows([encrypted])
        await #expect(throws: KeywordDatabaseInput.InputError.missingDecryptionKeyFile) {
            try await fixture.service.processDatabases()
        }
        try fixture.writeRows(["plain.com", encrypted])
        await #expect(throws: KeywordDatabaseInput.InputError.invalidRows(count: 1, rows: [
            .init(number: 2, keyword: encrypted, reason: "keyword looks encrypted but 'decryptionKeyFile' is not set"),
        ])) {
            try await fixture.service.processDatabases()
        }
    }

    @Test
    func reportsEveryInvalidRowWithKeyword() async throws {
        let fixture = try Fixture(input: "list.json", keyFile: nil)
        try fixture.write(#"""
            {"rows": [
              {"keyword": "a.com", "value": "1"},
              {"keyword": " ", "value": "1"},
              {"value": "1"},
              {"keyword": null},
              {"keyword": 12345},
              {"keyword": ["x"]},
              {"keyword": "number.com", "value": 1},
              {"keyword": "bool.com", "value": true},
              {"keyword": "object.com", "value": {"block": "1"}},
              "text.com",
              {"keyword": "novalue.com"}
            ]}
            """#, to: "list.json")
        let error = await #expect(throws: KeywordDatabaseInput.InputError.self) {
            try await fixture.service.processDatabases()
        }
        #expect(error?.localizedDescription == "9 row(s) in the input database are invalid: "
            + #"row 2 " ": keyword is empty; row 3: keyword is missing; row 4: keyword is null; "#
            + "row 5: keyword must be a string, found 12345; row 6: keyword must be a string, found an array; "
            + #"row 7 "number.com": value must be a string, found 1; "#
            + #"row 8 "bool.com": value must be a string, found true; "#
            + #"row 9 "object.com": value must be a string, found an object; row 10: row is not an object"#)
        #expect(error.map { "\($0)" } == error?.localizedDescription)

        // 많으면 앞의 일부만 알린다.
        try fixture.writeRows(["a.com"] + Array(repeating: "", count: 25))
        let many = await #expect(throws: KeywordDatabaseInput.InputError.self) {
            try await fixture.service.processDatabases()
        }
        #expect(many?.localizedDescription.hasSuffix("; and 5 more") == true)
    }

    @Test
    func reportsTooLongValue() async throws {
        let fixture = try Fixture(input: "list.json")
        let keyword = try Self.encrypt("secret.com")
        func write(valueSize: Int) throws {
            let value = String(repeating: "x", count: valueSize)
            try fixture.write(#"{"rows":[{"keyword":"\#(keyword)","value":"\#(value)"}]}"#, to: "list.json")
        }
        try write(valueSize: 70000)
        let error = await #expect(throws: KeywordDatabaseInput.InputError.self) {
            try await fixture.service.processDatabases()
        }
        guard case let .invalidRows(1, rows) = error, let reason = rows.first?.reason,
              let maximum = reason.split(separator: " ").last.flatMap({ Int($0) })
        else {
            Issue.record("unexpected error: \(String(describing: error))")
            return
        }
        #expect(rows.first?.keyword == keyword)
        #expect(reason == "value is 70000 bytes, maximum is \(maximum)")

        // 라이브러리의 한도와 정확히 같아야 한다.
        try write(valueSize: maximum + 1)
        await #expect(throws: KeywordDatabaseInput.InputError.self) { try await fixture.service.processDatabases() }
        try write(valueSize: maximum)
        try await fixture.service.processDatabases()
    }

    @Test
    func textProtoRejectsKeyFile() async throws {
        let fixture = try Fixture(input: "list.txtpb")
        try fixture.write(#"rows { keyword: "a.com" value: "1" }"#, to: "list.txtpb")
        await #expect(throws: KeywordDatabaseInput.InputError.unexpectedPlaintext) {
            try await fixture.service.processDatabases()
        }
    }

    @Test
    func phoneNumberUsecaseHasNoPrefilter() async throws {
        let fixture = try Fixture(input: "list.json", usecaseName: "com.example.lookup.block", keyFile: nil)
        try fixture.writeRows(["+821012345678"])
        try await fixture.service.reloadConfiguration()
        #expect(try await fixture.query(["+821012345678"]) == ["1"])
        #expect(try fixture.outputs().keys.sorted() == ["list-0.bin", "list-0.params.txtpb"])
        #expect(await fixture.servedPrefilterData() == nil)
    }
}
