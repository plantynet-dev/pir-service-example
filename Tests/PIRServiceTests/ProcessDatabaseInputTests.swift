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
        let reason = "cannot be decrypted or empty"

        // 손상된 행, 평문이 섞인 행
        try fixture.writeRows(valid + ["9ZmF0b2Jhc2U2NGNoYXJz", "plain.com"])
        try await expectFailure(.invalidRows(reason: reason, count: 2, firstRows: [3, 4]))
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
        try await expectFailure(.invalidRows(reason: reason, count: 2, firstRows: [1, 2]))
        try fixture.writeKey(keyHex: "abcd")
        try await expectFailure(.unsupportedKeyFile("key_hex must be 32 bytes in hex"))
        try fixture.writeKey(algorithm: "AES-128-CBC")
        try await expectFailure(.unsupportedKeyFile("algorithm must be AES-256-CBC, found AES-128-CBC"))
    }

    @Test
    func encryptedInputRequiresKeyFile() async throws {
        let fixture = try Fixture(input: "list.json", keyFile: nil)
        for rows in try [[Self.encrypt("a.com")], ["plain.com", Self.encrypt("a.com")]] {
            try fixture.writeRows(rows)
            await #expect(throws: KeywordDatabaseInput.InputError.missingDecryptionKeyFile) {
                try await fixture.service.processDatabases()
            }
        }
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
