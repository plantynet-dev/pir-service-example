import BloomFilterCore
import Foundation
import PrivateInformationRetrieval

/// `{fileStem}-prefilter.json`(메타데이터)과 `.dat`(비트 배열) 파일. PROCESS 가 만들고 RELOAD 가 메모리에 올린다.
struct PrefilterFiles {
    /// Apple 이 URL 필터 usecase 에 요구하는 이름의 끝부분. 이 usecase 만 prefilter 를 쓴다.
    static let urlFilterUsecaseSuffix = ".url.filtering"

    let metadataPath: String

    var dataPath: String {
        (metadataPath as NSString).deletingPathExtension + ".dat"
    }

    var paths: [String] {
        [metadataPath, dataPath]
    }

    init(metadataPath: String) {
        self.metadataPath = metadataPath
    }

    init(directory: String, fileStem: String) {
        self.init(metadataPath: (directory as NSString).appendingPathComponent("\(fileStem)-prefilter.json"))
    }

    static func isUsed(byUsecase name: String) -> Bool {
        name.hasSuffix(urlFilterUsecaseSuffix)
    }

    func write(database: [KeywordValuePair], version: String, generatedAt: Date) throws {
        let filter = BloomFilter(items: database.lazy.map { String(decoding: $0.keyword, as: UTF8.self) })
        _ = try filter.writeSplit(
            to: URL(fileURLWithPath: metadataPath),
            version: version,
            generatedAt: generatedAt)
    }

    /// 파일이 없으면 `nil`, 크기나 SHA-256 이 맞지 않으면 오류.
    func load() throws -> PrefilterStore.Snapshot? {
        guard FileManager.default.fileExists(atPath: metadataPath) else {
            return nil
        }
        let url = URL(fileURLWithPath: metadataPath)
        return try PrefilterStore.Snapshot(
            metadata: Data(contentsOf: url),
            data: BloomFilter.load(fromJSONAt: url).getData())
    }
}
