import BloomFilterCore
import Foundation
import Logging

// DB 재생성 시 기존 산출물을 지운 뒤 다시 쓰면, 중간에 실패했을 때 DB 가 없거나 일부 shard 만 남는다.
// 여기서는 같은 디렉터리 아래 임시 디렉터리에 새 산출물을 만든 뒤 검증하고, 기존 파일과 한꺼번에 교체한다.
//
// 교체 순서:
//   1. `.pir-backup-<UUID>/manifest.json` 에 기존 파일 목록을 기록
//   2. 기존 파일을 백업 디렉터리로 이동
//   3. 새 파일을 제자리로 이동
//   4. `completed` 표시를 남기고 백업 디렉터리 삭제
// 2~3 중 실패하면 백업에서 되돌린다. 프로세스가 도중에 종료되면 다음 실행 때
// `recoverInterruptedSwap()` 이 `completed` 가 없는 백업을 되돌리고, 있는 백업은 지운다.
extension InternalPIRProcessDatabase {
    struct OutputFilesError: Error, LocalizedError {
        let message: String

        var errorDescription: String? {
            message
        }
    }

    /// 설정에서 정해지는 산출물 경로들. 경로는 `argumentsWithPathsResolved` 로 절대 경로가 된 상태여야 한다.
    struct OutputFiles {
        static let stagingPrefix = ".pir-staging-"
        static let backupPrefix = ".pir-backup-"
        /// 임시/백업 디렉터리가 어느 산출물의 것인지 구분하기 위해 기록하는 파일.
        static let ownerFileName = "owner"
        static let manifestFileName = "manifest.json"
        static let completedFileName = "completed"

        struct Manifest: Codable {
            struct Entry: Codable {
                let originalPath: String
                let backupName: String
            }

            let entries: [Entry]
        }

        let databaseTemplate: String
        let parametersTemplate: String
        let evaluationKeyConfig: String?
        /// prefilter 를 쓰지 않는 usecase 이면 `nil`.
        let prefilter: PrefilterFiles?

        private let fileManager = FileManager.default
        private let logger = Logger(label: "PIRProcessDatabase")

        init(config: Arguments, prefilterFileStem: String? = nil) {
            self.databaseTemplate = config.outputDatabase
            self.parametersTemplate = config.outputPirParameters
            self.evaluationKeyConfig = config.outputEvaluationKeyConfig
            self.prefilter = prefilterFileStem.map {
                PrefilterFiles(
                    directory: (config.outputDatabase as NSString).deletingLastPathComponent,
                    fileStem: $0)
            }
        }

        /// 임시/백업 디렉터리를 만드는 위치. rename 이 원자적이도록 산출물과 같은 디렉터리를 쓴다.
        private var workDirectory: String {
            (databaseTemplate as NSString).deletingLastPathComponent
        }

        /// 다른 usecase 의 임시/백업 디렉터리와 구분하기 위한 식별자.
        private var owner: String {
            databaseTemplate
        }

        private var isSharded: Bool {
            databaseTemplate.contains("SHARD_ID")
        }

        // MARK: 생성

        func createStagingDirectory() throws -> String {
            let path = (workDirectory as NSString).appendingPathComponent(Self.stagingPrefix + UUID().uuidString)
            try fileManager.createDirectory(atPath: path, withIntermediateDirectories: true)
            try owner.write(
                toFile: (path as NSString).appendingPathComponent(Self.ownerFileName),
                atomically: true,
                encoding: .utf8)
            return path
        }

        /// 출력 경로만 임시 디렉터리로 바꾼 설정.
        func staged(_ config: Arguments, in stagingDirectory: String) -> Arguments {
            func staged(_ path: String) -> String {
                (stagingDirectory as NSString).appendingPathComponent((path as NSString).lastPathComponent)
            }
            return Arguments(
                inputDatabase: config.inputDatabase,
                outputDatabase: staged(config.outputDatabase),
                outputPirParameters: staged(config.outputPirParameters),
                rlweParameters: config.rlweParameters,
                outputEvaluationKeyConfig: config.outputEvaluationKeyConfig.map(staged),
                sharding: config.sharding,
                shardingFunction: config.shardingFunction,
                cuckooTableArguments: config.cuckooTableArguments,
                algorithm: config.algorithm,
                keyCompression: config.keyCompression,
                useMaxSerializedBucketSize: config.useMaxSerializedBucketSize,
                symmetricPirArguments: config.symmetricPirArguments,
                trialsPerShard: config.trialsPerShard,
                decryptionKeyFile: config.decryptionKeyFile)
        }

        func stagedPrefilter(in stagingDirectory: String) -> PrefilterFiles? {
            prefilter.map { prefilter in
                PrefilterFiles(metadataPath: (stagingDirectory as NSString)
                    .appendingPathComponent((prefilter.metadataPath as NSString).lastPathComponent))
            }
        }

        // MARK: prefilter 버전

        func nextPrefilterVersion(generatedAt: Date) throws -> String {
            let calendar = Calendar(identifier: .gregorian)
            let startOfDay = calendar.startOfDay(for: generatedAt)
            guard
                let nextDay = calendar.date(byAdding: .day, value: 1, to: startOfDay)
            else {
                return "bf-\(dayString(from: generatedAt))-1"
            }

            let versionPrefix = "bf-\(dayString(from: generatedAt))-"
            let jsonFiles = try FileManager.default.contentsOfDirectory(
                at: URL(fileURLWithPath: workDirectory, isDirectory: true),
                includingPropertiesForKeys: nil,
                options: [.skipsHiddenFiles]
            )
            var todayCount = 0
            var maxTodaySequence: Int?
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .custom { dec in
                let container = try dec.singleValueContainer()
                let value = try container.decode(String.self)
                if let date = Self.seoulDateFormatter().date(from: value) {
                    return date
                }
                if let date = ISO8601DateFormatter().date(from: value) {
                    return date
                }
                throw DecodingError.dataCorruptedError(
                    in: container,
                    debugDescription: "Invalid date format for generatedAt: \(value)")
            }

            for fileURL in jsonFiles where fileURL.pathExtension == "json" && fileURL.lastPathComponent.hasSuffix("-prefilter.json") {
                guard let data = try? Data(contentsOf: fileURL) else { continue }
                guard let metadata = try? decoder.decode(BloomFilterSplitMetadata.self, from: data) else { continue }
                let createdAt = metadata.generatedAt
                guard createdAt >= startOfDay && createdAt < nextDay else { continue }
                todayCount += 1
                if
                    let version = metadata.version,
                    version.hasPrefix(versionPrefix),
                    let sequence = Int(version.dropFirst(versionPrefix.count))
                {
                    maxTodaySequence = max(maxTodaySequence ?? 0, sequence)
                }
            }
            if let last = maxTodaySequence {
                return "\(versionPrefix)\(last + 1)"
            }
            if todayCount > 0 {
                // 기존 같은 날짜 파일은 있으나 version 필드가 없던 이전 포맷이면 개수 기준으로 이어간다.
                return "\(versionPrefix)\(todayCount + 1)"
            }
            return "\(versionPrefix)1"
        }

        private func dayString(from date: Date) -> String {
            let formatter = DateFormatter()
            formatter.calendar = Calendar(identifier: .gregorian)
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.timeZone = .current
            formatter.dateFormat = "yyyy-MM-dd"
            return formatter.string(from: date)
        }

        private static func seoulDateFormatter() -> DateFormatter {
            let formatter = DateFormatter()
            formatter.calendar = Calendar(identifier: .gregorian)
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.timeZone = TimeZone(identifier: "Asia/Seoul")
            formatter.dateFormat = "yyyy-MM-dd'T'HH:mm:ss"
            return formatter
        }

        // MARK: 검증

        /// 임시 디렉터리의 산출물이 shard 0..<expectedShardCount 를 빠짐없이 갖췄는지 확인하고,
        /// 제자리로 옮길 (원본, 대상) 목록을 돌려준다.
        func validatedMoves(
            fromStagingDirectory stagingDirectory: String,
            expectedShardCount: Int) throws -> [(from: String, to: String)]
        {
            func staged(_ template: String) -> String {
                (stagingDirectory as NSString).appendingPathComponent((template as NSString).lastPathComponent)
            }
            var moves: [(from: String, to: String)] = []
            if isSharded {
                let expected = Set(0..<expectedShardCount)
                for template in [databaseTemplate, parametersTemplate] {
                    let files = try Self.shardFiles(matching: staged(template), fileManager: fileManager)
                    guard Set(files.keys) == expected else {
                        throw OutputFilesError(message: """
                            Processed outputs are incomplete for \(template): \
                            expected shards 0..<\(expectedShardCount), found \(files.keys.sorted())
                            """)
                    }
                    for (shardID, path) in files {
                        moves.append((path, template.replacingOccurrences(of: "SHARD_ID", with: String(shardID))))
                    }
                }
            } else {
                guard expectedShardCount == 1 else {
                    throw OutputFilesError(message: """
                        Output path \(databaseTemplate) has no SHARD_ID but \(expectedShardCount) shards were processed
                        """)
                }
                for template in [databaseTemplate, parametersTemplate] {
                    let path = staged(template)
                    guard fileManager.fileExists(atPath: path) else {
                        throw OutputFilesError(message: "Processed output is missing: \(path)")
                    }
                    moves.append((path, template))
                }
            }
            if let evaluationKeyConfig {
                let path = staged(evaluationKeyConfig)
                guard fileManager.fileExists(atPath: path) else {
                    throw OutputFilesError(message: "Processed output is missing: \(path)")
                }
                moves.append((path, evaluationKeyConfig))
            }
            for output in prefilter?.paths ?? [] {
                let path = staged(output)
                guard fileManager.fileExists(atPath: path) else {
                    throw OutputFilesError(message: "Processed output is missing: \(path)")
                }
                moves.append((path, output))
            }
            return moves
        }

        // MARK: 교체

        func swap(in moves: [(from: String, to: String)]) throws {
            let backupDirectory = (workDirectory as NSString)
                .appendingPathComponent(Self.backupPrefix + UUID().uuidString)
            try fileManager.createDirectory(atPath: backupDirectory, withIntermediateDirectories: true)
            try owner.write(
                toFile: (backupDirectory as NSString).appendingPathComponent(Self.ownerFileName),
                atomically: true,
                encoding: .utf8)

            let manifest = try Manifest(entries: existingOutputs().enumerated().map { index, path in
                .init(originalPath: path, backupName: "\(index)-\((path as NSString).lastPathComponent)")
            })
            try JSONEncoder().encode(manifest)
                .write(to: URL(fileURLWithPath: (backupDirectory as NSString)
                        .appendingPathComponent(Self.manifestFileName)), options: .atomic)

            do {
                for entry in manifest.entries {
                    try fileManager.moveItem(
                        atPath: entry.originalPath,
                        toPath: (backupDirectory as NSString).appendingPathComponent(entry.backupName))
                }
                for move in moves {
                    try fileManager.moveItem(atPath: move.from, toPath: move.to)
                }
            } catch {
                logger.error("Failed to replace PIR outputs, restoring previous outputs: \(error)")
                try restore(manifest: manifest, backupDirectory: backupDirectory)
                try? fileManager.removeItem(atPath: backupDirectory)
                throw error
            }

            // 여기부터는 새 산출물이 완전히 자리잡은 상태다. 이후 종료되어도 복구 시 백업만 지운다.
            fileManager.createFile(
                atPath: (backupDirectory as NSString).appendingPathComponent(Self.completedFileName),
                contents: nil)
            try fileManager.removeItem(atPath: backupDirectory)
        }

        // MARK: 복구

        /// 교체 도중 종료되어 남은 백업 디렉터리를 처리한다.
        func recoverInterruptedSwap() throws {
            for backupDirectory in try ownedDirectories(prefix: Self.backupPrefix) {
                let completed = fileManager.fileExists(
                    atPath: (backupDirectory as NSString).appendingPathComponent(Self.completedFileName))
                if !completed {
                    let manifestData = try Data(contentsOf: URL(fileURLWithPath: (backupDirectory as NSString)
                            .appendingPathComponent(Self.manifestFileName)))
                    let manifest = try JSONDecoder().decode(Manifest.self, from: manifestData)
                    logger.warning("Found interrupted PIR output replacement, restoring previous outputs from \(backupDirectory)")
                    try restore(manifest: manifest, backupDirectory: backupDirectory)
                }
                try fileManager.removeItem(atPath: backupDirectory)
            }
        }

        func removeLeftoverStagingDirectories() throws {
            for stagingDirectory in try ownedDirectories(prefix: Self.stagingPrefix) {
                logger.info("Removing leftover staging directory \(stagingDirectory)")
                try fileManager.removeItem(atPath: stagingDirectory)
            }
        }

        /// 백업한 파일을 제자리로 되돌리고, 그 사이 옮겨진 새 파일은 지운다.
        /// 새 파일은 기존 파일을 모두 백업한 뒤에만 옮기므로, 백업이 없는 원본 경로의 파일은 기존 파일이다.
        private func restore(manifest: Manifest, backupDirectory: String) throws {
            let originals = Set(manifest.entries.map(\.originalPath))
            for path in try existingOutputs() where !originals.contains(path) {
                try fileManager.removeItem(atPath: path)
            }
            for entry in manifest.entries {
                let backupPath = (backupDirectory as NSString).appendingPathComponent(entry.backupName)
                guard fileManager.fileExists(atPath: backupPath) else {
                    continue
                }
                if fileManager.fileExists(atPath: entry.originalPath) {
                    try fileManager.removeItem(atPath: entry.originalPath)
                }
                try fileManager.moveItem(atPath: backupPath, toPath: entry.originalPath)
            }
        }

        // MARK: 파일 찾기

        /// 지금 제자리에 있는 산출물 파일들.
        private func existingOutputs() throws -> [String] {
            var paths: [String] = []
            if isSharded {
                for template in [databaseTemplate, parametersTemplate] {
                    paths += try Self.shardFiles(matching: template, fileManager: fileManager).values
                }
            } else {
                paths += [databaseTemplate, parametersTemplate].filter { fileManager.fileExists(atPath: $0) }
            }
            if let evaluationKeyConfig, fileManager.fileExists(atPath: evaluationKeyConfig) {
                paths.append(evaluationKeyConfig)
            }
            paths += (prefilter?.paths ?? []).filter { fileManager.fileExists(atPath: $0) }
            return paths
        }

        /// `workDirectory` 에서 이 산출물 소유의 임시/백업 디렉터리를 찾는다.
        private func ownedDirectories(prefix: String) throws -> [String] {
            guard fileManager.fileExists(atPath: workDirectory) else {
                return []
            }
            return try fileManager.contentsOfDirectory(atPath: workDirectory)
                .filter { $0.hasPrefix(prefix) }
                .map { (workDirectory as NSString).appendingPathComponent($0) }
                .filter { directory in
                    let ownerFile = (directory as NSString).appendingPathComponent(Self.ownerFileName)
                    return (try? String(contentsOfFile: ownerFile, encoding: .utf8)) == owner
                }
        }

        /// `…/stem-SHARD_ID.suffix` 템플릿에 맞는 파일을 shard 번호별로 찾는다.
        /// shard ID 가 숫자인 파일만 대상으로 해, `url` 과 `url-list` 처럼 이름이 겹치는 다른 산출물을 건드리지 않는다.
        static func shardFiles(matching template: String, fileManager: FileManager) throws -> [Int: String] {
            let directory = (template as NSString).deletingLastPathComponent
            let last = (template as NSString).lastPathComponent
            guard let range = last.range(of: "SHARD_ID"), fileManager.fileExists(atPath: directory) else {
                return [:]
            }
            let prefix = String(last[..<range.lowerBound])
            let suffix = String(last[range.upperBound...])
            var files: [Int: String] = [:]
            for name in try fileManager.contentsOfDirectory(atPath: directory)
                where name.hasPrefix(prefix) && name.hasSuffix(suffix) && name.count > prefix.count + suffix.count
            {
                let shardID = name.dropFirst(prefix.count).dropLast(suffix.count)
                guard shardID.allSatisfy(\.isASCII), shardID.allSatisfy(\.isNumber), let index = Int(shardID),
                      String(index) == shardID
                else {
                    continue
                }
                files[index] = (directory as NSString).appendingPathComponent(name)
            }
            return files
        }
    }
}
