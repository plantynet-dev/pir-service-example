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

import BloomFilterCore
import Foundation
import Logging
import PrivateInformationRetrieval
import ServiceLifecycle

struct SymmetricPirArguments: Codable, Hashable {
    /// Error encountered on resolving SymmetricPirArguments.
    struct ValidationError: Error {
        let message: String
    }

    /// File path for key with which database will be encrypted.
    ///
    /// This is required, but is an Optional to allow for clearer error message.
    let databaseEncryptionKeyFilePath: String?
    /// Config for Symmetric PIR.
    let configType: SymmetricPirConfigType?

    func resolve() throws -> SymmetricPirConfig {
        guard let databaseEncryptionKeyFilePath else {
            throw ValidationError(message: "'databaseEncryptionKeyFilePath' is missing in symmetric PIR configuration.")
        }
        let secretKeyString = try String(contentsOfFile: databaseEncryptionKeyFilePath, encoding: .utf8)
        guard let secretKey = Array(hexEncoded: secretKeyString) else {
            throw ValidationError(message: "Invalid OPRF key.")
        }
        let configType = configType ?? .OPRF_P384_AES_GCM_192_NONCE_96_TAG_128
        return try SymmetricPirConfig(oprfSecretKey: Secret(value: secretKey), configType: configType)
    }
}

struct ServerConfiguration: Codable {
    struct Usecase: Codable {
        let name: String
        let fileStem: String
        let versionCount: Int?
        let symmetricPirArguments: SymmetricPirArguments?
    }

    struct UserGroup: Codable {
        let tier: UserTier
        let tokens: [String]
    }

    /// PIR params/bin, prefilter, `\(fileStem)-config.json` 등을 둘 루트 디렉터리.
    /// - 절대 경로이면 그대로 사용.
    /// - 상대 경로이면 **서비스 설정 JSON 파일이 있는 디렉터리**를 기준으로 한다.
    /// - 생략하면 기존과 같이 process DB 설정만 `<서비스설정>/data/...`·prefilter·params는 각각 따로 본다.
    let dataPath: String?

    let issuerRequestUri: String?
    let users: [UserGroup]
    let usecases: [Usecase]
}

extension ServerConfiguration {
    /// `dataPath`가 비어 있으면 nil.
    func resolvedDataRootURL(relativeTo serviceConfigURL: URL) -> URL? {
        guard let raw = dataPath?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            return nil
        }
        if (raw as NSString).isAbsolutePath {
            return URL(fileURLWithPath: raw, isDirectory: true).standardizedFileURL
        }
        return serviceConfigURL.deletingLastPathComponent()
            .appendingPathComponent(raw, isDirectory: true)
            .standardizedFileURL
    }

    /// `dataPath` 미사용 시 process DB용 JSON이 위치하는 디렉터리 (`<서비스설정>/data`).
    func defaultProcessConfigDataDirectoryURL(relativeTo serviceConfigURL: URL) -> URL {
        serviceConfigURL.deletingLastPathComponent().appendingPathComponent("data", isDirectory: true)
    }
}

enum ReloadError: Error, LocalizedError {
    /// 다른 process/reload 작업이 진행 중이라 요청을 거절함.
    case busy(runningOperation: String)

    var errorDescription: String? {
        switch self {
        case let .busy(runningOperation):
            "\(runningOperation) already in progress"
        }
    }
}

actor ReloadService: Service {
    /// usecase 하나에 대해 DB 생성/로드/prefilter 생성에 쓰는 경로들.
    private struct UsecasePaths {
        /// `InternalPIRProcessDatabase`용 `{fileStem}-config.json`.
        let processConfigPath: String
        /// PIR params/bin 이 있는 디렉터리. `nil`이면 현재 작업 디렉터리.
        let dataDirectory: String?
        /// 첫 shard 의 params. 없으면 아직 DB 가 생성되지 않은 것으로 본다.
        let firstShardParametersPath: String
        let prefilterSourceFile: String
        let prefilterOutputFile: String
    }

    let configFile: URL
    let usecaseStore: UsecaseStore
    let prefilterStore: PrefilterStore
    let privacyPassState: PrivacyPassState<UserAuthenticator>
    let logger: Logger
    /// process 는 DB 파일을 지우고 다시 만들고 reload 는 그 파일을 읽으므로, 두 작업을 합쳐 동시에 하나만 실행한다.
    private var runningOperation: String?

    init(
        configFile: URL,
        usecaseStore: UsecaseStore,
        prefilterStore: PrefilterStore,
        privacyPassState: PrivacyPassState<UserAuthenticator>,
        logger: Logger)
    {
        self.configFile = configFile
        self.usecaseStore = usecaseStore
        self.prefilterStore = prefilterStore
        self.privacyPassState = privacyPassState
        self.logger = logger
    }

    func run() async throws {
        // 설정 리로드는 TCP `RELOAD` / HTTP `POST /reload-database` 등에서
        // `reloadConfiguration()` 직접 호출로만 수행한다 (SIGHUP 미사용 — logrotate 등이 시그널을 보내도 무시).
        while true {
            try await Task.sleep(for: .seconds(86_400))
        }
    }

    /// 모든 usecase 의 PIR DB 파일을 다시 생성한다. 메모리에 로드하지는 않으므로 반영하려면 이후 reload 가 필요하다.
    func processDatabases() async throws {
        try await exclusively("process") {
            logger.info("Processing databases...")
            let config = try loadServerConfiguration()
            for usecase in config.usecases where (usecase.versionCount ?? 2) != 0 {
                let paths = usecasePaths(for: usecase, config: config)
                try await processDatabase(
                    usecase: usecase,
                    processDatabaseConfigPath: paths.processConfigPath,
                    dataDirectory: paths.dataDirectory,
                    logger: logger)
            }
            logger.info("Processing databases completed. Run reload to serve the new databases.")
        }
    }

    /// 설정을 다시 읽고, 이미 생성된 PIR DB 파일을 메모리에 로드한다.
    /// DB 파일이 아직 없는 usecase 만 이 과정에서 생성한다(최초 기동 등).
    func reloadConfiguration() async throws {
        try await exclusively("reload") {
            try await performReload()
        }
    }

    /// actor 는 await 지점에서 재진입되므로, 첫 await 전에 상태를 확인/설정해 동시 실행을 막는다.
    private func exclusively(_ operation: String, _ body: () async throws -> Void) async throws {
        if let runningOperation {
            logger.warning("Rejected \(operation) request: \(runningOperation) is in progress")
            throw ReloadError.busy(runningOperation: runningOperation)
        }
        runningOperation = operation
        defer { runningOperation = nil }
        try await body()
    }

    private func loadServerConfiguration() throws -> ServerConfiguration {
        let configData = try Data(contentsOf: configFile)
        return try JSONDecoder().decode(ServerConfiguration.self, from: configData)
    }

    private func usecasePaths(for usecase: ServerConfiguration.Usecase, config: ServerConfiguration) -> UsecasePaths {
        let firstShardParameters = "\(usecase.fileStem)-0.params.txtpb"
        if let root = config.resolvedDataRootURL(relativeTo: configFile) {
            return UsecasePaths(
                processConfigPath: root.appendingPathComponent("\(usecase.fileStem)-config.json").path,
                dataDirectory: root.path,
                firstShardParametersPath: root.appendingPathComponent(firstShardParameters).path,
                prefilterSourceFile: root.appendingPathComponent("\(usecase.fileStem).txtpb").path,
                prefilterOutputFile: root.appendingPathComponent("\(usecase.fileStem)-prefilter.json").path)
        }
        return UsecasePaths(
            processConfigPath: config
                .defaultProcessConfigDataDirectoryURL(relativeTo: configFile)
                .appendingPathComponent("\(usecase.fileStem)-config.json")
                .path,
            dataDirectory: nil,
            firstShardParametersPath: firstShardParameters,
            prefilterSourceFile: "\(usecase.fileStem).txtpb",
            prefilterOutputFile: "\(usecase.fileStem)-prefilter.json")
    }

    private func performReload() async throws {
        logger.info("Reloading configuration...")
        let config = try loadServerConfiguration()

        var allowedUsers: [String: UserTier] = [:]
        for userGroup in config.users {
            let tier = userGroup.tier
            for token in userGroup.tokens {
                if let existingTier = allowedUsers[token],
                   existingTier != tier
                {
                    logger.warning("""
                        User token '\(token)' is assigned to multiple tiers '\(existingTier)' \
                        and '\(tier)', using the latter.
                        """)
                }
                allowedUsers[token] = tier
            }
        }
        await privacyPassState.userAuthenticator.update(allowList: allowedUsers)

        var prefilterSnapshots: [String: PrefilterStore.Snapshot] = [:]
        for usecase in config.usecases {
            // default to two versions
            let versionCount = usecase.versionCount ?? 2
            if versionCount == 0 {
                // special case, remove all versions
                try await usecaseStore.set(name: usecase.name, usecase: nil, versionCount: versionCount)
                continue
            }
            let paths = usecasePaths(for: usecase, config: config)
            let sourceFile = paths.prefilterSourceFile
            let outputFile = paths.prefilterOutputFile

            // 생성은 process 에서 하고 reload 는 로드만 한다. 아직 DB 가 없을 때만 여기서 생성한다.
            let needsProcessing = !FileManager.default.fileExists(atPath: paths.firstShardParametersPath)
            if needsProcessing {
                logger.info("PIR database for \(usecase.name) not found, processing before load")
            }
            let loaded = try await loadUsecase(
                usecase: usecase,
                processDatabaseConfigPath: needsProcessing ? paths.processConfigPath : nil,
                dataDirectory: paths.dataDirectory,
                logger: logger)
            try await usecaseStore.set(name: usecase.name, usecase: loaded, versionCount: versionCount)

            // Live Caller ID 처럼 입력이 .binpb 인 usecase 는 prefilter 원본(.txtpb)이 없으므로 건너뛴다.
            guard FileManager.default.fileExists(atPath: sourceFile) else {
                logger.warning("Skipped URL prefilter for \(usecase.name): \(sourceFile) not found")
                continue
            }

            logger.info("Generating URL prefilter from \(sourceFile)")
            let urls = try loadPrefilterURLs(from: sourceFile)
            if !urls.isEmpty {
                let filter = BloomFilter(items: urls)
                let generatedAt = Date()
                let version = try nextPrefilterVersion(
                    in: URL(fileURLWithPath: outputFile).deletingLastPathComponent(),
                    generatedAt: generatedAt)
                let metadata = try savePrefilter(
                    filter: filter,
                    to: outputFile,
                    version: version,
                    generatedAt: generatedAt)
                prefilterSnapshots[usecase.name] = .init(
                    usecase: usecase.name,
                    generatedAt: generatedAt,
                    sourceURLCount: urls.count,
                    sourceFile: sourceFile,
                    outputFile: outputFile,
                    version: metadata.version,
                    size: metadata.size,
                    sha256: metadata.sha256)
                let datName = (outputFile as NSString).deletingPathExtension + ".dat"
                logger.info("""
                    Generated URL prefilters with \(urls.count) URLs from \(sourceFile), \
                    saved Bloom metadata to \(outputFile), filter bytes to \(datName), version \(version)
                    """)
            } else {
                logger.warning("Skipped Bloom filter generation because no URLs were found in \(sourceFile)")
            }
        }

        await prefilterStore.setAll(prefilterSnapshots)
        logger.info("Reloading configuration completed.")
    }

    private func loadPrefilterURLs(from filePath: String) throws -> [String] {
        // textproto 파일에서 `keyword: "..."` 라인만 추출하여 URL로 사용한다.
        let url = URL(fileURLWithPath: filePath)
        let content = try String(contentsOf: url, encoding: .utf8)

        var urls: [String] = []
        for rawLine in content.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard line.hasPrefix("keyword:") else { continue }

            // keyword: "example.com" 형태에서 따옴표 안의 값만 추출
            guard let firstQuoteIndex = line.firstIndex(of: "\""),
                  let lastQuoteIndex = line.lastIndex(of: "\""),
                  firstQuoteIndex < lastQuoteIndex
            else {
                continue
            }

            let valueStart = line.index(after: firstQuoteIndex)
            let value = String(line[valueStart..<lastQuoteIndex])
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if !value.isEmpty {
                urls.append(value)
            }
        }

        return urls
    }

    private func savePrefilter(
        filter: BloomFilter,
        to filePath: String,
        version: String,
        generatedAt: Date
    ) throws -> BloomFilterSplitMetadata {
        let outputURL = URL(fileURLWithPath: filePath)
        return try filter.writeSplit(to: outputURL, version: version, generatedAt: generatedAt)
    }

    private func nextPrefilterVersion(in directoryURL: URL, generatedAt: Date) throws -> String {
        let calendar = Calendar(identifier: .gregorian)
        let startOfDay = calendar.startOfDay(for: generatedAt)
        guard
            let nextDay = calendar.date(byAdding: .day, value: 1, to: startOfDay)
        else {
            return "bf-\(dayString(from: generatedAt))-1"
        }

        let versionPrefix = "bf-\(dayString(from: generatedAt))-"
        let jsonFiles = try FileManager.default.contentsOfDirectory(
            at: directoryURL,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        )
        var todayCount = 0
        var maxTodaySequence: Int?
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { [self] dec in
            let container = try dec.singleValueContainer()
            let value = try container.decode(String.self)
            if let date = self.seoulDateFormatter().date(from: value) {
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

    private func seoulDateFormatter() -> DateFormatter {
        let formatter = DateFormatter()
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "Asia/Seoul")
        formatter.dateFormat = "yyyy-MM-dd'T'HH:mm:ss"
        return formatter
    }
}
