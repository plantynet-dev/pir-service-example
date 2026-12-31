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
    /// usecase 하나에 대해 DB 생성/로드에 쓰는 경로들.
    private struct UsecasePaths {
        /// `InternalPIRProcessDatabase`용 `{fileStem}-config.json`.
        let processConfigPath: String
        /// PIR params/bin 이 있는 디렉터리. `nil`이면 현재 작업 디렉터리.
        let dataDirectory: String?
        /// 첫 shard 의 params. 없으면 아직 DB 가 생성되지 않은 것으로 본다.
        let firstShardParametersPath: String
        let prefilter: PrefilterFiles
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
                prefilter: PrefilterFiles(directory: root.path, fileStem: usecase.fileStem))
        }
        return UsecasePaths(
            processConfigPath: config
                .defaultProcessConfigDataDirectoryURL(relativeTo: configFile)
                .appendingPathComponent("\(usecase.fileStem)-config.json")
                .path,
            dataDirectory: nil,
            firstShardParametersPath: firstShardParameters,
            prefilter: PrefilterFiles(directory: "", fileStem: usecase.fileStem))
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

        // 모든 usecase 를 읽는 데 성공한 뒤에만 교체한다. 중간에 실패하면 PIR DB 와 prefilter 모두 이전 버전으로 남는다.
        var usecaseUpdates: [UsecaseStore.Update] = []
        var prefilterSnapshots: [String: PrefilterStore.Snapshot] = [:]
        for usecase in config.usecases {
            // default to two versions
            let versionCount = usecase.versionCount ?? 2
            if versionCount == 0 {
                // special case, remove all versions
                usecaseUpdates.append(.init(name: usecase.name, usecase: nil, versionCount: versionCount))
                continue
            }
            let paths = usecasePaths(for: usecase, config: config)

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
            if PrefilterFiles.isUsed(byUsecase: usecase.name) {
                if let snapshot = try paths.prefilter.load() {
                    prefilterSnapshots[usecase.name] = snapshot
                    logger.info("Loaded URL prefilter \(paths.prefilter.metadataPath)")
                } else {
                    logger.warning("URL prefilter \(paths.prefilter.metadataPath) not found, run process to generate it")
                }
            }
            usecaseUpdates.append(.init(name: usecase.name, usecase: loaded, versionCount: versionCount))
        }

        try await usecaseStore.apply(usecaseUpdates)
        await prefilterStore.setAll(prefilterSnapshots)
        logger.info("Reloading configuration completed.")
    }
}
