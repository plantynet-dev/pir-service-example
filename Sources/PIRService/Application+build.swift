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
import HomomorphicEncryption
import HomomorphicEncryptionProtobuf
import Hummingbird
import Logging
import NIO
import PrivateInformationRetrieval
import Util

/// `processDatabaseConfigPath` 없이 PIR params가 디스크에 없을 때 발생합니다.
enum PirUsecaseLoadError: Error, LocalizedError {
    case missingParametersFile(String)

    var errorDescription: String? {
        switch self {
        case .missingParametersFile(let path):
            "PIR parameters file not found at \(path). Provide `processDatabaseConfigPath` (e.g. `<usecase.fileStem>-config.json`) to generate outputs, or run InternalPIRProcessDatabase manually."
        }
    }
}

struct AppContext: IdentifiedRequestContext, AuthenticatedRequestContext, PlatformRequestContext, RequestContext {
    var coreContext: CoreRequestContextStorage
    var userIdentifier: UserIdentifier
    var userTier: UserTier
    var platform: Platform?

    // override upload size to 10MiB, the default 2MiB limit is too small for some evaluation keys.
    var maxUploadSize: Int {
        10 * 1024 * 1024
    }

    init(source: ApplicationRequestContextSource) {
        self.coreContext = .init(source: source)
        self.platform = nil
        self.userIdentifier = UserIdentifier(identifier: "")
        self.userTier = .tier1
    }
}

/// usecase 의 PIR DB 파일(`{fileStem}-<n>.bin`, `.params.txtpb`)과 URL 필터이면 prefilter 를 다시 생성한다. 메모리에 로드하지는 않는다.
func processDatabase(
    usecase: ServerConfiguration.Usecase,
    processDatabaseConfigPath: String,
    dataDirectory: String? = nil,
    logger: Logger? = nil
) async throws {
    let log = logger ?? Logger(label: "PIRService.processDatabase")
    log.info("Running InternalPIRProcessDatabase with \(processDatabaseConfigPath)")
    let pathResolutionBase: String
    if let dir = dataDirectory, !dir.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
        pathResolutionBase = URL(fileURLWithPath: dir, isDirectory: true).standardizedFileURL.path
    } else {
        pathResolutionBase = URL(fileURLWithPath: processDatabaseConfigPath).deletingLastPathComponent()
            .standardizedFileURL.path
    }
    try await InternalPIRProcessDatabase.run(
        configFilePath: processDatabaseConfigPath,
        outputFileStem: usecase.fileStem,
        parallel: true,
        relativePathBaseDirectory: pathResolutionBase,
        prefilterFileStem: PrefilterFiles.isUsed(byUsecase: usecase.name) ? usecase.fileStem : nil)
}

/// - Parameters:
///   - processDatabaseConfigPath: `InternalPIRProcessDatabase`용 JSON 경로. 지정되면
///     기존 params 유무와 관계없이 DB 를 먼저 다시 생성한 뒤 로드합니다. `nil`이면 기존 파일만 로드합니다.
func loadUsecase(
    usecase: ServerConfiguration.Usecase,
    processDatabaseConfigPath: String?,
    dataDirectory: String? = nil,
    logger: Logger? = nil
) async throws -> Usecase {
    if let processDatabaseConfigPath {
        try await processDatabase(
            usecase: usecase,
            processDatabaseConfigPath: processDatabaseConfigPath,
            dataDirectory: dataDirectory,
            logger: logger)
    } else {
        let baseParamsPath: String
        if let dir = dataDirectory, !dir.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            baseParamsPath = URL(fileURLWithPath: dir, isDirectory: true)
                .appendingPathComponent("\(usecase.fileStem)-0.params.txtpb").path
        } else {
            baseParamsPath = "\(usecase.fileStem)-0.params.txtpb"
        }
        guard FileManager.default.fileExists(atPath: baseParamsPath) else {
            throw PirUsecaseLoadError.missingParametersFile(baseParamsPath)
        }
    }
    do {
        return try PirUsecase<MulPirServer<Bfv<UInt32>>>(usecase: usecase, dataDirectory: dataDirectory)
    } catch {
        return try PirUsecase<MulPirServer<Bfv<UInt64>>>(usecase: usecase, dataDirectory: dataDirectory)
    }
}

func buildApplication(
    configuration: ApplicationConfiguration = .init(),
    usecaseStore: UsecaseStore = UsecaseStore(),
    prefilterStore: PrefilterStore = PrefilterStore(),
    privacyPassState: PrivacyPassState<UserAuthenticator>? = nil,
    evaluationKeyStore: some PersistDriver = MemoryPersistDriver()
) async throws -> some ApplicationProtocol
{
    let router = Router(context: AppContext.self)
    router.middlewares.add(LogRequestsMiddleware(.info, includeHeaders: .none))
    router.middlewares.add(LogErrorsMiddleware())

    let pirServiceController = PIRServiceController(usecases: usecaseStore, evaluationKeyStore: evaluationKeyStore)
    let pirGroup = router.group()

    if let privacyPassState {
        let controller = PrivacyPassController(state: privacyPassState)
        controller.addRoutes(to: router.group())
        let userTierAuthenticator = AuthenticateUserTierMiddleware(AppContext.self, state: privacyPassState)
        pirGroup.add(middleware: userTierAuthenticator)
    }

    pirServiceController.addRoutes(to: pirGroup)

    let prefilterController = PrefilterController(store: prefilterStore)
    prefilterController.addRoutes(to: router.group())

    var application = Application(router: router, configuration: configuration)
    application.addServices(evaluationKeyStore)

    return application
}

/// DB 생성/리로드 같은 관리용 라우트만 가진 HTTP 서버.
/// 인증이 없으므로 공개 서버와 분리해 loopback 주소에만 바인딩해서 사용한다.
func buildAdminApplication(
    configuration: ApplicationConfiguration,
    performProcessDatabases: (@Sendable () async throws -> Void)?,
    performReloadConfiguration: (@Sendable () async throws -> Void)?
) -> some ApplicationProtocol {
    let router = Router(context: AppContext.self)
    router.middlewares.add(LogRequestsMiddleware(.info, includeHeaders: .none))
    router.middlewares.add(LogErrorsMiddleware())

    let processDatabaseController = PIRProcessDatabaseController(
        performProcessDatabases: performProcessDatabases,
        performReloadConfiguration: performReloadConfiguration)
    processDatabaseController.addRoutes(to: router.group())

    return Application(
        router: router,
        configuration: configuration,
        logger: Logger(label: "PIRService.Admin"))
}
