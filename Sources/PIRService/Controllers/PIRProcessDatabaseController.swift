import Foundation
import Hummingbird

/// 관리용 라우트.
/// - `POST /process-database`: 모든 usecase 의 PIR DB 파일을 다시 생성 (메모리 반영은 하지 않음, 오래 걸림)
/// - `POST /reload-database`: 설정을 다시 읽고 생성된 DB 파일을 메모리에 로드 + prefilter 생성
///
/// 두 작업은 동시에 하나만 실행되며, 진행 중에 들어온 요청은 409 로 거절한다.
struct PIRProcessDatabaseController {
    /// `ReloadService.processDatabases()`에 연결. 테스트에서는 nil.
    private let performProcessDatabases: (@Sendable () async throws -> Void)?
    /// `ReloadService.reloadConfiguration()`에 연결. 테스트에서는 nil.
    private let performReloadConfiguration: (@Sendable () async throws -> Void)?

    init(
        performProcessDatabases: (@Sendable () async throws -> Void)? = nil,
        performReloadConfiguration: (@Sendable () async throws -> Void)? = nil)
    {
        self.performProcessDatabases = performProcessDatabases
        self.performReloadConfiguration = performReloadConfiguration
    }

    func addRoutes(to group: RouterGroup<AppContext>) {
        group.post("/process-database", use: processDatabase)
        group.post("/reload-database", use: reloadDatabase)
    }

    @Sendable
    func processDatabase(_: Request, context _: AppContext) async throws -> HTTPResponse.Status {
        guard let performProcessDatabases else {
            throw HTTPError(.serviceUnavailable, message: "process-database is not configured (tests / missing wiring)")
        }
        try await Self.rejectingWhenBusy(performProcessDatabases)
        return .ok
    }

    @Sendable
    func reloadDatabase(_: Request, context _: AppContext) async throws -> HTTPResponse.Status {
        guard let performReloadConfiguration else {
            throw HTTPError(.serviceUnavailable, message: "reload-database is not configured (tests / missing wiring)")
        }
        try await Self.rejectingWhenBusy(performReloadConfiguration)
        return .accepted
    }

    private static func rejectingWhenBusy(_ operation: @Sendable () async throws -> Void) async throws {
        do {
            try await operation()
        } catch let error as ReloadError {
            throw HTTPError(.conflict, message: error.localizedDescription)
        }
    }
}
