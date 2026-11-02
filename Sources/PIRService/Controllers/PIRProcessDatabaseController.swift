import Foundation
import Hummingbird

struct PIRProcessDatabaseController {
    /// `POST /reload-database` 시 `ReloadService.reloadConfiguration()`에 연결. 테스트에서는 nil.
    private let performReloadConfiguration: (@Sendable () async throws -> Void)?

    init(performReloadConfiguration: (@Sendable () async throws -> Void)? = nil) {
        self.performReloadConfiguration = performReloadConfiguration
    }

    func addRoutes(to group: RouterGroup<AppContext>) {
        // DB 재생성은 reload 과정(`loadUsecase` → `InternalPIRProcessDatabase.run`)에서 함께 수행된다.
        group.post("/reload-database", use: reloadDatabase)
    }

    @Sendable
    func reloadDatabase(_ request: Request, context _: AppContext) async throws -> HTTPResponse.Status {
        _ = request
        guard let performReloadConfiguration else {
            throw HTTPError(.serviceUnavailable, message: "reload-database is not configured (tests / missing wiring)")
        }
        do {
            try await performReloadConfiguration()
        } catch ReloadError.alreadyInProgress {
            throw HTTPError(.conflict, message: "reload already in progress")
        }
        return .accepted
    }
}
