import Foundation
import Logging
import NIO

/// TCP 기반으로 DB 생성/리로드 요청을 받는 핸들러입니다.
/// HTTP `POST /process-database`, `POST /reload-database`와 같은 `ReloadService` 메서드를 호출합니다.
///
/// - 텍스트 프로토콜:
///   - `PROCESS`: `ReloadService.processDatabases()` 호출 (DB 파일 재생성, 메모리 반영 안 함)
///   - `RELOAD`: `ReloadService.reloadConfiguration()` 호출 (생성된 DB 로드)
///   - 성공 시: `"OK\n"`, 실패 시: `"ERROR: ...\n"`
///   - 다른 작업이 진행 중이면 `"ERROR: process already in progress\n"` 등
final class PIRProcessDatabaseTCPHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer
    typealias OutboundOut = ByteBuffer

    let logger: Logger
    private let performProcessDatabases: @Sendable () async throws -> Void
    private let performReloadConfiguration: @Sendable () async throws -> Void

    init(
        logger: Logger,
        performProcessDatabases: @escaping @Sendable () async throws -> Void,
        performReloadConfiguration: @escaping @Sendable () async throws -> Void
    ) {
        self.logger = logger
        self.performProcessDatabases = performProcessDatabases
        self.performReloadConfiguration = performReloadConfiguration
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        var buffer = self.unwrapInboundIn(data)
        guard let received = buffer.readString(length: buffer.readableBytes)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
              !received.isEmpty
        else {
            return
        }

        logger.info("PIRProcessDatabaseTCPHandler received", metadata: [
            "remoteAddress": "\(context.remoteAddress?.description ?? "unknown")",
            "payload": "\(received)"
        ])

        let loop = context.eventLoop
        let channel = context.channel
        let allocator = channel.allocator
        loop.makeFutureWithTask {
            self.logger.info("PIRProcessDatabaseTCPHandler task started", metadata: ["payload": "\(received)"])
            if received == "PROCESS" {
                self.logger.info("PIRProcessDatabaseTCPHandler PROCESS: calling processDatabases()")
                try await self.performProcessDatabases()
                self.logger.info("PIRProcessDatabaseTCPHandler PROCESS: processDatabases() finished")
            } else if received == "RELOAD" {
                self.logger.info("PIRProcessDatabaseTCPHandler RELOAD: calling reloadConfiguration()")
                try await self.performReloadConfiguration()
                self.logger.info("PIRProcessDatabaseTCPHandler RELOAD: reloadConfiguration() finished")
            } else {
                throw PIRProcessDatabaseTCPError.invalidCommand(received)
            }
        }.whenComplete { result in
            // Linux 등에서 완료 콜백이 채널 이벤트 루프가 아닌 스레드에서 호출될 수 있어,
            // writeAndFlush는 반드시 loop에서 실행한다.
            loop.execute {
                switch result {
                case .success:
                    let okBuffer = allocator.buffer(string: "OK\n")
                    channel.writeAndFlush(okBuffer, promise: nil)
                case .failure(let error):
                    let errorBuffer = allocator.buffer(string: "ERROR: \(error.localizedDescription)\n")
                    channel.writeAndFlush(errorBuffer, promise: nil)
                }
            }
        }
    }
}

enum PIRProcessDatabaseTCPError: Error, LocalizedError {
    case invalidCommand(String)

    var errorDescription: String? {
        switch self {
        case let .invalidCommand(command):
            "unknown command '\(command)' (supported: PROCESS, RELOAD)"
        }
    }
}

