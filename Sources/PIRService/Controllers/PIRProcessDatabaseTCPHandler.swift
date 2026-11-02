import Foundation
import Logging
import NIO

/// TCP 기반으로 리로드 요청을 받는 핸들러입니다.
/// HTTP `POST /reload-database`와 같은 `ReloadService.reloadConfiguration()`을 호출합니다.
///
/// - 텍스트 프로토콜:
///   - `RELOAD`: `ReloadService.reloadConfiguration()` 직접 호출 (DB 재생성 포함)
///   - 성공 시: `"OK\n"`, 실패 시: `"ERROR: ...\n"`
///   - 다른 리로드가 진행 중이면 `"ERROR: reload already in progress\n"`
final class PIRProcessDatabaseTCPHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = ByteBuffer
    typealias OutboundOut = ByteBuffer

    let logger: Logger
    private let performReloadConfiguration: @Sendable () async throws -> Void

    init(
        logger: Logger,
        performReloadConfiguration: @escaping @Sendable () async throws -> Void
    ) {
        self.logger = logger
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
            // DB 재생성은 reload 과정에서 함께 수행되므로 별도 PROCESS 명령은 두지 않는다.
            if received == "RELOAD" {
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
            "unknown command '\(command)' (supported: RELOAD)"
        }
    }
}

