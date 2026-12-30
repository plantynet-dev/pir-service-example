import Foundation

actor PrefilterStore {
    /// RELOAD 시점의 prefilter. PROCESS 가 파일을 바꿔도 다음 RELOAD 전까지 PIR DB 와 같은 버전을 내려주도록 메모리에 둔다.
    struct Snapshot: Sendable {
        /// 메타데이터 JSON 원본.
        let metadata: Data
        /// Bloom filter 비트 배열.
        let data: Data
    }

    private var snapshots: [String: Snapshot] = [:]

    func set(_ snapshot: Snapshot, usecase: String) {
        snapshots[usecase] = snapshot
    }

    func setAll(_ snapshots: [String: Snapshot]) {
        self.snapshots = snapshots
    }

    func get(usecase: String) -> Snapshot? {
        snapshots[usecase]
    }
}
