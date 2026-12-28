import Foundation
// Configuration adapter for the pinned SwiftSteam sources. Steam uses the CDN only.
enum MadeiraConfig {
    static func get(_ key: String) -> String? { UserDefaults.standard.string(forKey: "runner."+key) }
    static func set(_ key: String, _ value: String?) { UserDefaults.standard.set(value, forKey: "runner."+key) }
    static func flag(_ name: String, fallback: Bool = true) -> Bool { get("env."+name).map { $0 != "0" } ?? fallback }
}
struct LogStore {
    static let shared = LogStore()
    func log(_ text: String) {}
}
enum ExternalStoragePath {
    static func components(_ path: String) throws -> [String] {
        let parts = path.components(separatedBy: "/")
        guard parts.allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else { throw CocoaError(.fileReadInvalidFileName) }
        return parts
    }
}
