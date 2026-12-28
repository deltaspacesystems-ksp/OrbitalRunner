import ActivityKit
struct TransferAttributes: ActivityAttributes {
    struct ContentState: Codable, Hashable { var label: String; var percent: Int }
    var game: String
}
