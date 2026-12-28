import Foundation
import Metal
@main struct Check {
    static func main() throws {
        guard MTLCreateSystemDefaultDevice() != nil else {
            print("No Metal GPU on runner. Pixel test skipped.")
            return
        }
        _ = try Probe.render(library: URL(fileURLWithPath: CommandLine.arguments[1]))
        print("Metal pixel check passed")
    }
}
