import SwiftUI
import WidgetKit
import ActivityKit

@main
struct TransferWidget: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: TransferAttributes.self) { c in
            VStack(alignment:.leading,spacing:9) {
                HStack {
                    Label(c.attributes.game,systemImage:"arrow.down.circle.fill").bold()
                    Spacer()
                    Text("\(c.state.percent)%").monospacedDigit()
                }
                ProgressView(value:Double(c.state.percent),total:100).tint(.cyan)
                Text(c.isStale ? "Otwórz Orbital Runner, aby sprawdzić postęp" : c.state.label).font(.caption)
            }.padding().activityBackgroundTint(.black).foregroundStyle(.white)
        } dynamicIsland: { c in
            DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    Label(c.attributes.game,systemImage:"arrow.down.circle").font(.headline)
                }
                DynamicIslandExpandedRegion(.trailing) {
                    Text("\(c.state.percent)%").monospacedDigit().foregroundStyle(.cyan)
                }
                DynamicIslandExpandedRegion(.bottom) {
                    VStack(alignment:.leading) {
                        ProgressView(value:Double(c.state.percent),total:100).tint(.cyan)
                        Text(c.isStale ? "Sprawdź postęp w aplikacji" : c.state.label).font(.caption)
                    }
                }
            } compactLeading: {
                Image(systemName:"arrow.down.circle.fill").foregroundStyle(.cyan)
            } compactTrailing: {
                Text("\(c.state.percent)%").font(.caption2).monospacedDigit()
            } minimal: {
                ProgressView(value:Double(c.state.percent),total:100).progressViewStyle(.circular).tint(.cyan)
            }
        }
    }
}
