import SwiftUI
import UIKit

func keyboardSmoke() -> Int32 {
    guard HardwareKeyMap.vk(forHIDUsage: 0x1A) == 0x57,
          HardwareKeyMap.vk(forHIDUsage: 0x50) == 0x25,
          HardwareKeyMap.vk(forHIDUsage: 0) == nil else { return 0 }
    return window_input_test(0x57)
}

struct KeyboardProbe: View {
    @State private var active = false
    @State private var status = "Podłącz klawiaturę lub użyj przycisku W."

    var body: some View {
        Section("Klawiatura • Win32") {
            Button(active ? "Zakończ test klawiatury" : "Testuj klawiaturę sprzętową") {
                active.toggle()
                status = active ? "Naciśnij klawisz." : "Test zakończony."
            }
            .background {
                if active { KeyReader(onKey: test) }
            }
            Button("Wyślij W") { test(0x1A) }
            Text(status).font(.footnote)
        }
    }

    private func test(_ usage: Int) {
        guard let vk = HardwareKeyMap.vk(forHIDUsage: usage) else {
            status = "Brak mapowania tego klawisza."
            return
        }
        let ok = window_input_test(UInt32(vk)) == 1
        status = String(format: "VK 0x%02X • ", vk) + (ok ? "naciśnięcie i zwolnienie OK" : "błąd kolejki")
    }
}

private struct KeyReader: UIViewRepresentable {
    let onKey: (Int) -> Void

    final class Reader: UIView {
        var onKey: ((Int) -> Void)?
        override var canBecomeFirstResponder: Bool { true }
        override func didMoveToWindow() {
            super.didMoveToWindow()
            if window != nil { becomeFirstResponder() }
        }
        override func pressesBegan(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
            for press in presses {
                if let key = press.key { onKey?(key.keyCode.rawValue) }
            }
            super.pressesBegan(presses, with: event)
        }
    }
    func makeUIView(context: Context) -> Reader { Reader() }
    func updateUIView(_ reader: Reader, context: Context) { reader.onKey = onKey }
    static func dismantleUIView(_ reader: Reader, coordinator: ()) {
        reader.resignFirstResponder()
        reader.onKey = nil
    }
}
