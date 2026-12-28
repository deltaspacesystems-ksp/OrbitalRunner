import SwiftUI
import Metal
import UniformTypeIdentifiers

@main
struct OrbitalRunner: App {
    var body: some Scene { WindowGroup { Dashboard().preferredColorScheme(.dark) } }
}

struct Dashboard: View {
    @State private var runtimeResult = "Testowanie obsługi Windows…"
    @State private var picking = false
    @State private var result = "Wybierz folder ASTRONEER z instalacji Steam."
    @State private var preview: CGImage?
    @State private var metal = "Trwa test…"
    var body: some View {
        NavigationStack {
            List {
                SteamPanel()
                Section("Direct3D 11 → Metal") {
                    if let preview { Image(decorative: preview, scale: 1).resizable().aspectRatio(contentMode: .fit) }
                    Text(metal)
                }
                Section("Urządzenie") {
                    LabeledContent("iOS", value: UIDevice.current.systemVersion)
                    LabeledContent("RAM", value: String(format: "%.1f GiB", Double(ProcessInfo.processInfo.physicalMemory)/1073741824))
                }
                Section("Astroneer  •  Steam 361420") {
                    Button("Sprawdź folder gry", systemImage: "folder") { picking = true }
                    Text(result).textSelection(.enabled)
                }
                Section("AOT • x86-64 → ARM64") {
                    Text(orbital_test() == 1 ? "Test arytmetyki • OK" : "Test arytmetyki • błąd")
                    Text(flow_test() == 1 ? "Skoki, pętle i wywołania • OK" : "Przepływ sterowania • błąd")
                    Text(vector_test() == 1 ? "SSE i AVX → NEON • OK" : "SIMD • błąd")
                    Text(memory_test() == 1 ? "Pamięć i 7 funkcji Windows • OK" : "Pamięć lub importy • błąd")
                    Text(dispatch_test() == 1 ? "Wywołania pośrednie • OK" : "Wywołania pośrednie • błąd")
                    Text(runtimeResult)
                    Text("Testy na własnych przykładach. Bez JIT i interpretera.").font(.footnote)
                }
                Section("Wersja 0.6") {
                    Text("Test sprzętu i plików. Ta kompilacja nie uruchamia jeszcze aplikacji Windows.")
                }
            }
            .navigationTitle("Orbital Runner")
            .task {
                runtimeResult = await Task.detached {
                    let heap = heap_test() == 1 ? "Alokacja pamięci • OK" : "Alokacja pamięci • błąd"
                    let threads = thread_test() == 1 ? "Wątki i TLS • OK" : "Wątki i TLS • błąd"
                    return heap + "\n" + threads
                }.value
                do {
                    preview = try await Task.detached {
                        guard let url = Bundle.main.url(forResource: "Probe", withExtension: "metallib") else { throw RenderFailure.shaders }
                        return try Probe.render(library: url)
                    }.value
                    metal = "Draw i DrawIndexed • piksele zgodne"
                } catch { metal = "Błąd testu GPU • " + String(describing: error) }
            }
            .fileImporter(isPresented: $picking, allowedContentTypes: [.folder]) { picked in
                do {
                    let root = try picked.get()
                    result = "Sprawdzam…"
                    Task { result = await Task.detached { inspect(root) }.value }
                } catch { result = error.localizedDescription }
            }
        }
    }
}

func inspect(_ root: URL) -> String {
    let scoped = root.startAccessingSecurityScopedResource()
    defer { if scoped { root.stopAccessingSecurityScopedResource() } }
    let exe = root.appendingPathComponent("Astro/Binaries/Win64/Astro-Win64-Shipping.exe")
    let pak = root.appendingPathComponent("Astro/Content/Paks/pakchunk0-WindowsNoEditor.pak")
    do {
        let handle = try FileHandle(forReadingFrom: exe)
        defer { try? handle.close() }
        let bytes = [UInt8](try handle.read(upToCount: 4096) ?? Data())
        guard bytes.count >= 64, bytes.starts(with: [77,90]) else { return "Niepoprawny nagłówek DOS." }
        var offset = 0
        for index in 0..<4 { offset |= Int(bytes[60 + index]) << (index * 8) }
        guard bytes.dropFirst(offset).starts(with: [80,69,0,0,100,134]) else { return "Brak nagłówka PE x86-64." }
        let size = try pak.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
        guard size > 0 else { return "Pusty pakiet danych." }
        let steam = root.appendingPathComponent("Engine/Binaries/ThirdParty/Steamworks/Steamv151/Win64/steam_api64.dll")
        let api = FileManager.default.isReadableFile(atPath: steam.path) ? "Steam API • OK" : "Brak Steam API v151"
        return "\(api)\nEXE • PE x86-64\nPAK • \(size) B\n" + (size == 2911212383 ? "Rozmiar zgodny z kompilacją 27271880." : "Rozmiar inny niż w kompilacji 27271880.")
    } catch { return "Sprawdź folder Astro i dostęp do plików.\n" + error.localizedDescription }
}



