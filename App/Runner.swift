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
                KeyboardProbe()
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
                    Text(register_test() == 1 ? "Rejestry i pamięć PE • OK" : "Rejestry i pamięć PE • błąd")
                    Text(graph_test() == 1 ? "Przejścia między funkcjami • OK" : "Przejścia między funkcjami • błąd")
                    Text(flow_test() == 1 ? "Skoki, pętle i wywołania • OK" : "Przepływ sterowania • błąd")
                    Text(vector_test() == 1 ? "SSE i AVX → NEON • OK" : "SIMD • błąd")
                    Text(memory_test() == 1 ? "Pamięć i 7 funkcji Windows • OK" : "Pamięć lub importy • błąd")
                    Text(dispatch_test() == 1 ? "Wywołania pośrednie • OK" : "Wywołania pośrednie • błąd")
                    Text(runtimeResult)
                    Text("Testy na własnych przykładach. Bez JIT i interpretera.").font(.footnote)
                }
                Section("Wersja 0.8.5") {
                    Text("Steam i testy AOT. Gra i rozgrywka sieciowa nie są jeszcze dostępne.")
                }
            }
            .navigationTitle("Orbital Runner")
            .task {
                runtimeResult = await Task.detached {
                    let heap = heap_test() == 1 ? "Alokacja pamięci • OK" : "Alokacja pamięci • błąd"
                    let threads = thread_test() == 1 ? "Wątki i TLS • OK" : "Wątki i TLS • błąd"
                    let udp = udp_test() == 1 ? "UDP • test lokalny OK" : "UDP • błąd testu lokalnego"
                    let loader = loader_test() == 1 ? "Start i zamknięcie DLL • OK" : "Test DLL • błąd"
                    let window = window_test() == 1 ? "Okno Win32 • OK" : "Test okna • błąd"
                    return [window,loader,heap,threads,udp].joined(separator: "\n")
                }.value
                do {
                    preview = try await Task.detached {
                        guard let url = Bundle.main.url(forResource: "Probe", withExtension: "metallib") else { throw RenderFailure.shaders }
                        return try Probe.render(library: url)
                    }.value
                    metal = "Rysowanie instancji i indeksów • piksele zgodne"
                } catch { metal = "Błąd testu GPU • " + String(describing: error) }
                #if targetEnvironment(simulator)
                if ProcessInfo.processInfo.arguments.contains("--smoke-test") {
                    let tests = [orbital_test(), register_test(), graph_test(), flow_test(), vector_test(),
                                 memory_test(), dispatch_test(), heap_test(), thread_test(), udp_test(), graphics_test(), window_test(), keyboardSmoke(), loader_test()]
                    let report = ["cpu": tests.allSatisfy { $0 == 1 } ? "pass" : "fail",
                                  "gpu": preview == nil ? metal : "pass",
                                  "dll": tests.last == 1 ? "pass" : "fail",
                                  "system": UIDevice.current.systemVersion]
                    try? JSONEncoder().encode(report).write(to: URL.documentsDirectory.appendingPathComponent("smoke.json"), options: .atomic)
                }
                #endif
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
        guard offset+264<=bytes.count else { return "Ucięty nagłówek PE." }
        func word(_ at: Int) -> Int { Int(bytes[at]) | (Int(bytes[at+1]) << 8) }
        func dword(_ at: Int) -> Int { word(at) | (word(at+2)<<16) }
        let count = word(offset+6)
        let first = offset+24+word(offset+20)
        let entry = dword(offset+40)
        guard word(offset+24)==0x20b, count>0, first+40*count<=bytes.count else { return "Niepoprawna tabela sekcji PE32+." }
        var section = ""
        for n in 0..<count {
            let at = first+40*n
            let start = dword(at+12)
            if entry>=start && entry<start+dword(at+8) && dword(at+36)&0x20000000 != 0 {
                section = String(decoding: bytes[at..<(at+8)].prefix { $0 != 0 },as: UTF8.self)
                break
            }
        }
        guard !section.isEmpty else { return "Brak wykonywalnej sekcji startowej." }
        let size = try pak.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
        guard size > 0 else { return "Pusty pakiet danych." }
        let steam = root.appendingPathComponent("Engine/Binaries/ThirdParty/Steamworks/Steamv151/Win64/steam_api64.dll")
        let api = FileManager.default.isReadableFile(atPath: steam.path) ? "Steam API • plik obecny" : "Brak Steam API v151"
        return "\(api)\nPE x86-64 • \(count) sekcji\nPAK • \(size) B\nStart • \(section) • RVA 0x" + String(entry,radix:16) + "\nBrak skompilowanej ścieżki AOT dla punktu wejścia. Gra nie została uruchomiona."
    } catch { return "Sprawdź folder Astro i dostęp do plików.\n" + error.localizedDescription }
}



