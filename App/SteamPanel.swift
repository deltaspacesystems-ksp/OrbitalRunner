import SwiftUI
import ActivityKit

@MainActor final class OrbitStore: ObservableObject {
    @Published var note = ""
    @Published var fraction = 0.0
    @Published var busy = false
    @Published var build: Int?
    @Published var checking = false
    private var operation: Task<Void,Never>?
    private var last = Date.distantPast
    private var activity: Activity<TransferAttributes>?
    private let appID: UInt32 = 361420
    let apps = URL.applicationSupportDirectory.appendingPathComponent("Steam/steamapps", isDirectory: true)
    var root: URL { apps.appendingPathComponent("common/ASTRONEER",isDirectory: true) }
    init() { readBuild() }
    func readBuild() { build = SteamInstallFiles.buildID(appID: Int(appID),steamApps: apps) }
    func cancel() { operation?.cancel(); note = "Zatrzymywanie…" }
    func transfer(checkOnly: Bool) {
        guard !busy, SteamSignIn.isSignedIn else { return }
        busy = true
        checking = checkOnly
        fraction = 0
        note = "Łączenie ze Steam…"
        operation = Task {
            let session = SteamSession()
            defer { session.disconnect(); busy = false; operation = nil; readBuild() }
            do {
                SteamLANSetting.enabled = false
                try FileManager.default.createDirectory(at: apps,withIntermediateDirectories: true)
                var library = apps
                var values = URLResourceValues()
                values.isExcludedFromBackup = true
                try library.setResourceValues(values)
                let fetcher = SteamLibraryFetcher(session: session)
                try await session.ensureConnected()
                guard let info = try await fetcher.fetchAppInfo(appID: appID), info.appID==appID,
                      info.installDir.uppercased()=="ASTRONEER" else { throw SteamError.depotNotFound(appID) }
                try Task.checkCancellation()
                if checkOnly {
                    note = build == Int(info.branchBuildID) ? "Zainstalowano aktualną wersję." : "Dostępna wersja • \(info.branchBuildID)"
                    return
                }
                beginLive()
                let downloader = DepotDownloader(session: session)
                let url = try await downloader.install(info,steamApps: apps,ownedDepots: {
                    try? await fetcher.ownedDepotIDs()
                },progress: { [weak self] value in
                    Task { @MainActor in self?.report(value) }
                })
                fraction = 1
                note = inspect(url)
                await finish("Zakończono pobieranie")
            } catch {
                note = Task.isCancelled ? "Wstrzymano. Możesz wznowić pobieranie." : SteamSignIn.message(error)
                await finish("Pobieranie przerwane")
            }
        }
    }
    private func content(_ label: String) -> ActivityContent<TransferAttributes.ContentState> {
        .init(state: .init(label: label,percent: Int(fraction*100)),staleDate: Date().addingTimeInterval(120))
    }
    private func beginLive() {
        guard ActivityAuthorizationInfo().areActivitiesEnabled else { return }
        activity = try? Activity.request(attributes: TransferAttributes(game: "Astroneer"),content: content("Przygotowanie"),pushType: nil)
    }
    private func finish(_ label: String) async {
        await activity?.end(content(label),dismissalPolicy: .after(Date().addingTimeInterval(15)))
        activity = nil
    }
    private func report(_ p: SteamDownloadProgress) {
        guard busy, operation?.isCancelled==false else { return }
        switch p.phase {
        case .preparing: note = "Pobieranie listy plików…"
        case .checking:
            note = "Sprawdzanie plików"
            fraction = p.checkTotal==0 ? 0 : min(1, Double(p.checkDone)/Double(p.checkTotal))
        case .downloading:
            fraction = p.fraction
            note = String(format: "Pobieranie • %.1f MB/s",p.bytesPerSecond/1_000_000)
        case .finishing: note = "Kończenie instalacji…"
        }
        if Date().timeIntervalSince(last)>4,let current=activity {
            last = Date()
            let update = content(note)
            Task { await current.update(update) }
        }
    }
}

struct SteamPanel: View {
    @ObservedObject private var account = SteamSignInModel.shared
    @StateObject private var store = OrbitStore()
    var body: some View {
        Section("Astroneer • Steam 361420") {
            if let build=store.build {
                LabeledContent("Wersja lokalna",value:String(build))
                Button("Sprawdź możliwość uruchomienia",systemImage:"cpu") { store.note = inspect(store.root) }.disabled(store.busy)
            }
            if let name=account.accountName {
                LabeledContent("Steam",value:name)
                if store.busy {
                    ProgressView(value: store.fraction)
                    Button("Zatrzymaj",role:.cancel) { store.cancel() }
                } else {
                    Button(store.build==nil ? "Pobierz lub wznów" : "Aktualizuj i zweryfikuj",systemImage:"arrow.down.circle.fill") { store.transfer(checkOnly:false) }
                    Button("Sprawdź wersję na Steam",systemImage:"arrow.triangle.2.circlepath") { store.transfer(checkOnly:true) }
                    Button("Wyloguj ze Steam",role:.destructive) { account.signOut(); store.note="" }
                }
            } else if let qr=account.qrImage {
                Image(uiImage:qr).interpolation(.none).resizable().scaledToFit().padding().background(.white)
                Text("Zeskanuj kod w Steam Guard lub otwórz go w aplikacji Steam.")
                if let url=account.qrLink { Link("Otwórz Steam Guard",destination:url) }
                Button("Anuluj") { account.cancelSignIn() }
            } else if account.signInBusy {
                ProgressView("Generowanie kodu QR…")
                Button("Anuluj") { account.cancelSignIn() }
            } else {
                Button("Zaloguj przez Steam Guard",systemImage:"qrcode") { account.beginQR() }
            }
            if let message=account.signInError { Text(message).foregroundStyle(.orange) }
            if !store.note.isEmpty { Text(store.note).font(.footnote).textSelection(.enabled) }
            Text("Pliki pobierane bezpośrednio ze Steam. Uruchomienie gry na iOS nadal wymaga pełnej translacji AOT.").font(.footnote).foregroundStyle(.secondary)
        }
    }
}
