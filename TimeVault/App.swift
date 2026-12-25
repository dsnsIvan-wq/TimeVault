import SwiftUI
import PhotosUI
import Photos
import UniformTypeIdentifiers
import AVKit

@main struct TimeVaultApp: App { var body: some Scene { WindowGroup { Home() } } }
struct ExportFile: FileDocument {
    static var readableContentTypes: [UTType] { [.data] }
    var data: Data
    init(data: Data) { self.data = data }
    init(configuration: ReadConfiguration) throws { guard let d = configuration.file.regularFileContents else { throw VaultError.invalid }; data = d }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper { FileWrapper(regularFileWithContents: data) }
}
struct Home: View {
    @StateObject private var vault = Vault()
    @Environment(\.scenePhase) private var phase
    @State private var picks: [PhotosPickerItem] = []
    @State private var date = Date().addingTimeInterval(7*86400)
    @State private var message = ""
    @State private var busy = false
    @State private var password = ""
    @State private var preview: UIImage?
    @State private var export: ExportFile?
    @State private var exporting = false
    @State private var importing = false
    @State private var deleting = false
    @State private var locking = false
    @State private var selected: Item?
    @State private var filename = "TimeVault.tvbackup"
    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()
    var body: some View {
        NavigationStack {
            List {
                if !vault.ready { Button("Открыть хранилище") { Task { await perform { try await vault.unlockSession(); vault.setActive(phase == .active) } } } }
                else if vault.locked {
                    Section { Image(systemName: "lock.shield").font(.system(size: 52)); Text("Ваш архив закрыт").font(.title2); Text("Файлов: \(vault.state.items.count)"); if let d = vault.state.deadline { Text("Не ранее: \(d.formatted())") }; Text("Осталось: \(Int(ceil(vault.state.remaining / 60))) мин активного времени"); Text("Время засчитывается только при открытом приложении.").font(.caption) }
                } else {
                    Section("Архив · \(vault.state.items.count)") {
                        PhotosPicker(selection: $picks, matching: .any(of: [.images,.videos]), preferredItemEncoding: .current) { Label("Импорт", systemImage: "plus") }
                        ForEach(vault.state.items) { item in Button { selected = item } label: { Label(item.id.uuidString.prefix(8).description, systemImage: item.movie ? "film" : "photo") } }
                        Button("Удалить проверенные оригиналы из Photos", role: .destructive) { deleting = true }
                        Button("Вернуть весь архив в Photos") { Task { await perform { for item in vault.state.items { try await returnPhoto(item) } } } }
                    }
                    Section("Блокировка") {
                        ScrollView(.horizontal) { HStack { ForEach([7,14,30,60,90,180,365], id: \.self) { days in Button("\(days) д") { date = Date().addingTimeInterval(Double(days)*86400) }.buttonStyle(.bordered) } } }
                        DatePicker("Дата", selection: $date, in: Date()...)
                        Button("Закрыть архив") { locking = true }.disabled(vault.state.items.isEmpty)
                    }
                    Section("Настройки и резервная копия") {
                        SecureField("Пароль (минимум 20 байт)", text: $password)
                        Button("Экспорт зашифрованной копии") { Task { await perform { export = ExportFile(data: try vault.backup(password: password)); filename = "TimeVault.tvbackup"; exporting = true } } }
                        Button("Восстановить копию в пустой архив") { importing = true }
                    }
                }
                if busy { ProgressView() }; if !message.isEmpty { Text(message).foregroundStyle(.secondary) }
            }.navigationTitle("TimeVault").disabled(busy)
            .overlay { if phase != .active { Rectangle().fill(.background).overlay(Image(systemName: "lock.shield").font(.largeTitle)) } }
            .onReceive(timer) { _ in do { try vault.tick() } catch { message = error.localizedDescription } }
            .onChange(of: phase) { _, p in vault.setActive(p == .active); if p != .active { preview = nil; selected = nil; password = "" } }
            .onChange(of: picks) { _, values in guard !values.isEmpty else { return }; Task { await perform { defer { picks = [] }; for p in values { guard let data = try await p.loadTransferable(type: Data.self) else { throw VaultError.invalid }; _ = try vault.insert(data, movie: p.supportedContentTypes.contains { $0.conforms(to: .movie) }, asset: p.itemIdentifier) } } } }
            .confirmationDialog("Удалить оригиналы? Сначала сохраните резервную копию. Photos может хранить их в Недавно удалённых.", isPresented: $deleting) { Button("Удалить", role: .destructive) { Task { await perform { try await deleteOriginals() } } } }
            .confirmationDialog("Блокировка считает только активное время. Ранее созданные копии останутся доступны.", isPresented: $locking) { Button("Подтвердить блокировку", role: .destructive) { do { try vault.lock(until: date); preview = nil; selected = nil; export = nil; password = "" } catch { message = error.localizedDescription } } }
            .sheet(item: $selected) { item in NavigationStack { List { if let preview { Image(uiImage: preview).resizable().scaledToFit() }; if !item.movie { Button("Просмотр") { do { preview = UIImage(data: try vault.read(item)) } catch { message = error.localizedDescription } } }; Button("Экспорт файла") { do { export = ExportFile(data: try vault.read(item)); filename = item.id.uuidString + (item.movie ? ".mov" : ".image"); selected = nil; exporting = true } catch { message = error.localizedDescription } }; Button("Вернуть в Photos") { Task { await perform { try await returnPhoto(item) } } } }.navigationTitle(item.movie ? "Видео" : "Фото").toolbar { Button("Закрыть") { selected = nil; preview = nil } } }.onDisappear { preview = nil } }
            .fileExporter(isPresented: $exporting, document: export, contentType: .data, defaultFilename: filename) { result in export = nil; if case .failure(let e) = result { message = e.localizedDescription } }
            .fileImporter(isPresented: $importing, allowedContentTypes: [.data]) { result in Task { await perform { let u = try result.get(); let access = u.startAccessingSecurityScopedResource(); defer { if access { u.stopAccessingSecurityScopedResource() } }; try vault.restore(Data(contentsOf: u), password: password) } } }
        }
    }
    @MainActor private func perform(_ work: () async throws -> Void) async { busy = true; defer { busy = false }; do { try await work(); message = "Готово" } catch { message = "Ошибка: \(error.localizedDescription)" } }
    private func deleteOriginals() async throws {
        guard await PHPhotoLibrary.requestAuthorization(for: .readWrite) == .authorized else { throw VaultError.invalid }
        var ids: [String] = []
        for item in vault.state.items { guard let id = item.asset else { continue }; let data = try vault.read(item); let assets = PHAsset.fetchAssets(withLocalIdentifiers: [id], options: nil); guard let asset = assets.firstObject else { continue }; let resources = PHAssetResource.assetResources(for: asset); guard resources.count == 1, let resource = resources.first else { continue }; let original = try await originalData(resource); if original == data { ids.append(id) } }
        guard !ids.isEmpty else { throw VaultError.invalid }; let assets = PHAsset.fetchAssets(withLocalIdentifiers: ids, options: nil); try await PHPhotoLibrary.shared().performChanges { PHAssetChangeRequest.deleteAssets(assets) }
    }
    private func originalData(_ resource: PHAssetResource) async throws -> Data { try await withCheckedThrowingContinuation { continuation in let options = PHAssetResourceRequestOptions(); options.isNetworkAccessAllowed = false; var data = Data(); PHAssetResourceManager.default().requestData(for: resource, options: options, dataReceivedHandler: { data.append($0) }, completionHandler: { error in if let error { continuation.resume(throwing: error) } else { continuation.resume(returning: data) } }) } }
    private func returnPhoto(_ item: Item) async throws { let data = try vault.read(item); let status = await PHPhotoLibrary.requestAuthorization(for: .addOnly); guard status == .authorized || status == .limited else { throw VaultError.invalid }; try await PHPhotoLibrary.shared().performChanges { let request = PHAssetCreationRequest.forAsset(); request.addResource(with: item.movie ? .video : .photo, data: data, options: nil) } }
}
