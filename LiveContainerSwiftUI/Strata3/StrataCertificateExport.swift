import SwiftUI
import LocalAuthentication
import UniformTypeIdentifiers

struct StrataCertificateExportLink: View {
    var body: some View {
        NavigationLink { StrataCertificateExportView() } label: {
            Label("Export signing certificate (.p12)", systemImage: "square.and.arrow.up").strataActionTarget()
        }
        .accessibilityIdentifier("identity.export")
    }
}

private struct StrataCertificateDocument: FileDocument {
    static let type = UTType(filenameExtension: "p12") ?? .data
    static var readableContentTypes: [UTType] { [type] }
    let encrypted: Data
    init(encrypted: Data) { self.encrypted = encrypted }
    init(configuration: ReadConfiguration) throws { throw CocoaError(.fileReadUnsupportedScheme) }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: encrypted)
    }
}

private struct StrataCertificateExportView: View {
    @Environment(\.scenePhase) private var scenePhase
    @State private var password = ""
    @State private var confirmation = ""
    @State private var status = ""
    @State private var operation: UUID?
    @State private var authentication: LAContext?
    @State private var backup: StrataCertificateDocument?
    @State private var showFiles = false

    private var canPrepare: Bool {
        // Swift String == allows canonically equivalent Unicode with different bytes.
        // PKCS#12 needs matching passphrase bytes, not just matching display.
        password.count >= 12 && password.utf8.count <= 1024 &&
        !password.utf8.contains(0) && !password.allSatisfy(\.isWhitespace) &&
        password.utf8.elementsEqual(confirmation.utf8) && operation == nil && !showFiles
    }
    var body: some View {
        Form {
            Section {
                Text("This backup contains your active signing certificate and its private key. Anyone with both the file and its password can sign as you. Keep the password separately.")
                Text("Only the identity already saved in Strata is exported. No Apple Account login, provisioning profiles, or account credentials are included.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            Section("Protect your backup") {
                SecureField("New backup password (12+ characters)", text: $password)
                    .textContentType(.newPassword).disableAutocorrection(true).textInputAutocapitalization(.never)
                    .disabled(operation != nil || showFiles)
                    .accessibilityIdentifier("identity.export.password")
                SecureField("Confirm backup password", text: $confirmation)
                    .textContentType(.newPassword).disableAutocorrection(true).textInputAutocapitalization(.never)
                    .disabled(operation != nil || showFiles)
                    .accessibilityIdentifier("identity.export.confirm")
                if !confirmation.isEmpty && !password.utf8.elementsEqual(confirmation.utf8) {
                    Text("The passwords don’t match.").font(.footnote)
                }
                Button { prepare() } label: {
                    Label(operation == nil ? "Save .p12 to Files…" : "Preparing backup…",
                          systemImage: "lock.doc").strataActionTarget()
                }
                .buttonStyle(.borderless).disabled(!canPrepare)
                .accessibilityIdentifier("identity.export.save")
            }
            if !status.isEmpty { Section { Text(status).accessibilityIdentifier("identity.export.status") } }
        }
        .navigationTitle("Export certificate").navigationBarTitleDisplayMode(.inline)
        .fileExporter(isPresented: $showFiles, document: backup, contentType: StrataCertificateDocument.type,
                      defaultFilename: "Strata-Signing-Identity.p12") { result in
            backup = nil
            switch result {
            case .success: status = "Certificate backup saved."
            case .failure(let error):
                status = (error as NSError).code == NSUserCancelledError ? "Export cancelled." : "Could not save the backup. Your original identity was not changed."
            }
        }
        // Some OS versions dismiss the file picker on cancellation without invoking onCompletion.
        .onChange(of: showFiles) { isPresented in if !isPresented { backup = nil } }
        .onChange(of: scenePhase) { phase in
            if phase == .background && !showFiles { invalidate() }
        }
        .onDisappear { invalidate() }
    }

    @MainActor private func invalidate() {
        operation = nil
        authentication?.invalidate(); authentication = nil
        password = ""; confirmation = ""
        if !showFiles { backup = nil }
    }

    @MainActor private func prepare() {
        guard canPrepare else { return }
        let ticket = UUID(), context = LAContext()
        operation = ticket; authentication = context; status = ""
        let pass = password
        password = ""; confirmation = ""
        Task { @MainActor in
            defer {
                if operation == ticket { operation = nil; authentication = nil }
                context.invalidate()
            }
            do {
                let allowed = try await context.evaluatePolicy(.deviceOwnerAuthentication,
                    localizedReason: "Authorize exporting your Strata signing identity to a password-protected file.")
                guard allowed, operation == ticket else { return }
            } catch {
                guard operation == ticket else { return }
                switch (error as? LAError)?.code {
                case .userCancel, .systemCancel, .appCancel: status = "Export cancelled."
                default: status = "Unlock your device with Face ID, Touch ID, or its passcode to export. No file was saved."
                }
                return
            }
            let data = await Task.detached(priority: .userInitiated) {
                LCUtils.exportActiveIdentity(password: pass)
            }.value
            guard operation == ticket else { return }
            guard let data else {
                status = "No exportable signing identity was found. Import a valid .p12 containing your certificate and private key under Signing Identity. No file was saved."
                return
            }
            // FileDocument hands only encrypted bytes to the system picker. No app-owned
            // temporary file, plaintext PEM, clipboard write, or persistent password.
            backup = StrataCertificateDocument(encrypted: data)
            showFiles = true
        }
    }
}
