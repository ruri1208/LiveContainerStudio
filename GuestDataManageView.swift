
import SwiftUI
import UniformTypeIdentifiers
import Foundation

// MARK: - Data Manage View

@MainActor
struct DataManageView: View {
    
    @State private var isProcessing = false
    @State private var processingMessage = "Please wait..."
    
    @State private var showError = false
    @State private var errorMessage = ""
    
    @State private var showRestoreImporter = false
    @State private var showBackupExporter = false
    
    @State private var exportDocument: BackupFolderDocument?
    @State private var backupWorkDirectory: URL?
    
    @Environment(\.dismiss) private var dismiss
    
    private let store = ContainerStore.shared
    private let fileManager = FileManager.default
    
    var body: some View {
        NavigationStack {
            ZStack {
                
                ScrollView {
                    VStack(alignment: .leading, spacing: 24) {
                        
                        backupSection
                        
                        restoreSection
                        
                        informationSection
                    }
                    .padding()
                }
                
                if isProcessing {
                    processingOverlay
                        .transition(.opacity)
                        .zIndex(10)
                }
            }
            .background(Color(uiColor: .systemGroupedBackground))
            .navigationTitle("Data Management")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") {
                        dismiss()
                    }
                    .fontWeight(.semibold)
                    .disabled(isProcessing)
                }
            }
        }
        .animation(.easeInOut(duration: 0.2), value: isProcessing)
        
        // MARK: Restore Importer
        
        .fileImporter(
            isPresented: $showRestoreImporter,
            allowedContentTypes: [.folder],
            allowsMultipleSelection: false
        ) { result in
            handleRestoreImport(result)
        }
        
        // MARK: Backup Exporter
        
        .fileExporter(
            isPresented: $showBackupExporter,
            document: exportDocument,
            contentType: .folder,
            defaultFilename: "LiveContainerAppsBackup"
        ) { result in
            handleBackupExport(result)
        }
        
        .alert("Operation Failed", isPresented: $showError) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(errorMessage)
        }
    }
    
    // MARK: Backup Section
    
    private var backupSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            
            Label("Backup", systemImage: "externaldrive")
                .font(.headline)
            
            Text(
                "Export a complete copy of the app, data, and installed app metadata. Original folder names and UUIDs are preserved."
            )
            .font(.subheadline)
            .foregroundStyle(.secondary)
            
            Button {
                startBackup()
            } label: {
                Label("Back Up Data", systemImage: "square.and.arrow.up")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .disabled(isProcessing)
        }
        .padding()
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(uiColor: .secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 16))
    }
    
    // MARK: Restore Section
    
    private var restoreSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            
            Label("Restore", systemImage: "arrow.clockwise")
                .font(.headline)
            
            Text(
                "Replace the current app, data, and installed app metadata with a previously exported backup."
            )
            .font(.subheadline)
            .foregroundStyle(.secondary)
            
            Button(role: .destructive) {
                showRestoreImporter = true
            } label: {
                Label("Restore Data", systemImage: "square.and.arrow.down")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .disabled(isProcessing)
        }
        .padding()
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(uiColor: .secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 16))
    }
    
    // MARK: Information Section
    
    private var informationSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            
            Label("Important Information", systemImage: "info.circle")
                .font(.headline)
            
            Text("• Backup includes app, data, and installed app metadata.")
            
            Text("• Original UUID directory names are preserved.")
            
            Text("• Restore completely replaces existing app and data directories.")
            
            Text("• Existing installed app metadata is replaced by the backup metadata.")
            
            Text("• Do not close the app while an operation is running.")
            
            Text("• Keep your backup in a safe location.")
        }
        .font(.footnote)
        .foregroundStyle(.secondary)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding()
        .background(Color(uiColor: .secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 16))
    }
    
    // MARK: Processing Overlay
    
    private var processingOverlay: some View {
        ZStack {
            
            Color.black.opacity(0.45)
                .ignoresSafeArea()
            
            VStack(spacing: 16) {
                
                ProgressView()
                    .controlSize(.large)
                    .tint(.primary)
                
                Text("Please Wait")
                    .font(.headline)
                
                Text(processingMessage)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            .padding(.horizontal, 32)
            .padding(.vertical, 28)
            .frame(maxWidth: 280)
            .background(Color(uiColor: .secondarySystemBackground))
            .clipShape(RoundedRectangle(cornerRadius: 20))
        }
        .ignoresSafeArea()
        .allowsHitTesting(true)
    }
    
    // MARK: Start Backup
    
    private func startBackup() {
        guard !isProcessing else { return }
        
        isProcessing = true
        processingMessage = "Preparing backup..."
        
        let startTime = ProcessInfo.processInfo.systemUptime
        
        store.ensureBaseDirectories()
        
        let appsURL = store.appsRootURL
        let dataURL = store.dataRootURL
        let metadataURL = store.metadataURL
        let temporaryURL = store.temporaryRootURL
        
        Task {
            do {
                let result = try await Task.detached(
                    priority: .userInitiated
                ) {
                    try DataManageFileOperations.createBackup(
                        appsURL: appsURL,
                        dataURL: dataURL,
                        metadataURL: metadataURL,
                        temporaryURL: temporaryURL
                    )
                }.value
                
                let document = try BackupFolderDocument(
                    directoryURL: result.backupURL
                )
                
                await maintainMinimumOverlayTime(
                    startedAt: startTime
                )
                
                backupWorkDirectory = result.workDirectory
                exportDocument = document
                
                processingMessage = "Exporting backup..."
                showBackupExporter = true
                
            } catch {
                await maintainMinimumOverlayTime(
                    startedAt: startTime
                )
                
                isProcessing = false
                showFailure(error)
            }
        }
    }
    
    // MARK: Backup Export Result
    
    private func handleBackupExport(
        _ result: Result<URL, Error>
    ) {
        switch result {
            
        case .success:
            finishExportCleanup()
            
        case .failure(let error):
            finishExportCleanup()
            
            if (error as NSError).code != NSUserCancelledError {
                showFailure(error)
            }
        }
    }
    
    private func finishExportCleanup() {
        if let directory = backupWorkDirectory {
            do {
                try fileManager.removeItem(at: directory)
            } catch {
                showFailure(error)
            }
            
            backupWorkDirectory = nil
        }
        
        exportDocument = nil
        isProcessing = false
    }
    
    // MARK: Restore Import Result
    
    private func handleRestoreImport(
        _ result: Result<[URL], Error>
    ) {
        switch result {
            
        case .success(let urls):
            
            guard let backupURL = urls.first else {
                return
            }
            
            let accessStarted =
            backupURL.startAccessingSecurityScopedResource()
            
            startRestore(
                from: backupURL,
                accessStarted: accessStarted
            )
            
        case .failure(let error):
            
            if (error as NSError).code != NSUserCancelledError {
                showFailure(error)
            }
        }
    }
    
    // MARK: Start Restore
    
    private func startRestore(
        from backupURL: URL,
        accessStarted: Bool
    ) {
        guard !isProcessing else {
            
            if accessStarted {
                backupURL.stopAccessingSecurityScopedResource()
            }
            
            return
        }
        
        isProcessing = true
        processingMessage = "Validating backup and restoring data..."
        
        let startTime = ProcessInfo.processInfo.systemUptime
        
        let appsURL = store.appsRootURL
        let dataURL = store.dataRootURL
        let metadataURL = store.metadataURL
        let temporaryURL = store.temporaryRootURL
        
        Task {
            defer {
                if accessStarted {
                    backupURL.stopAccessingSecurityScopedResource()
                }
            }
            
            do {
                try await Task.detached(
                    priority: .userInitiated
                ) {
                    try DataManageFileOperations.restoreBackup(
                        from: backupURL,
                        appsURL: appsURL,
                        dataURL: dataURL,
                        metadataURL: metadataURL,
                        temporaryURL: temporaryURL
                    )
                }.value
                
                // Reload the metadata installed by Restore.
                store.loadInstalledApps()
                
                await maintainMinimumOverlayTime(
                    startedAt: startTime
                )
                
                isProcessing = false
                
            } catch {
                
                await maintainMinimumOverlayTime(
                    startedAt: startTime
                )
                
                isProcessing = false
                showFailure(error)
            }
        }
    }
    
    // MARK: Helpers
    
    private func maintainMinimumOverlayTime(
        startedAt: TimeInterval
    ) async {
        let elapsed =
        ProcessInfo.processInfo.systemUptime - startedAt
        
        let minimumDuration: TimeInterval = 0.2
        let remaining = minimumDuration - elapsed
        
        if remaining > 0 {
            let nanoseconds = UInt64(
                remaining * 1_000_000_000
            )
            
            try? await Task.sleep(
                nanoseconds: nanoseconds
            )
        }
    }
    
    private func showFailure(_ error: Error) {
        errorMessage = error.localizedDescription
        showError = true
    }
}

// MARK: - Backup Folder Document

private struct BackupFolderDocument: FileDocument {
    
    static var readableContentTypes: [UTType] {
        [.folder]
    }
    
    static var writableContentTypes: [UTType] {
        [.folder]
    }
    
    private let wrapper: FileWrapper
    
    init(directoryURL: URL) throws {
        wrapper = try FileWrapper(
            url: directoryURL,
            options: .immediate
        )
        
        guard wrapper.isDirectory else {
            throw DataManageError.invalidBackup
        }
    }
    
    init(configuration: ReadConfiguration) throws {
        wrapper = configuration.file
        
        guard wrapper.isDirectory else {
            throw DataManageError.invalidBackup
        }
    }
    
    func fileWrapper(
        configuration: WriteConfiguration
    ) throws -> FileWrapper {
        wrapper
    }
}

// MARK: - File Operations

private enum DataManageFileOperations {
    
    struct BackupResult {
        let backupURL: URL
        let workDirectory: URL
    }
    
    // MARK: Create Backup
    
    static func createBackup(
        appsURL: URL,
        dataURL: URL,
        metadataURL: URL,
        temporaryURL: URL
    ) throws -> BackupResult {
        
        let fileManager = FileManager.default
        
        guard isDirectory(appsURL),
              isDirectory(dataURL),
              isFile(metadataURL) else {
            throw DataManageError.sourceDirectoriesUnavailable
        }
        
        // Validate metadata before creating a backup.
        
        let metadataData = try Data(contentsOf: metadataURL)
        
        _ = try JSONDecoder().decode(
            [InstalledApp].self,
            from: metadataData
        )
        
        try fileManager.createDirectory(
            at: temporaryURL,
            withIntermediateDirectories: true
        )
        
        let workDirectory = temporaryURL
            .appendingPathComponent(
                "DataManage-\(UUID().uuidString)",
                isDirectory: true
            )
        
        let backupURL = workDirectory
            .appendingPathComponent(
                "LiveContainerAppsBackup",
                isDirectory: true
            )
        
        try fileManager.createDirectory(
            at: backupURL,
            withIntermediateDirectories: true
        )
        
        do {
            let backupAppsURL = backupURL
                .appendingPathComponent(
                    "app",
                    isDirectory: true
                )
            
            let backupDataURL = backupURL
                .appendingPathComponent(
                    "data",
                    isDirectory: true
                )
            
            let backupMetadataURL = backupURL
                .appendingPathComponent(
                    "installedAppsMetadata.json"
                )
            
            try fileManager.copyItem(
                at: appsURL,
                to: backupAppsURL
            )
            
            try fileManager.copyItem(
                at: dataURL,
                to: backupDataURL
            )
            
            try fileManager.copyItem(
                at: metadataURL,
                to: backupMetadataURL
            )
            
            return BackupResult(
                backupURL: backupURL,
                workDirectory: workDirectory
            )
            
        } catch {
            try? fileManager.removeItem(at: workDirectory)
            throw error
        }
    }
    
    // MARK: Restore Backup
    
    static func restoreBackup(
        from backupURL: URL,
        appsURL: URL,
        dataURL: URL,
        metadataURL: URL,
        temporaryURL: URL
    ) throws {
        
        let fileManager = FileManager.default
        
        // Validate backup structure.
        
        let sourceAppsURL = backupURL
            .appendingPathComponent(
                "app",
                isDirectory: true
            )
        
        let sourceDataURL = backupURL
            .appendingPathComponent(
                "data",
                isDirectory: true
            )
        
        let sourceMetadataURL = backupURL
            .appendingPathComponent(
                "installedAppsMetadata.json"
            )
        
        guard isDirectory(sourceAppsURL),
              isDirectory(sourceDataURL),
              isFile(sourceMetadataURL) else {
            throw DataManageError.invalidBackup
        }
        
        // Validate metadata before modifying current data.
        
        do {
            let metadataData = try Data(contentsOf: sourceMetadataURL)
            
            _ = try JSONDecoder().decode(
                [InstalledApp].self,
                from: metadataData
            )
            
        } catch {
            throw DataManageError.invalidBackup
        }
        
        // Prepare work directory.
        
        try fileManager.createDirectory(
            at: temporaryURL,
            withIntermediateDirectories: true
        )
        
        let workDirectory = temporaryURL
            .appendingPathComponent(
                "Restore-\(UUID().uuidString)",
                isDirectory: true
            )
        
        try fileManager.createDirectory(
            at: workDirectory,
            withIntermediateDirectories: true
        )
        
        // Stage new data.
        
        let stagedAppsURL = workDirectory
            .appendingPathComponent(
                "new-app",
                isDirectory: true
            )
        
        let stagedDataURL = workDirectory
            .appendingPathComponent(
                "new-data",
                isDirectory: true
            )
        
        let stagedMetadataURL = workDirectory
            .appendingPathComponent(
                "new-metadata.json"
            )
        
        do {
            try fileManager.copyItem(
                at: sourceAppsURL,
                to: stagedAppsURL
            )
            
            try fileManager.copyItem(
                at: sourceDataURL,
                to: stagedDataURL
            )
            
            try fileManager.copyItem(
                at: sourceMetadataURL,
                to: stagedMetadataURL
            )
            
        } catch {
            try? fileManager.removeItem(at: workDirectory)
            throw error
        }
        
        // Rollback locations.
        
        let rollbackAppsURL = workDirectory
            .appendingPathComponent(
                "old-app",
                isDirectory: true
            )
        
        let rollbackDataURL = workDirectory
            .appendingPathComponent(
                "old-data",
                isDirectory: true
            )
        
        let rollbackMetadataURL = workDirectory
            .appendingPathComponent(
                "old-metadata.json"
            )
        
        let hadOldApps = fileManager.fileExists(
            atPath: appsURL.path
        )
        
        let hadOldData = fileManager.fileExists(
            atPath: dataURL.path
        )
        
        let hadOldMetadata = fileManager.fileExists(
            atPath: metadataURL.path
        )
        
        var oldAppsMoved = false
        var oldDataMoved = false
        var oldMetadataMoved = false
        
        var newAppsInstalled = false
        var newDataInstalled = false
        var newMetadataInstalled = false
        
        // Install and rollback.
        
        do {
            
            // Move existing data into rollback storage.
            
            if hadOldApps {
                try fileManager.moveItem(
                    at: appsURL,
                    to: rollbackAppsURL
                )
                
                oldAppsMoved = true
            }
            
            if hadOldData {
                try fileManager.moveItem(
                    at: dataURL,
                    to: rollbackDataURL
                )
                
                oldDataMoved = true
            }
            
            if hadOldMetadata {
                try fileManager.moveItem(
                    at: metadataURL,
                    to: rollbackMetadataURL
                )
                
                oldMetadataMoved = true
            }
            
            // Install new app directory.
            
            try fileManager.moveItem(
                at: stagedAppsURL,
                to: appsURL
            )
            
            newAppsInstalled = true
            
            // Install new data directory.
            
            try fileManager.moveItem(
                at: stagedDataURL,
                to: dataURL
            )
            
            newDataInstalled = true
            
            // Install new metadata.
            
            try fileManager.moveItem(
                at: stagedMetadataURL,
                to: metadataURL
            )
            
            newMetadataInstalled = true
            
        } catch {
            
            let originalError = error
            var rollbackErrors: [String] = []
            
            // Remove partially installed new data.
            
            if newMetadataInstalled {
                do {
                    try fileManager.removeItem(at: metadataURL)
                } catch {
                    rollbackErrors.append(
                        "Could not remove the new metadata: \(error.localizedDescription)"
                    )
                }
            }
            
            if newDataInstalled {
                do {
                    try fileManager.removeItem(at: dataURL)
                } catch {
                    rollbackErrors.append(
                        "Could not remove the new data directory: \(error.localizedDescription)"
                    )
                }
            }
            
            if newAppsInstalled {
                do {
                    try fileManager.removeItem(at: appsURL)
                } catch {
                    rollbackErrors.append(
                        "Could not remove the new app directory: \(error.localizedDescription)"
                    )
                }
            }
            
            // Restore previous app directory.
            
            if oldAppsMoved {
                if !fileManager.fileExists(atPath: appsURL.path) {
                    do {
                        try fileManager.moveItem(
                            at: rollbackAppsURL,
                            to: appsURL
                        )
                        
                        oldAppsMoved = false
                        
                    } catch {
                        rollbackErrors.append(
                            "Could not restore the previous app directory: \(error.localizedDescription)"
                        )
                    }
                } else {
                    rollbackErrors.append(
                        "The previous app directory is preserved at: \(rollbackAppsURL.path)"
                    )
                }
            }
            
            // Restore previous data directory.
            
            if oldDataMoved {
                if !fileManager.fileExists(atPath: dataURL.path) {
                    do {
                        try fileManager.moveItem(
                            at: rollbackDataURL,
                            to: dataURL
                        )
                        
                        oldDataMoved = false
                        
                    } catch {
                        rollbackErrors.append(
                            "Could not restore the previous data directory: \(error.localizedDescription)"
                        )
                    }
                } else {
                    rollbackErrors.append(
                        "The previous data directory is preserved at: \(rollbackDataURL.path)"
                    )
                }
            }
            
            // Restore previous metadata.
            
            if oldMetadataMoved {
                if !fileManager.fileExists(atPath: metadataURL.path) {
                    do {
                        try fileManager.moveItem(
                            at: rollbackMetadataURL,
                            to: metadataURL
                        )
                        
                        oldMetadataMoved = false
                        
                    } catch {
                        rollbackErrors.append(
                            "Could not restore the previous metadata: \(error.localizedDescription)"
                        )
                    }
                } else {
                    rollbackErrors.append(
                        "The previous metadata is preserved at: \(rollbackMetadataURL.path)"
                    )
                }
            }
            
            // Preserve recovery data if rollback failed.
            
            if rollbackErrors.isEmpty {
                try? fileManager.removeItem(at: workDirectory)
                throw originalError
            }
            
            throw DataManageError.rollbackFailed(
                original: originalError.localizedDescription,
                details: rollbackErrors,
                recoveryDirectory: workDirectory.path
            )
        }
        
        // Cleanup old data after successful installation.
        
        var cleanupFailed = false
        
        if oldAppsMoved {
            do {
                try fileManager.removeItem(at: rollbackAppsURL)
                oldAppsMoved = false
            } catch {
                cleanupFailed = true
            }
        }
        
        if oldDataMoved {
            do {
                try fileManager.removeItem(at: rollbackDataURL)
                oldDataMoved = false
            } catch {
                cleanupFailed = true
            }
        }
        
        if oldMetadataMoved {
            do {
                try fileManager.removeItem(at: rollbackMetadataURL)
                oldMetadataMoved = false
            } catch {
                cleanupFailed = true
            }
        }
        
        // Keep recovery directory if cleanup was incomplete.
        
        if !cleanupFailed {
            try? fileManager.removeItem(at: workDirectory)
        }
    }
    
    // MARK: Validation
    
    private static func isDirectory(_ url: URL) -> Bool {
        
        var isDirectoryValue: ObjCBool = false
        
        let exists = FileManager.default.fileExists(
            atPath: url.path,
            isDirectory: &isDirectoryValue
        )
        
        return exists && isDirectoryValue.boolValue
    }
    
    private static func isFile(_ url: URL) -> Bool {
        
        var isDirectoryValue: ObjCBool = false
        
        let exists = FileManager.default.fileExists(
            atPath: url.path,
            isDirectory: &isDirectoryValue
        )
        
        return exists && !isDirectoryValue.boolValue
    }
}

// MARK: - Data Manage Errors

private enum DataManageError: LocalizedError {
    
    case invalidBackup
    case sourceDirectoriesUnavailable
    
    case rollbackFailed(
        original: String,
        details: [String],
        recoveryDirectory: String
    )
    
    var errorDescription: String? {
        switch self {
            
        case .invalidBackup:
            return """
            The selected folder is not a valid LiveContainer backup. The app directory, data directory, and installed app metadata are required.
            """
            
        case .sourceDirectoriesUnavailable:
            return """
            The app directory, data directory, or installed app metadata could not be found. Backup could not be created.
            """
            
        case let .rollbackFailed(
            original,
            details,
            recoveryDirectory
        ):
            return """
            Restore failed: \(original)
            
            Rollback was not fully successful:
            \(details.joined(separator: "\n"))
            
            Your previous data has been preserved where possible. Do not delete this recovery directory:
            
            \(recoveryDirectory)
            """
        }
    }
}
