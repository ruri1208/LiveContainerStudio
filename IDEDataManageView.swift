
import SwiftUI
import UniformTypeIdentifiers
import Foundation

// MARK: - Workspace Backup Document

struct IDEWorkspaceBackupDocument: FileDocument {
    
    static var readableContentTypes: [UTType] {
        [.folder]
    }
    
    static var writableContentTypes: [UTType] {
        [.folder]
    }
    
    let wrapper: FileWrapper
    
    init(url: URL) throws {
        wrapper = try FileWrapper(
            url: url,
            options: .immediate
        )
    }
    
    init(configuration: ReadConfiguration) throws {
        let wrapper = configuration.file
        
        guard wrapper.isDirectory else {
            throw IDEWorkspaceBackupError.invalidBackup
        }
        
        self.wrapper = wrapper
    }
    
    func fileWrapper(
        configuration: WriteConfiguration
    ) throws -> FileWrapper {
        wrapper
    }
}

// MARK: - Workspace Backup Errors

private enum IDEWorkspaceBackupError: LocalizedError {
    
    case missingMetadata
    case invalidMetadata
    case missingProjectsDirectory
    case invalidProjectDirectory(String)
    case duplicateProjectID
    case symbolicLink(String)
    case unsupportedFile(String)
    case invalidBackup
    case stagingFailed
    case replacementFailed(String)
    case rollbackFailed(String)
    
    var errorDescription: String? {
        
        switch self {
            
        case .missingMetadata:
            return "The workspace is missing projects.json."
            
        case .invalidMetadata:
            return "The workspace project metadata is invalid."
            
        case .missingProjectsDirectory:
            return "The workspace is missing the Projects directory."
            
        case .invalidProjectDirectory(let name):
            return "A project directory is missing or invalid: \(name)"
            
        case .duplicateProjectID:
            return "The backup contains duplicate project identifiers."
            
        case .symbolicLink(let name):
            return "Symbolic links are not supported in workspace backups: \(name)"
            
        case .unsupportedFile(let name):
            return "The workspace contains an unsupported file: \(name)"
            
        case .invalidBackup:
            return "The selected workspace backup is invalid."
            
        case .stagingFailed:
            return "Unable to prepare the workspace restore."
            
        case .replacementFailed(let message):
            return "Workspace restore failed: \(message)"
            
        case .rollbackFailed(let message):
            return """
            Workspace restore failed and the previous workspace could not \
            be fully restored. Your previous data is retained in the \
            rollback directory.
            
            \(message)
            """
        }
    }
}

// MARK: - Workspace Backup Operations

private enum IDEWorkspaceBackupOperations {
    
    private static let fileManager = FileManager.default
    
    private static func error(
        _ description: String
    ) -> NSError {
        
        NSError(
            domain: "IDEWorkspaceDataManager",
            code: 1,
            userInfo: [
                NSLocalizedDescriptionKey: description
            ]
        )
    }
    
    // MARK: Directory Validation
    
    private static func isDirectory(
        _ url: URL
    ) -> Bool {
        
        guard let values = try? url.resourceValues(
            forKeys: [.isDirectoryKey, .isSymbolicLinkKey]
        ) else {
            return false
        }
        
        return values.isDirectory == true
        && values.isSymbolicLink != true
    }
    
    private static func validateTree(
        at root: URL
    ) throws {
        
        guard isDirectory(root) else {
            throw IDEWorkspaceBackupError.missingProjectsDirectory
        }
        
        guard let enumerator = fileManager.enumerator(
            at: root,
            includingPropertiesForKeys: [
                .isDirectoryKey,
                .isRegularFileKey,
                .isSymbolicLinkKey
            ],
            options: []
        ) else {
            throw IDEWorkspaceBackupError.invalidBackup
        }
        
        while let item = enumerator.nextObject() as? URL {
            
            let values = try item.resourceValues(
                forKeys: [
                    .isDirectoryKey,
                    .isRegularFileKey,
                    .isSymbolicLinkKey
                ]
            )
            
            guard values.isSymbolicLink != true else {
                
                enumerator.skipDescendants()
                
                throw IDEWorkspaceBackupError.symbolicLink(
                    item.lastPathComponent
                )
            }
            
            guard values.isDirectory == true
                    || values.isRegularFile == true else {
                
                throw IDEWorkspaceBackupError.unsupportedFile(
                    item.lastPathComponent
                )
            }
        }
    }
    
    // MARK: Metadata Validation
    
    private static func validateWorkspace(
        at root: URL
    ) throws {
        
        let metadataURL = root.appendingPathComponent(
            "projects.json"
        )
        
        let projectsURL = root.appendingPathComponent(
            "Projects",
            isDirectory: true
        )
        
        guard fileManager.fileExists(
            atPath: metadataURL.path
        ) else {
            throw IDEWorkspaceBackupError.missingMetadata
        }
        
        let metadataValues = try metadataURL.resourceValues(
            forKeys: [
                .isRegularFileKey,
                .isSymbolicLinkKey
            ]
        )
        
        guard metadataValues.isRegularFile == true,
              metadataValues.isSymbolicLink != true else {
            throw IDEWorkspaceBackupError.invalidMetadata
        }
        
        guard isDirectory(projectsURL) else {
            throw IDEWorkspaceBackupError.missingProjectsDirectory
        }
        
        let metadataData = try Data(contentsOf: metadataURL)
        
        let projects: [IDEProject]
        
        do {
            projects = try JSONDecoder().decode(
                [IDEProject].self,
                from: metadataData
            )
        } catch {
            throw IDEWorkspaceBackupError.invalidMetadata
        }
        
        var projectIDs = Set<UUID>()
        
        for project in projects {
            
            guard projectIDs.insert(project.id).inserted else {
                throw IDEWorkspaceBackupError.duplicateProjectID
            }
            
            let projectDirectory = projectsURL
                .appendingPathComponent(
                    project.id.uuidString,
                    isDirectory: true
                )
            
            guard isDirectory(projectDirectory) else {
                throw IDEWorkspaceBackupError.invalidProjectDirectory(
                    project.id.uuidString
                )
            }
        }
        
        try validateTree(at: projectsURL)
    }
    
    // MARK: Create Backup
    
    static func createBackup(
        workspaceRoot: URL
    ) throws -> URL {
        
        try validateWorkspace(at: workspaceRoot)
        
        let temporaryRoot = fileManager.temporaryDirectory
            .appendingPathComponent(
                "LiveContainerWorkspaceBackup-\(UUID().uuidString)",
                isDirectory: true
            )
        
        do {
            
            try fileManager.createDirectory(
                at: temporaryRoot,
                withIntermediateDirectories: true
            )
            
            let sourceMetadata = workspaceRoot
                .appendingPathComponent("projects.json")
            
            let sourceProjects = workspaceRoot
                .appendingPathComponent(
                    "Projects",
                    isDirectory: true
                )
            
            let destinationMetadata = temporaryRoot
                .appendingPathComponent("projects.json")
            
            let destinationProjects = temporaryRoot
                .appendingPathComponent(
                    "Projects",
                    isDirectory: true
                )
            
            try fileManager.copyItem(
                at: sourceMetadata,
                to: destinationMetadata
            )
            
            try fileManager.copyItem(
                at: sourceProjects,
                to: destinationProjects
            )
            
            try validateWorkspace(at: temporaryRoot)
            
            return temporaryRoot
            
        } catch {
            
            try? fileManager.removeItem(
                at: temporaryRoot
            )
            
            throw error
        }
    }
    
    // MARK: Restore Backup
    
    static func restoreBackup(
        from sourceURL: URL,
        workspaceRoot: URL
    ) throws {
        
        let stagingURL = workspaceRoot
            .appendingPathComponent(
                ".workspace-restore-staging-\(UUID().uuidString)",
                isDirectory: true
            )
        
        let rollbackURL = workspaceRoot
            .appendingPathComponent(
                ".workspace-restore-rollback-\(UUID().uuidString)",
                isDirectory: true
            )
        
        let sourceRoot = sourceURL.standardizedFileURL
        
        guard isDirectory(sourceRoot) else {
            throw IDEWorkspaceBackupError.invalidBackup
        }
        
        // MARK: Validate Source
        
        try validateWorkspace(at: sourceRoot)
        
        var stagingCreated = false
        
        do {
            
            // MARK: Create Staging
            
            try fileManager.createDirectory(
                at: stagingURL,
                withIntermediateDirectories: true
            )
            
            stagingCreated = true
            
            try fileManager.copyItem(
                at: sourceRoot.appendingPathComponent("projects.json"),
                to: stagingURL.appendingPathComponent("projects.json")
            )
            
            try fileManager.copyItem(
                at: sourceRoot.appendingPathComponent(
                    "Projects",
                    isDirectory: true
                ),
                to: stagingURL.appendingPathComponent(
                    "Projects",
                    isDirectory: true
                )
            )
            
            // Validate the copied staging data before touching
            // the existing workspace.
            
            try validateWorkspace(at: stagingURL)
            
        } catch {
            
            try? fileManager.removeItem(at: stagingURL)
            
            throw error
        }
        
        // MARK: Transactional Replacement
        
        let currentMetadata = workspaceRoot
            .appendingPathComponent("projects.json")
        
        let currentProjects = workspaceRoot
            .appendingPathComponent(
                "Projects",
                isDirectory: true
            )
        
        let stagedMetadata = stagingURL
            .appendingPathComponent("projects.json")
        
        let stagedProjects = stagingURL
            .appendingPathComponent(
                "Projects",
                isDirectory: true
            )
        
        let rollbackMetadata = rollbackURL
            .appendingPathComponent("projects.json")
        
        let rollbackProjects = rollbackURL
            .appendingPathComponent(
                "Projects",
                isDirectory: true
            )
        
        var oldMetadataMoved = false
        var oldProjectsMoved = false
        
        var newMetadataInstalled = false
        var newProjectsInstalled = false
        
        do {
            
            try fileManager.createDirectory(
                at: rollbackURL,
                withIntermediateDirectories: true
            )
            
            // Preserve the original workspace.
            
            if fileManager.fileExists(
                atPath: currentMetadata.path
            ) {
                
                try fileManager.moveItem(
                    at: currentMetadata,
                    to: rollbackMetadata
                )
                
                oldMetadataMoved = true
            }
            
            if fileManager.fileExists(
                atPath: currentProjects.path
            ) {
                
                try fileManager.moveItem(
                    at: currentProjects,
                    to: rollbackProjects
                )
                
                oldProjectsMoved = true
            }
            
            // Install Projects first.
            
            try fileManager.moveItem(
                at: stagedProjects,
                to: currentProjects
            )
            
            newProjectsInstalled = true
            
            // Install metadata last.
            
            try fileManager.moveItem(
                at: stagedMetadata,
                to: currentMetadata
            )
            
            newMetadataInstalled = true
            
            // Validate the installed workspace.
            
            try validateWorkspace(at: workspaceRoot)
            
            // The replacement is complete.
            // Only now remove the previous workspace.
            
            try? fileManager.removeItem(
                at: rollbackURL
            )
            
            try? fileManager.removeItem(
                at: stagingURL
            )
            
        } catch {
            
            let originalError = error.localizedDescription
            
            // MARK: Rollback
            
            if newMetadataInstalled {
                
                try? fileManager.removeItem(
                    at: currentMetadata
                )
            }
            
            if newProjectsInstalled {
                
                try? fileManager.removeItem(
                    at: currentProjects
                )
            }
            
            do {
                
                if oldProjectsMoved,
                   fileManager.fileExists(
                    atPath: rollbackProjects.path
                   ) {
                    
                    try fileManager.moveItem(
                        at: rollbackProjects,
                        to: currentProjects
                    )
                    
                    oldProjectsMoved = false
                }
                
                if oldMetadataMoved,
                   fileManager.fileExists(
                    atPath: rollbackMetadata.path
                   ) {
                    
                    try fileManager.moveItem(
                        at: rollbackMetadata,
                        to: currentMetadata
                    )
                    
                    oldMetadataMoved = false
                }
                
                try? fileManager.removeItem(
                    at: stagingURL
                )
                
                if !oldProjectsMoved && !oldMetadataMoved {
                    try? fileManager.removeItem(
                        at: rollbackURL
                    )
                }
                
                throw IDEWorkspaceBackupError.replacementFailed(
                    originalError
                )
                
            } catch let rollbackError as IDEWorkspaceBackupError {
                throw rollbackError
                
            } catch {
                
                throw IDEWorkspaceBackupError.rollbackFailed(
                    """
                    Original error: \(originalError)
                    
                    Rollback error: \(error.localizedDescription)
                    
                    Rollback directory: \(rollbackURL.lastPathComponent)
                    """
                )
            }
        }
    }
}

// MARK: - IDE Workspace Data Manager

@MainActor
struct IDEWorkspaceDataManagerView: View {
    
    // MARK: State
    
    @State private var isProcessing = false
    
    @State private var processingMessage = "Please wait..."
    
    @State private var showError = false
    @State private var errorMessage = ""
    
    @State private var showSuccess = false
    @State private var successMessage = ""
    
    @State private var showRestoreImporter = false
    @State private var showBackupExporter = false
    
    @State private var exportDocument: IDEWorkspaceBackupDocument?
    
    @State private var backupWorkDirectory: URL?
    
    @State private var processingStartedAt: TimeInterval = 0
    
    @Environment(\.dismiss) private var dismiss
    
    private let core = IDECore.shared
    
    // MARK: Body
    
    var body: some View {
        
        NavigationStack {
            
            ZStack {
                
                ScrollView {
                    
                    VStack(
                        alignment: .leading,
                        spacing: 24
                    ) {
                        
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
            .background(
                Color(uiColor: .systemGroupedBackground)
            )
            .navigationTitle("Workspace Data")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                
                ToolbarItem(
                    placement: .topBarTrailing
                ) {
                    
                    Button("Done") {
                        dismiss()
                    }
                    .fontWeight(.semibold)
                    .disabled(isProcessing)
                }
            }
        }
        .animation(
            .easeInOut(duration: 0.2),
            value: isProcessing
        )
        .fileImporter(
            isPresented: $showRestoreImporter,
            allowedContentTypes: [.folder],
            allowsMultipleSelection: false
        ) { result in
            
            handleRestoreImport(result)
        }
        .fileExporter(
            isPresented: $showBackupExporter,
            document: exportDocument,
            contentType: .folder,
            defaultFilename: "LiveContainerWorkspaceBackup"
        ) { result in
            
            handleBackupExport(result)
        }
        .alert(
            "Operation Failed",
            isPresented: $showError
        ) {
            
            Button("OK", role: .cancel) {}
            
        } message: {
            
            Text(errorMessage)
        }
        .alert(
            "Completed",
            isPresented: $showSuccess
        ) {
            
            Button("OK", role: .cancel) {}
            
        } message: {
            
            Text(successMessage)
        }
    }
    
    // MARK: Backup Section
    
    private var backupSection: some View {
        
        VStack(
            alignment: .leading,
            spacing: 12
        ) {
            
            Label(
                "Backup",
                systemImage: "externaldrive"
            )
            .font(.headline)
            
            Text(
                "Create an uncompressed backup of all IDE projects and workspace metadata."
            )
            .font(.subheadline)
            .foregroundStyle(.secondary)
            
            Button {
                startBackup()
            } label: {
                
                Label(
                    "Back Up All Projects",
                    systemImage: "square.and.arrow.down"
                )
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .disabled(isProcessing)
        }
        .padding()
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            Color(uiColor: .secondarySystemGroupedBackground)
        )
        .clipShape(
            RoundedRectangle(cornerRadius: 16)
        )
    }
    
    // MARK: Restore Section
    
    private var restoreSection: some View {
        
        VStack(
            alignment: .leading,
            spacing: 12
        ) {
            
            Label(
                "Restore",
                systemImage: "arrow.clockwise"
            )
            .font(.headline)
            
            Text(
                "Restore all projects and workspace metadata from a previous backup."
            )
            .font(.subheadline)
            .foregroundStyle(.secondary)
            
            Button {
                showRestoreImporter = true
            } label: {
                
                Label(
                    "Restore All Projects",
                    systemImage: "square.and.arrow.up"
                )
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .disabled(isProcessing)
        }
        .padding()
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            Color(uiColor: .secondarySystemGroupedBackground)
        )
        .clipShape(
            RoundedRectangle(cornerRadius: 16)
        )
    }
    
    // MARK: Information Section
    
    private var informationSection: some View {
        
        VStack(
            alignment: .leading,
            spacing: 12
        ) {
            
            Label(
                "Important Information",
                systemImage: "info.circle"
            )
            .font(.headline)
            
            informationRow(
                title: "Uncompressed Backup",
                description: "Projects are copied as normal folders without ZIP compression."
            )
            
            informationRow(
                title: "Included Data",
                description: "projects.json and the complete Projects directory."
            )
            
            informationRow(
                title: "Excluded Data",
                description: "SDKs, Toolchain, ResourceDir, Build and temporary build caches."
            )
            
            informationRow(
                title: "Safe Restore",
                description: "Existing projects are preserved until the replacement has been validated."
            )
        }
        .padding()
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            Color(uiColor: .secondarySystemGroupedBackground)
        )
        .clipShape(
            RoundedRectangle(cornerRadius: 16)
        )
    }
    
    private func informationRow(
        title: String,
        description: String
    ) -> some View {
        
        VStack(
            alignment: .leading,
            spacing: 4
        ) {
            
            Text(title)
                .font(.subheadline)
                .fontWeight(.semibold)
            
            Text(description)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }
    
    // MARK: Processing Overlay
    
    private var processingOverlay: some View {
        
        ZStack {
            
            Color.black
                .opacity(0.45)
                .ignoresSafeArea()
            
            VStack(spacing: 16) {
                
                ProgressView()
                    .controlSize(.large)
                
                Text("Please Wait")
                    .font(.headline)
                
                Text(processingMessage)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            .padding(28)
            .frame(maxWidth: 280)
            .background(
                Color(uiColor: .secondarySystemBackground)
            )
            .clipShape(
                RoundedRectangle(cornerRadius: 20)
            )
        }
    }
    
    // MARK: Processing Helpers
    
    private func beginProcessing(
        message: String
    ) {
        
        processingStartedAt = ProcessInfo.processInfo.systemUptime
        
        processingMessage = message
        
        isProcessing = true
    }
    
    private func finishProcessing() async {
        
        let elapsed = ProcessInfo.processInfo.systemUptime
        - processingStartedAt
        
        let remaining = max(0, 0.2 - elapsed)
        
        if remaining > 0 {
            
            try? await Task.sleep(
                nanoseconds: UInt64(
                    remaining * 1_000_000_000
                )
            )
        }
        
        isProcessing = false
        
        processingMessage = "Please wait..."
    }
    
    private func showOperationError(
        _ error: Error
    ) {
        
        errorMessage = error.localizedDescription
        
        showError = true
    }
    
    private func isUserCancellation(
        _ error: Error
    ) -> Bool {
        
        let nsError = error as NSError
        
        return nsError.code == NSUserCancelledError
        || nsError.code == CocoaError.userCancelled.rawValue
    }
    
    // MARK: Backup
    
    private func startBackup() {
        
        guard !isProcessing else {
            return
        }
        
        beginProcessing(
            message: "Preparing workspace backup..."
        )
        
        let workspaceURL = core.workspaceRoot
        
        Task {
            
            do {
                
                let backupURL = try await Task.detached(
                    priority: .userInitiated
                ) {
                    
                    try IDEWorkspaceBackupOperations.createBackup(
                        workspaceRoot: workspaceURL
                    )
                    
                }.value
                
                backupWorkDirectory = backupURL
                
                exportDocument = try IDEWorkspaceBackupDocument(
                    url: backupURL
                )
                
                processingMessage = "Exporting workspace backup..."
                
                showBackupExporter = true
                
            } catch {
                
                await finishProcessing()
                
                showOperationError(error)
            }
        }
    }
    
    private func handleBackupExport(
        _ result: Result<URL, Error>
    ) {
        
        Task {
            
            switch result {
                
            case .success:
                
                successMessage = "All projects have been backed up successfully."
                
                showSuccess = true
                
            case .failure(let error):
                
                if !isUserCancellation(error) {
                    showOperationError(error)
                }
            }
            
            cleanupBackupDirectory()
            
            await finishProcessing()
        }
    }
    
    private func cleanupBackupDirectory() {
        
        if let directory = backupWorkDirectory {
            
            try? FileManager.default.removeItem(
                at: directory
            )
        }
        
        backupWorkDirectory = nil
        
        exportDocument = nil
    }
    
    // MARK: Restore
    
    private func handleRestoreImport(
        _ result: Result<[URL], Error>
    ) {
        
        switch result {
            
        case .success(let urls):
            
            guard let sourceURL = urls.first else {
                return
            }
            
            startRestore(from: sourceURL)
            
        case .failure(let error):
            
            if !isUserCancellation(error) {
                showOperationError(error)
            }
        }
    }
    
    private func startRestore(
        from sourceURL: URL
    ) {
        
        guard !isProcessing else {
            return
        }
        
        beginProcessing(
            message: "Validating workspace backup..."
        )
        
        let workspaceURL = core.workspaceRoot
        
        Task {
            
            let accessing =
            sourceURL.startAccessingSecurityScopedResource()
            
            defer {
                
                if accessing {
                    sourceURL.stopAccessingSecurityScopedResource()
                }
            }
            
            do {
                
                processingMessage = "Restoring all projects..."
                
                try await Task.detached(
                    priority: .userInitiated
                ) {
                    
                    try IDEWorkspaceBackupOperations.restoreBackup(
                        from: sourceURL,
                        workspaceRoot: workspaceURL
                    )
                    
                }.value
                
                // Reload the in-memory project list after
                // the workspace replacement is complete.
                
                core.loadProjects()
                
                await finishProcessing()
                
                successMessage = "All projects have been restored successfully."
                
                showSuccess = true
                
            } catch {
                
                await finishProcessing()
                
                showOperationError(error)
            }
        }
    }
}
