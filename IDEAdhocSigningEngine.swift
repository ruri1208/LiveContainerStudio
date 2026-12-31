import SwiftUI
import Foundation
import CryptoKit

enum IDEAdhocSigningError: Error, LocalizedError {
    
    case invalidBundle(URL)
    case missingExecutable(URL)
    case missingInfoPlist(URL)
    case invalidBundleIdentifier(String)
    case invalidEntitlements(String)
    case duplicateBundleIdentifier(String)
    case unsupportedMachO(URL)
    case existingSignature(URL)
    case signingBackendUnavailable
    case signingFailed(String)
    case validationFailed(String)
    case cancelled
    case unsafeBundlePath(URL)
    
    var errorDescription: String? {
        switch self {
        case .invalidBundle(let url):
            return "Invalid application bundle: \(url.lastPathComponent)"
        case .missingExecutable(let url):
            return "Executable not found: \(url.lastPathComponent)"
        case .missingInfoPlist(let url):
            return "Info.plist not found: \(url.lastPathComponent)"
        case .invalidBundleIdentifier(let identifier):
            return "Invalid bundle identifier: \(identifier)"
        case .invalidEntitlements(let message):
            return "Invalid Entitlements: \(message)"
        case .duplicateBundleIdentifier(let identifier):
            return "Duplicate bundle identifier: \(identifier)"
        case .unsupportedMachO(let url):
            return "Unsupported Mach-O: \(url.lastPathComponent)"
        case .existingSignature(let url):
            return "Existing signature found: \(url.lastPathComponent)"
        case .signingBackendUnavailable:
            return "Ad-hoc signing backend is not ready."
        case .signingFailed(let message):
            return "Ad-hoc signing failed: \(message)"
        case .validationFailed(let message):
            return "Signature validation failed: \(message)"
        case .cancelled:
            return "Ad-hoc signing was cancelled."
        case .unsafeBundlePath(let url):
            return "Unsafe bundle path: \(url.path)"
        }
    }
}
struct IDEAdhocSigningTarget {
    
    enum Kind {
        case application
        case extensionBundle
    }
    
    let bundleURL: URL
    let kind: Kind
    let entitlementsContent: String
}
struct IDEAdhocSigningRequest {
    
    let application: IDEAdhocSigningTarget
    let extensions: [IDEAdhocSigningTarget]
    
    var allTargets: [IDEAdhocSigningTarget] {
        [application] + extensions
    }
}
struct IDEAdhocSigningTargetResult {
    let bundleURL: URL
    let bundleIdentifier: String
    let executableURL: URL
    let executableSHA256: Data
    let codeResourcesSHA256: Data
    
    /// First 20 bytes of SHA-256(CodeDirectory).
    let codeDirectoryHash: Data
}
struct IDEAdhocSigningResult {
    
    let application: IDEAdhocSigningTargetResult
    let extensions: [IDEAdhocSigningTargetResult]
    
    var allTargets: [IDEAdhocSigningTargetResult] {
        [application] + extensions
    }
}
struct IDEAdhocSigningEngine {
    
    typealias LogHandler = (String) -> Void
    
    private let fileManager = FileManager.default
    
    init() {}
    
    private func collectPOSIXPermissions(
        in directory: URL
    ) throws -> [String: NSNumber] {
        let root = directory.standardizedFileURL
        let prefix = root.path + "/"
        
        guard let enumerator = fileManager.enumerator(
            at: root,
            includingPropertiesForKeys: [
                .isSymbolicLinkKey
            ],
            options: []
        ) else {
            throw IDEAdhocSigningError.validationFailed(
                "Unable to enumerate signature directory permissions."
            )
        }
        
        var result: [String: NSNumber] = [:]
        
        while let url = enumerator.nextObject() as? URL {
            try checkCancellation()
            
            let itemURL = url.standardizedFileURL
            
            guard itemURL.path.hasPrefix(prefix) else {
                throw IDEAdhocSigningError.validationFailed(
                    "Signature permission path escaped its directory."
                )
            }
            
            let values = try itemURL.resourceValues(
                forKeys: [.isSymbolicLinkKey]
            )
            
            if values.isSymbolicLink == true {
                enumerator.skipDescendants()
                continue
            }
            
            let relativePath = String(
                itemURL.path.dropFirst(prefix.count)
            )
            
            let attributes = try fileManager.attributesOfItem(
                atPath: itemURL.path
            )
            
            guard let permissions =
                    attributes[.posixPermissions] as? NSNumber else {
                throw IDEAdhocSigningError.validationFailed(
                    "Unable to read POSIX permissions: \(relativePath)"
                )
            }
            
            result[relativePath] = permissions
        }
        
        return result
    }
    
    private func restorePOSIXPermissions(
        in directory: URL,
        savedPermissions: [String: NSNumber]
    ) throws {
        let root = directory.standardizedFileURL
        let prefix = root.path + "/"
        
        guard fileManager.fileExists(atPath: root.path) else {
            throw IDEAdhocSigningError.validationFailed(
                "Cannot restore permissions: signature directory is missing."
            )
        }
        
        let keys: Set<URLResourceKey> = [
            .isDirectoryKey,
            .isSymbolicLinkKey
        ]
        
        guard let enumerator = fileManager.enumerator(
            at: root,
            includingPropertiesForKeys: Array(keys),
            options: []
        ) else {
            throw IDEAdhocSigningError.validationFailed(
                "Unable to enumerate signature directory."
            )
        }
        
        var files: [URL] = []
        var directories: [URL] = []
        
        while let url = enumerator.nextObject() as? URL {
        
            
            let itemURL = url.standardizedFileURL
            
            guard itemURL.path.hasPrefix(prefix) else {
                throw IDEAdhocSigningError.validationFailed(
                    "Permission restoration path escaped its root."
                )
            }
            
            let relativePath = String(
                itemURL.path.dropFirst(prefix.count)
            )
            
            let values = try itemURL.resourceValues(
                forKeys: keys
            )
            
            if values.isSymbolicLink == true {
                enumerator.skipDescendants()
                continue
            }
            
            guard savedPermissions[relativePath] != nil else {
                throw IDEAdhocSigningError.validationFailed(
                    "Missing saved permissions: \(relativePath)"
                )
            }
            
            if values.isDirectory == true {
                directories.append(itemURL)
            } else {
                files.append(itemURL)
            }
        }
        
        // Ensure the restored directory has exactly the same
        // permission entries as the original backup.
        let discoveredPaths = Set(
            files.map {
                String($0.path.dropFirst(prefix.count))
            } + directories.map {
                String($0.path.dropFirst(prefix.count))
            }
        )
        
        guard discoveredPaths == Set(savedPermissions.keys) else {
            throw IDEAdhocSigningError.validationFailed(
                "Signature permission entries do not match the backup."
            )
        }
        
        // Restore regular files first.
        for url in files {
            try checkCancellation()
            
            let relativePath = String(
                url.path.dropFirst(prefix.count)
            )
            
            guard let permissions = savedPermissions[relativePath] else {
                throw IDEAdhocSigningError.validationFailed(
                    "Missing file permissions: \(relativePath)"
                )
            }
            
            try fileManager.setAttributes(
                [.posixPermissions: permissions],
                ofItemAtPath: url.path
            )
        }
        
        // Restore directories from deepest to shallowest.
        directories.sort {
            $0.pathComponents.count > $1.pathComponents.count
        }
        
        for url in directories {
            try checkCancellation()
            
            let relativePath = String(
                url.path.dropFirst(prefix.count)
            )
            
            guard let permissions = savedPermissions[relativePath] else {
                throw IDEAdhocSigningError.validationFailed(
                    "Missing directory permissions: \(relativePath)"
                )
            }
            
            try fileManager.setAttributes(
                [.posixPermissions: permissions],
                ofItemAtPath: url.path
            )
        }
    }

    static func signBundle(
        at bundleURL: URL,
        entitlementsContent: String,
        onLog: @escaping LogHandler
    ) throws {
        
        onLog("[Adhoc] Starting single-target signing...")
        
        let fileManager = FileManager.default
        let bundleURL = bundleURL.standardizedFileURL
        
        // MARK: 1. Validate application bundle
        
        var isDirectory: ObjCBool = false
        
        guard fileManager.fileExists(
            atPath: bundleURL.path,
            isDirectory: &isDirectory
        ), isDirectory.boolValue else {
            throw IDEAdhocSigningError.invalidBundle(
                bundleURL
            )
        }
        
        // MARK: 2. Reject embedded extensions
        
        // Single-Target API receives only one Entitlements document.
        // Extensions must be signed independently through Multi-Target.
        
        let pluginsURL = bundleURL
            .appendingPathComponent(
                "PlugIns",
                isDirectory: true
            )
        
        if fileManager.fileExists(atPath: pluginsURL.path) {
            
            let contents = try fileManager.contentsOfDirectory(
                at: pluginsURL,
                includingPropertiesForKeys: [
                    .isDirectoryKey
                ],
                options: [.skipsHiddenFiles]
            )
            
            let containsExtension = contents.contains {
                $0.pathExtension == "appex"
            }
            
            guard !containsExtension else {
                throw IDEAdhocSigningError.signingFailed(
                    "This application contains extensions. Use Multi-Target signing to sign each extension independently."
                )
            }
        }
        
        // MARK: 3. Build signing target
        
        let target = IDEAdhocSigningTarget(
            bundleURL: bundleURL,
            kind: .application,
            entitlementsContent: entitlementsContent
        )
        
        let request = IDEAdhocSigningRequest(
            application: target,
            extensions: []
        )
        
        // MARK: 4. Use the shared signing engine
        
        let engine = IDEAdhocSigningEngine()
        
        let result = try engine.sign(
            request,
            onLog: onLog
        )
        
        // MARK: 5. Verify result
        
        guard result.extensions.isEmpty,
              result.application.bundleURL == bundleURL,
              result.application.codeDirectoryHash.count == 20 else {
            
            throw IDEAdhocSigningError.validationFailed(
                "Single-Target signing returned an invalid result."
            )
        }
        
        onLog("[Adhoc] Single-target signing completed.")
    }
    // MARK: Public API
    
    func sign(
        _ request: IDEAdhocSigningRequest,
        onLog: LogHandler? = nil
    ) throws -> IDEAdhocSigningResult {
        
        try checkCancellation()
        
        guard request.application.kind == .application else {
            throw IDEAdhocSigningError.signingFailed(
                "The main target must be an application."
            )
        }
        
        for target in request.extensions {
            guard target.kind == .extensionBundle else {
                throw IDEAdhocSigningError.signingFailed(
                    "An extension target has an invalid target kind."
                )
            }
        }
        
        try validateTargetRelationships(request)
        
        onLog?("[Adhoc] Validating signing targets...")
        
        // Validate every target before modifying any executable.
        var validated: [ValidatedTarget] = []
        
        for target in request.extensions {
            try checkCancellation()
            
            validated.append(
                try validate(target)
            )
        }
        
        let validatedApplication = try validate(
            request.application
        )
        
        try checkCancellation()
        
        onLog?("[Adhoc] Target validation completed.")
        
        // The signing backend is deliberately fail-closed.
        // No files are modified until the complete backend exists.
        guard SigningBackend.isAvailable else {
            throw IDEAdhocSigningError.signingBackendUnavailable
        }
        
        // Extension-first signing order.
        // MARK: Signing Transaction
        
        // Back up every target before modifying any file.
        
        let allValidated = validated + [validatedApplication]
        
        var backups: [SigningBackup] = []
        backups.reserveCapacity(allValidated.count)
        
        do {
            for target in allValidated {
                try checkCancellation()
                
                let backup = try createBackup(for: target)
                backups.append(backup)
            }
            
            try checkCancellation()
            
        } catch {
            // No signing has started yet.
            // Remove all successfully created backups.
            
            cleanupBackups(backups)
            
            throw error
        }
        
        onLog?("[Adhoc] Signing transaction started.")
        
        do {
            // MARK: Extension-first signing
            
            var extensionResults: [IDEAdhocSigningTargetResult] = []
            
            for target in validated {
                try checkCancellation()
                
                onLog?(
                    "[Adhoc] Signing extension: \(target.bundleIdentifier)"
                )
                
                let result = try SigningBackend.sign(target)
                
                extensionResults.append(result)
            }
            
            // MARK: Main application
            
            try checkCancellation()
            
            onLog?("[Adhoc] Signing main application...")
            
            let applicationResult = try SigningBackend.sign(
                validatedApplication
            )
            
            // MARK: Final validation
            
            try checkCancellation()
            
            onLog?("[Adhoc] Validating final signatures...")
            
            for result in [applicationResult] + extensionResults {
                try checkCancellation()
                try SigningBackend.validate(result)
            }
            
            try checkCancellation()
            
            onLog?("[Adhoc] Ad-hoc signing completed.")
            
            // All signatures have passed final validation.
            // The original backups are no longer needed.
            
            cleanupBackups(backups)
            
            return IDEAdhocSigningResult(
                application: applicationResult,
                extensions: extensionResults
            )
            
        } catch {
            let originalError = error
            
            onLog?("[Adhoc] Signing failed. Restoring original files...")
            
            do {
                try restore(backups)
                
                cleanupBackups(backups)
                
                onLog?("[Adhoc] Original files restored successfully.")
                
            } catch {
                throw IDEAdhocSigningError.validationFailed(
            """
            Signing failed: \(originalError.localizedDescription)
            Rollback also failed: \(error.localizedDescription)
            """
                )
            }
            
            throw originalError
        }
    }
    
    // MARK: Target Validation
    
    struct ValidatedTarget {
        
        let target: IDEAdhocSigningTarget
        let bundleIdentifier: String
        let executableURL: URL
        let executableData: Data
        let infoPlistData: Data
        let entitlementsData: Data
        let parsedMachO: IDEAdhocMachOParser.ParsedMachO
    }
    private struct SigningBackup {
        let executableURL: URL
        let originalExecutable: Data
        let executablePermissions: NSNumber?
        
        let codeSignatureDirectoryURL: URL
        let codeSignatureDirectoryExisted: Bool
        
        /// Temporary directory containing the original _CodeSignature snapshot.
        let backupRootURL: URL
        
        /// nil means the original _CodeSignature directory did not exist.
        let signatureDirectoryBackupURL: URL?
        let signatureDirectoryPermissions: [String: NSNumber]
    }
    private func validate(
        _ target: IDEAdhocSigningTarget
    ) throws -> ValidatedTarget {
        
        try checkCancellation()
        
        let bundleURL = target.bundleURL.standardizedFileURL
        
        var isDirectory: ObjCBool = false
        
        guard fileManager.fileExists(
            atPath: bundleURL.path,
            isDirectory: &isDirectory
        ), isDirectory.boolValue else {
            throw IDEAdhocSigningError.invalidBundle(
                bundleURL
            )
        }
        
        let infoPlistURL = bundleURL
            .appendingPathComponent("Info.plist")
        
        guard fileManager.fileExists(
            atPath: infoPlistURL.path
        ) else {
            throw IDEAdhocSigningError.missingInfoPlist(
                infoPlistURL
            )
        }
        
        let infoData = try Data(
            contentsOf: infoPlistURL
        )
        
        guard let info = try PropertyListSerialization
            .propertyList(
                from: infoData,
                options: [],
                format: nil
            ) as? [String: Any] else {
            throw IDEAdhocSigningError.invalidBundle(
                bundleURL
            )
        }
        
        guard let identifier = info["CFBundleIdentifier"] as? String,
              Self.isValidBundleIdentifier(identifier) else {
            throw IDEAdhocSigningError.invalidBundleIdentifier(
                info["CFBundleIdentifier"] as? String ?? ""
            )
        }
        
        guard let executableName = info["CFBundleExecutable"] as? String,
              !executableName.isEmpty,
              !executableName.contains("/"),
              !executableName.contains("..") else {
            throw IDEAdhocSigningError.missingExecutable(
                bundleURL
            )
        }
        
        let executableURL = bundleURL
            .appendingPathComponent(executableName)
        
        let executableAttributes = try fileManager.attributesOfItem(
            atPath: executableURL.path
        )
        
        guard executableAttributes[.type] as? FileAttributeType
                == .typeRegular else {
            throw IDEAdhocSigningError.missingExecutable(
                executableURL
            )
        }
        
        let executableData = try Data(
            contentsOf: executableURL
        )
        
        guard !executableData.isEmpty else {
            throw IDEAdhocSigningError.missingExecutable(
                executableURL
            )
        }
        
        let parsedMachO: IDEAdhocMachOParser.ParsedMachO
        
        do {
            parsedMachO = try IDEAdhocMachOParser.parse(
                executableData
            )
        } catch {
            throw IDEAdhocSigningError.unsupportedMachO(
                executableURL
            )
        }
        
        let entitlements = try validateEntitlements(
            target.entitlementsContent
        )
        
        return ValidatedTarget(
            target: target,
            bundleIdentifier: identifier,
            executableURL: executableURL,
            executableData: executableData,
            infoPlistData: infoData,
            entitlementsData: entitlements,
            parsedMachO: parsedMachO
        )
    }
    
    private func validateEntitlements(
        _ content: String
    ) throws -> Data {
        
        let trimmed = content.trimmingCharacters(
            in: .whitespacesAndNewlines
        )
        
        guard !trimmed.isEmpty else {
            return try PropertyListSerialization.data(
                fromPropertyList: [:],
                format: .xml,
                options: 0
            )
        }
        
        guard let data = trimmed.data(using: .utf8) else {
            throw IDEAdhocSigningError.invalidEntitlements(
                "Unable to encode XML."
            )
        }
        
        do {
            let object = try PropertyListSerialization.propertyList(
                from: data,
                options: [],
                format: nil
            )
            
            guard object is [String: Any] else {
                throw IDEAdhocSigningError.invalidEntitlements(
                    "The root object must be a dictionary."
                )
            }
            
            return try PropertyListSerialization.data(
                fromPropertyList: object,
                format: .xml,
                options: 0
            )
        } catch let error as IDEAdhocSigningError {
            throw error
        } catch {
            throw IDEAdhocSigningError.invalidEntitlements(
                error.localizedDescription
            )
        }
    }
    
    // MARK: Relationships
    
    private func validateTargetRelationships(
        _ request: IDEAdhocSigningRequest
    ) throws {
        
        let appURL = request.application.bundleURL
            .standardizedFileURL
        
        let expectedPluginDirectory = appURL
            .appendingPathComponent(
                "PlugIns",
                isDirectory: true
            )
            .standardizedFileURL
        
        var identifiers = Set<String>()
        
        for target in request.allTargets {
            
            try checkCancellation()
            
            let bundleURL = target.bundleURL.standardizedFileURL
            
            if target.kind == .extensionBundle {
                
                let parent = bundleURL.deletingLastPathComponent()
                
                guard parent == expectedPluginDirectory else {
                    throw IDEAdhocSigningError.unsafeBundlePath(
                        bundleURL
                    )
                }
                
                guard bundleURL.pathExtension == "appex" else {
                    throw IDEAdhocSigningError.invalidBundle(
                        bundleURL
                    )
                }
            }
            
            let infoURL = bundleURL
                .appendingPathComponent("Info.plist")
            
            guard let info = NSDictionary(
                contentsOf: infoURL
            ) as? [String: Any],
                  let identifier = info["CFBundleIdentifier"] as? String else {
                throw IDEAdhocSigningError.invalidBundle(
                    bundleURL
                )
            }
            
            guard identifiers.insert(identifier).inserted else {
                throw IDEAdhocSigningError.duplicateBundleIdentifier(
                    identifier
                )
            }
        }
    }
    // MARK: Signing Transaction
    
    private 
    func createBackup(
        for target: ValidatedTarget
    ) throws -> SigningBackup {
        
        let bundleURL = target.target.bundleURL.standardizedFileURL
        
        let signatureDirectoryURL = bundleURL
            .appendingPathComponent(
                "_CodeSignature",
                isDirectory: true
            )
        
        var isDirectory: ObjCBool = false
        
        let directoryExists = fileManager.fileExists(
            atPath: signatureDirectoryURL.path,
            isDirectory: &isDirectory
        )
        
        guard !directoryExists || isDirectory.boolValue else {
            throw IDEAdhocSigningError.unsafeBundlePath(
                signatureDirectoryURL
            )
        }
        
        let executableAttributes = try fileManager.attributesOfItem(
            atPath: target.executableURL.path
        )
        
        let permissions = executableAttributes[
            .posixPermissions
        ] as? NSNumber
        
        let backupRootURL = fileManager.temporaryDirectory
            .appendingPathComponent(
                "IDEAdhocBackup-\(UUID().uuidString)",
                isDirectory: true
            )
        
        try fileManager.createDirectory(
            at: backupRootURL,
            withIntermediateDirectories: true
        )
        
        do {
            try checkCancellation()
            
            // Preserve the original POSIX permissions of every
            // regular file and directory inside _CodeSignature.
            let signatureDirectoryPermissions: [String: NSNumber]
            
            if directoryExists {
                signatureDirectoryPermissions =
                try collectPOSIXPermissions(
                    in: signatureDirectoryURL
                )
            } else {
                signatureDirectoryPermissions = [:]
            }
            
            try checkCancellation()
            
            var signatureBackupURL: URL?
            
            if directoryExists {
                let destination = backupRootURL
                    .appendingPathComponent(
                        "_CodeSignature",
                        isDirectory: true
                    )
                
                try fileManager.copyItem(
                    at: signatureDirectoryURL,
                    to: destination
                )
                
                signatureBackupURL = destination
            }
            
            try checkCancellation()
            
            return SigningBackup(
                executableURL: target.executableURL,
                originalExecutable: target.executableData,
                executablePermissions: permissions,
                codeSignatureDirectoryURL: signatureDirectoryURL,
                codeSignatureDirectoryExisted: directoryExists,
                backupRootURL: backupRootURL,
                signatureDirectoryBackupURL: signatureBackupURL,
                signatureDirectoryPermissions: signatureDirectoryPermissions
            )
            
        } catch {
            do {
                if fileManager.fileExists(
                    atPath: backupRootURL.path
                ) {
                    try fileManager.removeItem(
                        at: backupRootURL
                    )
                }
            } catch {
                print(
                    "[Adhoc] Failed to remove incomplete backup: \(error)"
                )
            }
            
            throw error
        }
    }

    
    private 
    func restore(
        _ backups: [SigningBackup]
    ) throws {
        
        var restorationErrors: [String] = []
        
        for backup in backups.reversed() {
            
            do {
                
                // 1. Restore the original executable.
                
                try backup.originalExecutable.write(
                    to: backup.executableURL,
                    options: .atomic
                )
                
                if let permissions = backup.executablePermissions {
                    try fileManager.setAttributes(
                        [.posixPermissions: permissions],
                        ofItemAtPath: backup.executableURL.path
                    )
                }
                
                // 2. Remove the current _CodeSignature directory.
                
                if fileManager.fileExists(
                    atPath: backup.codeSignatureDirectoryURL.path
                ) {
                    try fileManager.removeItem(
                        at: backup.codeSignatureDirectoryURL
                    )
                }
                
                // 3. Restore the complete original directory.
                
                if let originalDirectory =
                    backup.signatureDirectoryBackupURL {
                    
                    try fileManager.copyItem(
                        at: originalDirectory,
                        to: backup.codeSignatureDirectoryURL
                    )
                    
                    // Restore original POSIX permissions.
                    try restorePOSIXPermissions(
                        in: backup.codeSignatureDirectoryURL,
                        savedPermissions:
                            backup.signatureDirectoryPermissions
                    )
                }
                
                // 4. Verify executable contents.
                
                let restoredExecutable = try Data(
                    contentsOf: backup.executableURL
                )
                
                guard restoredExecutable == backup.originalExecutable else {
                    throw IDEAdhocSigningError.validationFailed(
                        "Executable restoration verification failed."
                    )
                }
                
                // 5. Verify executable permissions.
                
                if let expectedPermissions = backup.executablePermissions {
                    
                    let restoredAttributes =
                    try fileManager.attributesOfItem(
                        atPath: backup.executableURL.path
                    )
                    
                    guard let restoredPermissions =
                            restoredAttributes[.posixPermissions] as? NSNumber,
                          restoredPermissions == expectedPermissions else {
                        
                        throw IDEAdhocSigningError.validationFailed(
                            "Executable permissions restoration failed."
                        )
                    }
                }
                
                // 6. Verify the complete _CodeSignature directory.
                
                if let originalDirectory =
                    backup.signatureDirectoryBackupURL {
                    
                    guard fileManager.fileExists(
                        atPath: backup.codeSignatureDirectoryURL.path
                    ) else {
                        throw IDEAdhocSigningError.validationFailed(
                            "Original _CodeSignature directory was not restored."
                        )
                    }
                    
                    try verifyDirectoryContents(
                        original: originalDirectory,
                        restored: backup.codeSignatureDirectoryURL
                    )
                    
                    // Verify every restored POSIX permission.
                    let restoredPermissions =
                    try collectPOSIXPermissions(
                        in: backup.codeSignatureDirectoryURL
                    )
                    
                    guard restoredPermissions ==
                            backup.signatureDirectoryPermissions else {
                        
                        throw IDEAdhocSigningError.validationFailed(
                            "Signature directory permissions restoration failed."
                        )
                    }
                    
                } else {
                    
                    // The directory did not exist before signing.
                    // It must not exist after rollback.
                    
                    guard !fileManager.fileExists(
                        atPath: backup.codeSignatureDirectoryURL.path
                    ) else {
                        throw IDEAdhocSigningError.validationFailed(
                            "New _CodeSignature directory was not removed."
                        )
                    }
                }
                
            } catch {
                
                restorationErrors.append(
                    "\(backup.executableURL.lastPathComponent): " +
                    error.localizedDescription
                )
            }
        }
        
        guard restorationErrors.isEmpty else {
            throw IDEAdhocSigningError.validationFailed(
                "Signing rollback failed: " +
                restorationErrors.joined(separator: "; ")
            )
        }
    }
    
    private func verifyDirectoryContents(
        original: URL,
        restored: URL
    ) throws {
        enum EntryKind: Equatable {
            case directory
            case regularFile
            case symbolicLink
        }
        
        struct Entry {
            let url: URL
            let kind: EntryKind
        }
        
        func collectEntries(
            at root: URL
        ) throws -> [String: Entry] {
            let rootURL = root.standardizedFileURL
            let rootPath = rootURL.path
            let prefix = rootPath + "/"
            
            let keys: Set<URLResourceKey> = [
                .isDirectoryKey,
                .isRegularFileKey,
                .isSymbolicLinkKey
            ]
            
            guard let enumerator = fileManager.enumerator(
                at: rootURL,
                includingPropertiesForKeys: Array(keys),
                options: []
            ) else {
                throw IDEAdhocSigningError.validationFailed(
                    "Unable to enumerate signature directory: \(rootPath)"
                )
            }
            
            var entries: [String: Entry] = [:]
            
            while let url = enumerator.nextObject() as? URL {
                
                
                let entryURL = url.standardizedFileURL
                let entryPath = entryURL.path
                
                guard entryPath.hasPrefix(prefix) else {
                    throw IDEAdhocSigningError.validationFailed(
                        "Signature entry escaped its root directory: \(entryPath)"
                    )
                }
                
                let relativePath = String(
                    entryPath.dropFirst(prefix.count)
                )
                
                guard !relativePath.isEmpty else {
                    throw IDEAdhocSigningError.validationFailed(
                        "Invalid signature directory entry."
                    )
                }
                
                let values = try entryURL.resourceValues(
                    forKeys: keys
                )
                
                let kind: EntryKind
                
                if values.isSymbolicLink == true {
                    kind = .symbolicLink
                    
                    // Do not traverse the contents of symbolic links.
                    enumerator.skipDescendants()
                } else if values.isDirectory == true {
                    kind = .directory
                } else if values.isRegularFile == true {
                    kind = .regularFile
                } else {
                    throw IDEAdhocSigningError.validationFailed(
                        "Unsupported entry in signature directory: \(relativePath)"
                    )
                }
                
                guard entries[relativePath] == nil else {
                    throw IDEAdhocSigningError.validationFailed(
                        "Duplicate signature directory entry: \(relativePath)"
                    )
                }
                
                entries[relativePath] = Entry(
                    url: entryURL,
                    kind: kind
                )
            }
            
            return entries
        }
        
        let originalValues = try original.resourceValues(
            forKeys: [.isDirectoryKey]
        )
        
        let restoredValues = try restored.resourceValues(
            forKeys: [.isDirectoryKey]
        )
        
        guard originalValues.isDirectory == true,
              restoredValues.isDirectory == true else {
            throw IDEAdhocSigningError.validationFailed(
                "Signature directory is missing or invalid."
            )
        }
        
        let originalEntries = try collectEntries(at: original)
        let restoredEntries = try collectEntries(at: restored)
        
        let originalPaths = Set(originalEntries.keys)
        let restoredPaths = Set(restoredEntries.keys)
        
        guard originalPaths == restoredPaths else {
            let missing = originalPaths.subtracting(restoredPaths).sorted()
            let extra = restoredPaths.subtracting(originalPaths).sorted()
            
            throw IDEAdhocSigningError.validationFailed(
                "Signature directory contents differ after restoration. " +
                "Missing: \(missing.joined(separator: ", ")); " +
                "Extra: \(extra.joined(separator: ", "))"
            )
        }
        
        for relativePath in originalPaths.sorted() {
            try checkCancellation()
            
            guard let originalEntry = originalEntries[relativePath],
                  let restoredEntry = restoredEntries[relativePath] else {
                throw IDEAdhocSigningError.validationFailed(
                    "Unable to verify signature entry: \(relativePath)"
                )
            }
            
            guard originalEntry.kind == restoredEntry.kind else {
                throw IDEAdhocSigningError.validationFailed(
                    "Signature entry type changed: \(relativePath)"
                )
            }
            
            switch originalEntry.kind {
            case .directory:
                break
                
            case .regularFile:
                let originalData = try Data(
                    contentsOf: originalEntry.url
                )
                
                let restoredData = try Data(
                    contentsOf: restoredEntry.url
                )
                
                guard originalData == restoredData else {
                    throw IDEAdhocSigningError.validationFailed(
                        "Signature file contents changed: \(relativePath)"
                    )
                }
                
            case .symbolicLink:
                let originalDestination =
                try fileManager.destinationOfSymbolicLink(
                    atPath: originalEntry.url.path
                )
                
                let restoredDestination =
                try fileManager.destinationOfSymbolicLink(
                    atPath: restoredEntry.url.path
                )
                
                guard originalDestination == restoredDestination else {
                    throw IDEAdhocSigningError.validationFailed(
                        "Symbolic link destination changed: \(relativePath)"
                    )
                }
            }
        }
    }

    private func cleanupBackups(
        _ backups: [SigningBackup]
    ) {
        for backup in backups {
            do {
                if fileManager.fileExists(
                    atPath: backup.backupRootURL.path
                ) {
                    try fileManager.removeItem(
                        at: backup.backupRootURL
                    )
                }
            } catch {
                // Preserve signing result.
                // A leftover backup is safer than failing after signing succeeds.
                print(
                    "[Adhoc] Unable to remove backup: " +
                    "\(backup.backupRootURL.lastPathComponent): " +
                    error.localizedDescription
                )
            }
        }
    }
    // MARK: Helpers
    
    private func checkCancellation() throws {
        if Task.isCancelled {
            throw IDEAdhocSigningError.cancelled
        }
    }
    
    private static func isValidBundleIdentifier(
        _ value: String
    ) -> Bool {
        
        guard !value.isEmpty,
              value.count <= 255,
              !value.hasPrefix("."),
              !value.hasSuffix(".") else {
            return false
        }
        
        let components = value.split(
            separator: ".",
            omittingEmptySubsequences: false
        )
        
        guard components.count >= 2 else {
            return false
        }
        
        return components.allSatisfy { component in
            guard let first = component.first,
                  first.isLetter || first == "_" else {
                return false
            }
            
            return component.allSatisfy {
                $0.isLetter || $0.isNumber || $0 == "_" || $0 == "-"
            }
        }
    }
}

enum SigningBackend {
    
    private static let signatureCommand: UInt32 = 0x1D
    private static let superBlobMagic: UInt32 = 0xFADE0CC0
    private static let codeDirectoryMagic: UInt32 = 0xFADE0C02
    private static let xmlEntitlementsMagic: UInt32 = 0xFADE7171
    private static let derEntitlementsMagic: UInt32 = 0xFADE7172
    
    static var isAvailable: Bool {
        true
    }
    
    // MARK: - Signing
    
    static func sign(
        _ target: IDEAdhocSigningEngine.ValidatedTarget
    ) throws -> IDEAdhocSigningTargetResult {
        
        do {
            return try performSigning(target)
        } catch let error as IDEAdhocSigningError {
            throw error
        } catch {
            throw IDEAdhocSigningError.signingFailed(
                error.localizedDescription
            )
        }
    }
    
    private static func performSigning(
        _ target: IDEAdhocSigningEngine.ValidatedTarget
    ) throws -> IDEAdhocSigningTargetResult {
        
        let bundleURL = target.target.bundleURL.standardizedFileURL
        
        guard !target.parsedMachO.hasCodeSignature else {
            throw IDEAdhocSigningError.existingSignature(
                target.executableURL
            )
        }
        
        // 1. Build CodeResources.
        
        let resources = try IDEAdhocCodeResourcesBuilder.build(
            bundleURL: bundleURL
        )
        
        // 2. Build DER Entitlements.
        
        let derResult = try IDEAdhocDEREntitlementsBuilder.build(
            from: target.entitlementsData
        )
        
        // 3. Build XML Entitlements Blob.
        
        let xmlBlob = try makeBlob(
            magic: xmlEntitlementsMagic,
            payload: target.entitlementsData
        )
        
        let xmlHash = sha256(xmlBlob)
        
        // 4. Calculate CodeDirectory special slot hashes.
        
        let specialHashes: [Int: Data] = [
            -1: sha256(target.infoPlistData),
             -3: resources.sha256,
             -5: xmlHash,
             -7: derResult.sha256
        ]
        
        // 5. Determine the final signature offset.
        
        let initialPrepared = try IDEAdhocMachOWriter.prepare(
            original: target.executableData,
            parsed: target.parsedMachO,
            signatureSize: 16
        )
        
        guard let codeLimit = Int(
            exactly: initialPrepared.signatureOffset
        ), codeLimit > 0,
              codeLimit <= initialPrepared.data.count else {
            throw IDEAdhocSigningError.signingFailed(
                "Invalid Mach-O signature offset."
            )
        }
        
        let binaryKind: IDEAdhocCodeDirectoryConfiguration.BinaryKind
        
        switch target.target.kind {
        case .application:
            binaryKind = .mainApplication
            
        case .extensionBundle:
            binaryKind = .extensionBundle
        }
        
        let configuration = IDEAdhocCodeDirectoryConfiguration(
            identifier: target.bundleIdentifier,
            binaryKind: binaryKind,
            executableSegmentBase:
                target.parsedMachO.executableSegmentBase,
            executableSegmentSize:
                target.parsedMachO.executableSegmentLimit,
            specialHashes: specialHashes
        )
        
        // 6. Build preliminary CodeDirectory and SuperBlob.
        
        let preliminaryCodeDirectory =
        try IDEAdhocCodeDirectoryBuilder.build(
            configuration: configuration,
            executableData: initialPrepared.data,
            codeLimit: codeLimit
        )
        
        let preliminarySuperBlob =
        try IDEAdhocSuperBlobBuilder.build(
            codeDirectory: preliminaryCodeDirectory,
            xmlEntitlements: target.entitlementsData,
            derEntitlements: derResult.serializedDER
        )
        
        // 7. Prepare Mach-O using the exact SuperBlob size.
        
        let prepared = try IDEAdhocMachOWriter.prepare(
            original: target.executableData,
            parsed: target.parsedMachO,
            signatureSize: preliminarySuperBlob.count
        )
        
        guard prepared.signatureOffset == initialPrepared.signatureOffset,
              prepared.reservedSignatureSize
                == UInt32(preliminarySuperBlob.count) else {
            throw IDEAdhocSigningError.signingFailed(
                "Mach-O signature reservation changed unexpectedly."
            )
        }
        
        // 8. Rebuild CodeDirectory using the final prepared Mach-O.
        
        let finalCodeLimit = Int(prepared.signatureOffset)
        
        let codeDirectory =
        try IDEAdhocCodeDirectoryBuilder.build(
            configuration: configuration,
            executableData: prepared.data,
            codeLimit: finalCodeLimit
        )
        
        let superBlob = try IDEAdhocSuperBlobBuilder.build(
            codeDirectory: codeDirectory,
            xmlEntitlements: target.entitlementsData,
            derEntitlements: derResult.serializedDER
        )
        
        guard superBlob.count == Int(prepared.reservedSignatureSize) else {
            throw IDEAdhocSigningError.signingFailed(
                "Final SuperBlob size does not match reserved space."
            )
        }
        
        // 9. Install signature into the prepared Mach-O.
        
        let signedExecutable = try IDEAdhocMachOWriter.install(
            signature: superBlob,
            into: prepared
        )
        
        // 10. Verify the generated signature before writing.
        // The returned value is the final 20-byte CodeDirectory cdhash.
        
        let codeDirectoryHash = try verifySignature(
            executable: signedExecutable,
            expectedInfoPlistHash: specialHashes[-1],
            expectedCodeResourcesHash: specialHashes[-3],
            expectedXMLHash: specialHashes[-5],
            expectedDERHash: specialHashes[-7]
        )
        
        guard codeDirectoryHash.count == 20 else {
            throw IDEAdhocSigningError.validationFailed(
                "Invalid CodeDirectory hash length."
            )
        }
        
        // 11. Write CodeResources and executable.
        
        try IDEAdhocCodeResourcesBuilder.write(
            resources,
            to: bundleURL
        )
        
        let attributes = try FileManager.default.attributesOfItem(
            atPath: target.executableURL.path
        )
        
        try signedExecutable.write(
            to: target.executableURL,
            options: .atomic
        )
        
        if let permissions = attributes[.posixPermissions] {
            try FileManager.default.setAttributes(
                [.posixPermissions: permissions],
                ofItemAtPath: target.executableURL.path
            )
        }
        
        // 12. Verify the actual files on disk.
        
        let writtenExecutable = try Data(
            contentsOf: target.executableURL
        )
        
        let writtenResources = try Data(
            contentsOf: bundleURL
                .appendingPathComponent("_CodeSignature")
                .appendingPathComponent("CodeResources")
        )
        
        guard writtenExecutable == signedExecutable,
              sha256(writtenResources) == resources.sha256 else {
            throw IDEAdhocSigningError.validationFailed(
                "Written signature files failed integrity verification."
            )
        }
        
        return IDEAdhocSigningTargetResult(
            bundleURL: bundleURL,
            bundleIdentifier: target.bundleIdentifier,
            executableURL: target.executableURL,
            executableSHA256: sha256(writtenExecutable),
            codeResourcesSHA256: sha256(writtenResources),
            codeDirectoryHash: codeDirectoryHash
        )
    }
    
    // MARK: - Result Validation
    
    static func validate(
        _ result: IDEAdhocSigningTargetResult
    ) throws {
        
        do {
            let executable = try Data(
                contentsOf: result.executableURL
            )
            
            let resourcesURL = result.bundleURL
                .appendingPathComponent("_CodeSignature")
                .appendingPathComponent("CodeResources")
            
            let resources = try Data(
                contentsOf: resourcesURL
            )
            
            let infoPlistURL = result.bundleURL
                .appendingPathComponent("Info.plist")
            
            let infoPlist = try Data(
                contentsOf: infoPlistURL
            )
            
            guard sha256(executable) == result.executableSHA256 else {
                throw IDEAdhocSigningError.validationFailed(
                    "Executable SHA-256 mismatch."
                )
            }
            
            guard sha256(resources) == result.codeResourcesSHA256 else {
                throw IDEAdhocSigningError.validationFailed(
                    "CodeResources SHA-256 mismatch."
                )
            }
            
            guard result.codeDirectoryHash.count == 20 else {
                throw IDEAdhocSigningError.validationFailed(
                    "Invalid CodeDirectory hash length."
                )
            }
            
            let actualCodeDirectoryHash = try verifySignature(
                executable: executable,
                expectedInfoPlistHash: sha256(infoPlist),
                expectedCodeResourcesHash: sha256(resources),
                expectedXMLHash: nil,
                expectedDERHash: nil
            )
            
            guard actualCodeDirectoryHash == result.codeDirectoryHash else {
                throw IDEAdhocSigningError.validationFailed(
                    "CodeDirectory hash mismatch."
                )
            }
            
        } catch let error as IDEAdhocSigningError {
            throw error
        } catch {
            throw IDEAdhocSigningError.validationFailed(
                error.localizedDescription
            )
        }
    }
    
    // MARK: - Signature Verification
    
    /// Verifies the Mach-O signature and returns the 20-byte cdhash.
    ///
    /// cdhash = first 20 bytes of SHA-256(CodeDirectory blob).
    
    private static func verifySignature(
        executable: Data,
        expectedInfoPlistHash: Data?,
        expectedCodeResourcesHash: Data?,
        expectedXMLHash: Data?,
        expectedDERHash: Data?
    ) throws -> Data {
        
        guard executable.count >= 32,
              readLE32(executable, 0) == 0xFEEDFACF else {
            throw IDEAdhocSigningError.validationFailed(
                "Unsupported signed Mach-O header."
            )
        }
        
        let commandCount = Int(readLE32(executable, 16))
        var offset = 32
        
        var signatureOffset: Int?
        var signatureSize: Int?
        
        var textVMAddress: UInt64?
        var textVMSize: UInt64?
        
        var linkeditFileOffset: UInt64?
        var linkeditFileSize: UInt64?
        
        for _ in 0..<commandCount {
            
            guard offset >= 0,
                  offset <= executable.count - 8 else {
                throw IDEAdhocSigningError.validationFailed(
                    "Invalid Mach-O load command."
                )
            }
            
            let command = readLE32(executable, offset)
            let commandSize = Int(readLE32(executable, offset + 4))
            
            guard commandSize >= 8,
                  commandSize <= executable.count - offset else {
                throw IDEAdhocSigningError.validationFailed(
                    "Invalid Mach-O command size."
                )
            }
            
            if command == 0x19 {
                
                guard commandSize >= 72 else {
                    throw IDEAdhocSigningError.validationFailed(
                        "Invalid LC_SEGMENT_64."
                    )
                }
                
                let nameData = executable.subdata(
                    in: (offset + 8)..<(offset + 24)
                )
                
                let segmentName = String(
                    decoding: nameData.prefix { $0 != 0 },
                    as: UTF8.self
                )
                
                if segmentName == "__TEXT" {
                    
                    guard textVMAddress == nil else {
                        throw IDEAdhocSigningError.validationFailed(
                            "Duplicate __TEXT segment."
                        )
                    }
                    
                    textVMAddress = readLE64(
                        executable,
                        offset + 24
                    )
                    
                    textVMSize = readLE64(
                        executable,
                        offset + 32
                    )
                }
                
                if segmentName == "__LINKEDIT" {
                    
                    guard linkeditFileOffset == nil else {
                        throw IDEAdhocSigningError.validationFailed(
                            "Duplicate __LINKEDIT segment."
                        )
                    }
                    
                    linkeditFileOffset = readLE64(
                        executable,
                        offset + 40
                    )
                    
                    linkeditFileSize = readLE64(
                        executable,
                        offset + 48
                    )
                }
            }
            
            if command == signatureCommand {
                
                guard signatureOffset == nil,
                      signatureSize == nil,
                      commandSize == 16 else {
                    throw IDEAdhocSigningError.validationFailed(
                        "Invalid or duplicate LC_CODE_SIGNATURE."
                    )
                }
                
                signatureOffset = Int(
                    readLE32(executable, offset + 8)
                )
                
                signatureSize = Int(
                    readLE32(executable, offset + 12)
                )
            }
            
            offset += commandSize
        }
        
        // MARK: __LINKEDIT Range
        
        guard let linkeditStart = linkeditFileOffset,
              let linkeditSize = linkeditFileSize,
              linkeditStart <= UInt64.max - linkeditSize,
              let startValue = signatureOffset,
              let sizeValue = signatureSize,
              startValue >= 0,
              sizeValue >= 0 else {
            throw IDEAdhocSigningError.validationFailed(
                "Invalid __LINKEDIT signature range."
            )
        }
        
        let signatureEnd = UInt64(startValue) + UInt64(sizeValue)
        let linkeditEnd = linkeditStart + linkeditSize
        
        guard UInt64(startValue) >= linkeditStart,
              signatureEnd <= linkeditEnd else {
            throw IDEAdhocSigningError.validationFailed(
                "Code signature is outside __LINKEDIT."
            )
        }
        
        // MARK: Signature Range
        
        guard let start = signatureOffset,
              let size = signatureSize,
              size >= 12,
              start >= 0,
              start <= executable.count,
              size <= executable.count - start else {
            throw IDEAdhocSigningError.validationFailed(
                "LC_CODE_SIGNATURE was not found or is out of bounds."
            )
        }
        
        let superBlob = executable.subdata(
            in: start..<(start + size)
        )
        
        guard readBE32(superBlob, 0) == superBlobMagic,
              Int(readBE32(superBlob, 4)) == size else {
            throw IDEAdhocSigningError.validationFailed(
                "Invalid SuperBlob header."
            )
        }
        
        let count = Int(readBE32(superBlob, 8))
        
        guard count > 0,
              count <= (size - 12) / 8 else {
            throw IDEAdhocSigningError.validationFailed(
                "Invalid SuperBlob index table."
            )
        }
        
        // MARK: SuperBlob Entries
        
        var blobs: [UInt32: Data] = [:]
        
        for index in 0..<count {
            
            let entryOffset = 12 + index * 8
            let slot = readBE32(superBlob, entryOffset)
            let blobOffset = Int(
                readBE32(superBlob, entryOffset + 4)
            )
            
            guard blobOffset >= 12 + count * 8,
                  blobOffset <= size - 8 else {
                throw IDEAdhocSigningError.validationFailed(
                    "Invalid SuperBlob entry offset."
                )
            }
            
            let blobLength = Int(
                readBE32(superBlob, blobOffset + 4)
            )
            
            guard blobLength >= 8,
                  blobLength <= size - blobOffset else {
                throw IDEAdhocSigningError.validationFailed(
                    "Invalid signature blob length."
                )
            }
            
            let blob = superBlob.subdata(
                in: blobOffset..<(blobOffset + blobLength)
            )
            
            guard blobs[slot] == nil else {
                throw IDEAdhocSigningError.validationFailed(
                    "Duplicate SuperBlob slot."
                )
            }
            
            blobs[slot] = blob
        }
        
        // MARK: CodeDirectory
        
        guard let codeDirectory = blobs[0],
              codeDirectory.count >= 96,
              readBE32(codeDirectory, 0) == codeDirectoryMagic,
              Int(readBE32(codeDirectory, 4)) == codeDirectory.count else {
            throw IDEAdhocSigningError.validationFailed(
                "Invalid CodeDirectory."
            )
        }
        
        guard readBE32(codeDirectory, 8) == 0x00020500,
              readBE32(codeDirectory, 12) == 0x00000002 else {
            throw IDEAdhocSigningError.validationFailed(
                "Invalid CodeDirectory version or flags."
            )
        }
        
        guard let expectedTextVMAddress = textVMAddress,
              let expectedTextVMSize = textVMSize,
              expectedTextVMSize > 0 else {
            throw IDEAdhocSigningError.validationFailed(
                "Missing or invalid __TEXT segment."
            )
        }
        
        guard readBE64(codeDirectory, 64) == expectedTextVMAddress,
              readBE64(codeDirectory, 72) == expectedTextVMSize,
              readBE64(codeDirectory, 80) == 0x00000001 else {
            throw IDEAdhocSigningError.validationFailed(
                "CodeDirectory executable segment information mismatch."
            )
        }
        
        let hashOffset = Int(readBE32(codeDirectory, 16))
        let specialCount = Int(readBE32(codeDirectory, 24))
        let codeCount = Int(readBE32(codeDirectory, 28))
        let hashSize = Int(codeDirectory[36])
        let hashType = codeDirectory[37]
        
        let codeLimit32 = readBE32(codeDirectory, 32)
        let codeLimit64 = readBE64(codeDirectory, 56)
        
        let codeLimit = codeLimit32 == 0
        ? Int(exactly: codeLimit64) ?? -1
        : Int(codeLimit32)
        
        guard hashSize == 32,
              hashType == 2,
              specialCount >= 7,
              codeLimit > 0,
              codeLimit == start,
              specialCount <= hashOffset / hashSize,
              hashOffset <= codeDirectory.count,
              codeCount <= (codeDirectory.count - hashOffset) / hashSize else {
            throw IDEAdhocSigningError.validationFailed(
                "Invalid CodeDirectory layout."
            )
        }
        
        // MARK: Code Page Hashes
        
        let pageSizeExponent = Int(codeDirectory[39])
        
        guard pageSizeExponent == 12 else {
            throw IDEAdhocSigningError.validationFailed(
                "Unsupported CodeDirectory page size."
            )
        }
        
        let pageSize = 1 << pageSizeExponent
        
        let expectedCodeCount =
        codeLimit / pageSize
        + (codeLimit % pageSize == 0 ? 0 : 1)
        
        guard codeCount == expectedCodeCount else {
            throw IDEAdhocSigningError.validationFailed(
                "CodeDirectory code slot count mismatch."
            )
        }
        
        for slot in 0..<codeCount {
            
            let pageStart = slot * pageSize
            let pageEnd = min(pageStart + pageSize, codeLimit)
            
            let page = executable.subdata(
                in: pageStart..<pageEnd
            )
            
            let expected = sha256(page)
            
            let hashStart = hashOffset + slot * hashSize
            
            let actual = codeDirectory.subdata(
                in: hashStart..<(hashStart + hashSize)
            )
            
            guard actual == expected else {
                throw IDEAdhocSigningError.validationFailed(
                    "CodeDirectory page hash mismatch at slot \(slot)."
                )
            }
        }
        
        // MARK: Special Slot Hashes
        
        let specialChecks: [(Int, Data?)] = [
            (-1, expectedInfoPlistHash),
            (-3, expectedCodeResourcesHash),
            (-5, expectedXMLHash),
            (-7, expectedDERHash)
        ]
        
        for (slot, expectedHash) in specialChecks {
            
            guard let expectedHash else {
                continue
            }
            
            let index = hashOffset + slot * hashSize
            
            guard index >= 0,
                  index <= codeDirectory.count - hashSize else {
                throw IDEAdhocSigningError.validationFailed(
                    "Invalid special hash slot \(slot)."
                )
            }
            
            let actual = codeDirectory.subdata(
                in: index..<(index + hashSize)
            )
            
            guard actual == expectedHash else {
                throw IDEAdhocSigningError.validationFailed(
                    "Special hash mismatch at slot \(slot)."
                )
            }
        }
        
        // MARK: Entitlements Blobs
        
        guard let xmlBlob = blobs[5],
              let derBlob = blobs[7] else {
            throw IDEAdhocSigningError.validationFailed(
                "Entitlements blobs are missing."
            )
        }
        
        guard xmlBlob.count >= 8,
              derBlob.count >= 8,
              readBE32(xmlBlob, 0) == xmlEntitlementsMagic,
              readBE32(derBlob, 0) == derEntitlementsMagic,
              Int(readBE32(xmlBlob, 4)) == xmlBlob.count,
              Int(readBE32(derBlob, 4)) == derBlob.count else {
            throw IDEAdhocSigningError.validationFailed(
                "Invalid Entitlements blob structure."
            )
        }
        
        let xmlHashOffset = hashOffset - 5 * hashSize
        let derHashOffset = hashOffset - 7 * hashSize
        
        guard xmlHashOffset >= 0,
              derHashOffset >= 0,
              xmlHashOffset <= codeDirectory.count - hashSize,
              derHashOffset <= codeDirectory.count - hashSize else {
            throw IDEAdhocSigningError.validationFailed(
                "Entitlements special slots are out of bounds."
            )
        }
        
        let actualXMLHash = codeDirectory.subdata(
            in: xmlHashOffset..<(xmlHashOffset + hashSize)
        )
        
        let actualDERHash = codeDirectory.subdata(
            in: derHashOffset..<(derHashOffset + hashSize)
        )
        
        guard actualXMLHash == sha256(xmlBlob),
              actualDERHash == sha256(derBlob) else {
            throw IDEAdhocSigningError.validationFailed(
                "Entitlements special slot hash mismatch."
            )
        }
        
        // MARK: CodeDirectory cdhash
        
        let fullCodeDirectoryHash = sha256(codeDirectory)
        
        guard fullCodeDirectoryHash.count == 32 else {
            throw IDEAdhocSigningError.validationFailed(
                "Invalid CodeDirectory SHA-256 hash."
            )
        }
        
        return Data(fullCodeDirectoryHash.prefix(20))
    }
    
    // MARK: - Blob Helpers
    
    private static func makeBlob(
        magic: UInt32,
        payload: Data
    ) throws -> Data {
        
        let (length, overflow) =
        payload.count.addingReportingOverflow(8)
        
        guard !overflow,
              length <= Int(UInt32.max) else {
            throw IDEAdhocSigningError.signingFailed(
                "Entitlements blob is too large."
            )
        }
        
        var output = Data()
        output.reserveCapacity(length)
        
        appendBE32(magic, to: &output)
        appendBE32(UInt32(length), to: &output)
        output.append(payload)
        
        return output
    }
    
    private static func sha256(_ data: Data) -> Data {
        Data(SHA256.hash(data: data))
    }
    
    private static func appendBE32(
        _ value: UInt32,
        to data: inout Data
    ) {
        data.append(UInt8((value >> 24) & 0xFF))
        data.append(UInt8((value >> 16) & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8(value & 0xFF))
    }
    
    // MARK: - Integer Readers
    
    private static func readLE32(
        _ data: Data,
        _ offset: Int
    ) -> UInt32 {
        guard offset >= 0,
              offset <= data.count - 4 else {
            return 0
        }
        
        return UInt32(data[offset])
        | (UInt32(data[offset + 1]) << 8)
        | (UInt32(data[offset + 2]) << 16)
        | (UInt32(data[offset + 3]) << 24)
    }
    
    private static func readLE64(
        _ data: Data,
        _ offset: Int
    ) -> UInt64 {
        guard offset >= 0,
              offset <= data.count - 8 else {
            return 0
        }
        
        var value: UInt64 = 0
        
        for index in 0..<8 {
            value |= UInt64(data[offset + index])
            << UInt64(index * 8)
        }
        
        return value
    }
    
    private static func readBE32(
        _ data: Data,
        _ offset: Int
    ) -> UInt32 {
        guard offset >= 0,
              offset <= data.count - 4 else {
            return 0
        }
        
        return (UInt32(data[offset]) << 24)
        | (UInt32(data[offset + 1]) << 16)
        | (UInt32(data[offset + 2]) << 8)
        | UInt32(data[offset + 3])
    }
    
    private static func readBE64(
        _ data: Data,
        _ offset: Int
    ) -> UInt64 {
        guard offset >= 0,
              offset <= data.count - 8 else {
            return 0
        }
        
        var value: UInt64 = 0
        
        for index in 0..<8 {
            value = (value << 8) | UInt64(data[offset + index])
        }
        
        return value
    }
}
