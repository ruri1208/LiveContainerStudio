import SwiftUI
import CryptoKit
import Foundation
import CoreFoundation
import Darwin

enum IDEAdhocMachOError: Error, LocalizedError {
    case truncated
    case unsupportedMagic
    case unsupportedFileType(UInt32)
    case unsupportedCPU(UInt32)
    case unsupportedByteOrder
    case invalidHeader
    case invalidLoadCommand
    case duplicateSegment(String)
    case missingTextSegment
    case missingLinkeditSegment
    case existingCodeSignature
    case insufficientHeaderSpace(required: Int, available: Int)
    case invalidSegmentRange
    case unsupportedArchitecture
    
    var errorDescription: String? {
        switch self {
        case .truncated:
            return "Mach-O data is truncated."
        case .unsupportedMagic:
            return "Unsupported Mach-O magic."
        case .unsupportedFileType(let type):
            return "Unsupported Mach-O file type: \(type)."
        case .unsupportedCPU(let cpu):
            return "Unsupported Mach-O CPU type: \(cpu)."
        case .unsupportedByteOrder:
            return "Unsupported Mach-O byte order."
        case .invalidHeader:
            return "Invalid Mach-O header."
        case .invalidLoadCommand:
            return "Invalid Mach-O load command."
        case .duplicateSegment(let name):
            return "Duplicate Mach-O segment: \(name)."
        case .missingTextSegment:
            return "Mach-O __TEXT segment was not found."
        case .missingLinkeditSegment:
            return "Mach-O __LINKEDIT segment was not found."
        case .existingCodeSignature:
            return "Mach-O already contains LC_CODE_SIGNATURE."
        case .insufficientHeaderSpace(let required, let available):
            return "Insufficient Mach-O header space. Required: \(required), available: \(available)."
        case .invalidSegmentRange:
            return "Invalid Mach-O segment range."
        case .unsupportedArchitecture:
            return "Only 64-bit ARM64 MH_EXECUTE is supported by this parser."
        }
    }
}

struct IDEAdhocMachOParser {
    
    static let magic64: UInt32 = 0xFEEDFACF
    static let cpuTypeARM64: UInt32 = 0x0100000C
    static let fileTypeExecute: UInt32 = 0x2
    
    static let loadCommandSegment64: UInt32 = 0x19
    static let loadCommandCodeSignature: UInt32 = 0x1D
    
    static let headerSize = 32
    static let segment64CommandSize = 72
    static let codeSignatureCommandSize = 16
    
    struct Segment {
        let name: String
        let vmAddress: UInt64
        let vmSize: UInt64
        let fileOffset: UInt64
        let fileSize: UInt64
        let maximumProtection: UInt32
        let initialProtection: UInt32
        let sectionCount: UInt32
        let flags: UInt32
    }
    
    struct ParsedMachO {
        let cpuType: UInt32
        let cpuSubtype: UInt32
        let fileType: UInt32
        let flags: UInt32
        
        let commandCount: UInt32
        let commandBytes: UInt32
        
        let headerEnd: Int
        let firstSectionOffset: UInt64?
        
        let text: Segment
        let linkedit: Segment
        
        let executableSegmentBase: UInt64
        let executableSegmentLimit: UInt64
        
        let availableHeaderSpace: Int
        
        let hasCodeSignature: Bool
    }
    
    static func parse(
        _ data: Data,
        requiredAdditionalLoadCommandBytes: Int = codeSignatureCommandSize
    ) throws -> ParsedMachO {
        
        guard data.count >= headerSize else {
            throw IDEAdhocMachOError.truncated
        }
        
        let magic = try readUInt32LE(data, 0)
        
        guard magic == magic64 else {
            throw IDEAdhocMachOError.unsupportedMagic
        }
        
        let cpuType = try readUInt32LE(data, 4)
        let cpuSubtype = try readUInt32LE(data, 8)
        let fileType = try readUInt32LE(data, 12)
        let commandCount = try readUInt32LE(data, 16)
        let commandBytes = try readUInt32LE(data, 20)
        let flags = try readUInt32LE(data, 24)
        
        guard cpuType == cpuTypeARM64 else {
            throw IDEAdhocMachOError.unsupportedCPU(cpuType)
        }
        
        guard fileType == fileTypeExecute else {
            throw IDEAdhocMachOError.unsupportedFileType(fileType)
        }
        
        let headerEnd64 =
        UInt64(headerSize) + UInt64(commandBytes)
        
        guard headerEnd64 <= UInt64(data.count),
              headerEnd64 <= UInt64(Int.max) else {
            throw IDEAdhocMachOError.invalidHeader
        }
        
        let headerEnd = Int(headerEnd64)
        
        var cursor = headerSize
        
        var textSegment: Segment?
        var linkeditSegment: Segment?
        
        var firstSectionOffset: UInt64?
        var hasCodeSignature = false
        
        for _ in 0..<commandCount {
            
            guard cursor + 8 <= headerEnd else {
                throw IDEAdhocMachOError.invalidLoadCommand
            }
            
            let command = try readUInt32LE(data, cursor)
            let commandSize = try readUInt32LE(data, cursor + 4)
            
            guard commandSize >= 8,
                  UInt64(cursor) + UInt64(commandSize) <= UInt64(headerEnd) else {
                throw IDEAdhocMachOError.invalidLoadCommand
            }
            
            let commandEnd = cursor + Int(commandSize)
            
            if command == loadCommandSegment64 {
                
                guard commandSize >= segment64CommandSize else {
                    throw IDEAdhocMachOError.invalidLoadCommand
                }
                
                let segment = try parseSegment64(
                    data,
                    offset: cursor
                )
                
                if segment.sectionCount > 0 {
                    
                    let sectionStart =
                    cursor + segment64CommandSize
                    
                    let sectionSize: UInt64 = 80
                    let sectionEnd =
                    UInt64(sectionStart)
                    + UInt64(segment.sectionCount) * sectionSize
                    
                    guard sectionEnd <= UInt64(commandEnd) else {
                        throw IDEAdhocMachOError.invalidLoadCommand
                    }
                    
                    for index in 0..<Int(segment.sectionCount) {
                        
                        let sectionOffset =
                        sectionStart + index * Int(sectionSize)
                        
                        let fileOffset = UInt64(
                            try readUInt32LE(data, sectionOffset + 48)
                        )
                        
                        if fileOffset > 0 {
                            firstSectionOffset = min(
                                firstSectionOffset ?? fileOffset,
                                fileOffset
                            )
                        }
                    }
                }
                
                if segment.name == "__TEXT" {
                    guard textSegment == nil else {
                        throw IDEAdhocMachOError.duplicateSegment("__TEXT")
                    }
                    textSegment = segment
                }
                
                if segment.name == "__LINKEDIT" {
                    guard linkeditSegment == nil else {
                        throw IDEAdhocMachOError.duplicateSegment("__LINKEDIT")
                    }
                    linkeditSegment = segment
                }
            }
            
            if command == loadCommandCodeSignature {
                guard commandSize >= codeSignatureCommandSize else {
                    throw IDEAdhocMachOError.invalidLoadCommand
                }
                hasCodeSignature = true
            }
            
            cursor = commandEnd
        }
        
        guard cursor == headerEnd else {
            throw IDEAdhocMachOError.invalidLoadCommand
        }
        
        guard !hasCodeSignature else {
            throw IDEAdhocMachOError.existingCodeSignature
        }
        
        guard let text = textSegment else {
            throw IDEAdhocMachOError.missingTextSegment
        }
        
        guard let linkedit = linkeditSegment else {
            throw IDEAdhocMachOError.missingLinkeditSegment
        }
        
        guard text.fileOffset == 0,
              text.fileSize >= UInt64(headerEnd),
              text.vmSize > 0,
              text.fileSize > 0,
              linkedit.fileSize > 0,
              linkedit.fileOffset <= UInt64(data.count),
              linkedit.fileSize <= UInt64(data.count) - linkedit.fileOffset,
              text.vmAddress <= UInt64.max - text.vmSize else {
            throw IDEAdhocMachOError.invalidSegmentRange
        }
        
        let availableHeaderSpace: Int
        
        if let firstSectionOffset,
           firstSectionOffset >= UInt64(headerEnd) {
            availableHeaderSpace = Int(
                min(
                    firstSectionOffset - UInt64(headerEnd),
                    UInt64(Int.max)
                )
            )
        } else {
            availableHeaderSpace = 0
        }
        
        if requiredAdditionalLoadCommandBytes > availableHeaderSpace {
            throw IDEAdhocMachOError.insufficientHeaderSpace(
                required: requiredAdditionalLoadCommandBytes,
                available: availableHeaderSpace
            )
        }
        
        let executableBase = text.vmAddress
        let executableLimit = text.vmSize
        
        return ParsedMachO(
            cpuType: cpuType,
            cpuSubtype: cpuSubtype,
            fileType: fileType,
            flags: flags,
            commandCount: commandCount,
            commandBytes: commandBytes,
            headerEnd: headerEnd,
            firstSectionOffset: firstSectionOffset,
            text: text,
            linkedit: linkedit,
            executableSegmentBase: executableBase,
            executableSegmentLimit: executableLimit,
            availableHeaderSpace: availableHeaderSpace,
            hasCodeSignature: hasCodeSignature
        )
    }
    
    private static func parseSegment64(
        _ data: Data,
        offset: Int
    ) throws -> Segment {
        
        let nameData = data.subdata(
            in: (offset + 8)..<(offset + 24)
        )
        
        let name = String(
            decoding: nameData.prefix {
                $0 != 0
            },
            as: UTF8.self
        )
        
        let vmAddress = try readUInt64LE(data, offset + 24)
        let vmSize = try readUInt64LE(data, offset + 32)
        let fileOffset = try readUInt64LE(data, offset + 40)
        let fileSize = try readUInt64LE(data, offset + 48)
        
        let maximumProtection = try readUInt32LE(data, offset + 56)
        let initialProtection = try readUInt32LE(data, offset + 60)
        let sectionCount = try readUInt32LE(data, offset + 64)
        let flags = try readUInt32LE(data, offset + 68)
        
        guard fileOffset <= UInt64(data.count),
              fileSize <= UInt64(data.count) - fileOffset else {
            throw IDEAdhocMachOError.invalidSegmentRange
        }
        
        return Segment(
            name: name,
            vmAddress: vmAddress,
            vmSize: vmSize,
            fileOffset: fileOffset,
            fileSize: fileSize,
            maximumProtection: maximumProtection,
            initialProtection: initialProtection,
            sectionCount: sectionCount,
            flags: flags
        )
    }
    
    private static func readUInt32LE(
        _ data: Data,
        _ offset: Int
    ) throws -> UInt32 {
        
        guard offset >= 0,
              offset <= data.count - 4 else {
            throw IDEAdhocMachOError.truncated
        }
        
        return UInt32(data[offset])
        | (UInt32(data[offset + 1]) << 8)
        | (UInt32(data[offset + 2]) << 16)
        | (UInt32(data[offset + 3]) << 24)
    }
    
    private static func readUInt64LE(
        _ data: Data,
        _ offset: Int
    ) throws -> UInt64 {
        
        guard offset >= 0,
              offset <= data.count - 8 else {
            throw IDEAdhocMachOError.truncated
        }
        
        var result: UInt64 = 0
        
        for index in 0..<8 {
            result |= UInt64(data[offset + index])
            << UInt64(index * 8)
        }
        
        return result
    }
}

enum IDEAdhocMachOWriterError: Error, LocalizedError {
    case invalidSignatureSize
    case insufficientHeaderSpace
    case linkeditNotAtEnd
    case invalidLinkedit
    case invalidCommandTable
    case alreadySigned
    case invalidPreparedData
    case signatureSizeMismatch
    case integerOverflow
    
    var errorDescription: String? {
        switch self {
        case .invalidSignatureSize:
            return "Invalid code signature size."
        case .insufficientHeaderSpace:
            return "Insufficient Mach-O header padding for LC_CODE_SIGNATURE."
        case .linkeditNotAtEnd:
            return "__LINKEDIT must be the final file-backed segment."
        case .invalidLinkedit:
            return "Invalid __LINKEDIT segment."
        case .invalidCommandTable:
            return "Invalid Mach-O load command table."
        case .alreadySigned:
            return "Mach-O already contains a code signature command."
        case .invalidPreparedData:
            return "Invalid prepared Mach-O data."
        case .signatureSizeMismatch:
            return "Code signature size does not match the reserved space."
        case .integerOverflow:
            return "Mach-O file size exceeds supported limits."
        }
    }
}

struct IDEAdhocMachOWriter {
    
    static let signatureCommand: UInt32 = 0x1D
    static let signatureCommandSize = 16
    
    static let signatureAlignment: UInt64 = 16
    static let virtualPageAlignment: UInt64 = 0x4000
    
    struct PreparedMachO {
        let data: Data
        let signatureOffset: UInt32
        let reservedSignatureSize: UInt32
        let commandOffset: Int
        let linkeditCommandOffset: Int
    }
    
    // MARK: - Prepare
    
    static func prepare(
        original: Data,
        parsed: IDEAdhocMachOParser.ParsedMachO,
        signatureSize: Int
    ) throws -> PreparedMachO {
        
        guard signatureSize > 0,
              signatureSize <= Int(UInt32.max) else {
            throw IDEAdhocMachOWriterError.invalidSignatureSize
        }
        
        guard !parsed.hasCodeSignature else {
            throw IDEAdhocMachOWriterError.alreadySigned
        }
        
        guard parsed.availableHeaderSpace >= signatureCommandSize else {
            throw IDEAdhocMachOWriterError.insufficientHeaderSpace
        }
        
        guard parsed.headerEnd >= 0,
              parsed.headerEnd <= original.count else {
            throw IDEAdhocMachOWriterError.invalidPreparedData
        }
        
        guard parsed.commandCount < UInt32.max,
              parsed.commandBytes <= UInt32.max - UInt32(signatureCommandSize) else {
            throw IDEAdhocMachOWriterError.integerOverflow
        }
        
        let commandOffsets = try findCommands(
            original,
            headerEnd: parsed.headerEnd,
            commandCount: parsed.commandCount
        )
        
        guard let linkeditCommandOffset = commandOffsets.first(where: {
            readName(original, at: $0 + 8, length: 16) == "__LINKEDIT"
        }) else {
            throw IDEAdhocMachOWriterError.invalidLinkedit
        }
        
        let linkedit = parsed.linkedit
        
        guard linkedit.fileOffset <= UInt64(original.count),
              linkedit.fileSize <= UInt64(original.count) - linkedit.fileOffset else {
            throw IDEAdhocMachOWriterError.invalidLinkedit
        }
        
        let linkeditEnd = linkedit.fileOffset + linkedit.fileSize
        
        // Do not silently relocate unknown trailing file data.
        guard linkeditEnd == UInt64(original.count) else {
            throw IDEAdhocMachOWriterError.linkeditNotAtEnd
        }
        
        let signatureOffset64 = try align(
            UInt64(original.count),
            to: signatureAlignment
        )
        
        let (signatureEnd64, signatureEndOverflow) =
        signatureOffset64.addingReportingOverflow(
            UInt64(signatureSize)
        )
        
        guard !signatureEndOverflow else {
            throw IDEAdhocMachOWriterError.integerOverflow
        }
        guard signatureEnd64 >= signatureOffset64,
              signatureEnd64 <= UInt64(UInt32.max),
              signatureEnd64 <= UInt64(Int.max) else {
            throw IDEAdhocMachOWriterError.integerOverflow
        }
        
        let newLinkeditFileSize =
        signatureEnd64 - linkedit.fileOffset
        
        // Calculate the actual increase in __LINKEDIT file size.
        guard newLinkeditFileSize >= linkedit.fileSize else {
            throw IDEAdhocMachOWriterError.invalidLinkedit
        }
        
        // __LINKEDIT.vmsize must cover the complete new
        // file-backed segment and be aligned to the VM page size.
        
        let newLinkeditVMSize = try align(
            newLinkeditFileSize,
            to: virtualPageAlignment
        )
        
        guard newLinkeditFileSize <= UInt64(UInt32.max),
              newLinkeditVMSize >= newLinkeditFileSize else {
            throw IDEAdhocMachOWriterError.integerOverflow
        }
        
        var output = original
        
        // MARK: Update __LINKEDIT
        
        // segment_command_64:
        // vmaddr      +24
        // vmsize      +32
        // fileoff     +40
        // filesize    +48
        
        writeUInt64LE(
            newLinkeditVMSize,
            into: &output,
            at: linkeditCommandOffset + 32
        )
        
        writeUInt64LE(
            newLinkeditFileSize,
            into: &output,
            at: linkeditCommandOffset + 48
        )
        
        // MARK: Add LC_CODE_SIGNATURE
        
        let commandOffset = parsed.headerEnd
        
        let (commandEnd, commandEndOverflow) =
        commandOffset.addingReportingOverflow(
            signatureCommandSize
        )
        
        guard !commandEndOverflow,
              commandOffset >= 0,
              commandEnd <= original.count,
              commandEnd <= parsed.text.fileSize,
              let firstSectionOffset = parsed.firstSectionOffset,
              UInt64(commandEnd) <= firstSectionOffset else {
            throw IDEAdhocMachOWriterError.insufficientHeaderSpace
        }
        
        // Never overwrite non-zero bytes in the existing Mach-O header padding.
        guard original[commandOffset..<commandEnd].allSatisfy({
            $0 == 0
        }) else {
            throw IDEAdhocMachOWriterError.insufficientHeaderSpace
        }
        
        writeUInt32LE(
            signatureCommand,
            into: &output,
            at: commandOffset
        )
        
        writeUInt32LE(
            UInt32(signatureCommandSize),
            into: &output,
            at: commandOffset + 4
        )
        
        writeUInt32LE(
            UInt32(signatureOffset64),
            into: &output,
            at: commandOffset + 8
        )
        
        writeUInt32LE(
            UInt32(signatureSize),
            into: &output,
            at: commandOffset + 12
        )
        
        // Update Mach-O header.
        writeUInt32LE(
            parsed.commandCount + 1,
            into: &output,
            at: 16
        )
        
        writeUInt32LE(
            parsed.commandBytes + UInt32(signatureCommandSize),
            into: &output,
            at: 20
        )
        
        // MARK: Reserve Signature Blob
        
        let alignedOffset = Int(signatureOffset64)
        
        if output.count < alignedOffset {
            output.append(
                Data(repeating: 0, count: alignedOffset - output.count)
            )
        }
        
        output.append(
            Data(repeating: 0, count: signatureSize)
        )
        
        return PreparedMachO(
            data: output,
            signatureOffset: UInt32(signatureOffset64),
            reservedSignatureSize: UInt32(signatureSize),
            commandOffset: commandOffset,
            linkeditCommandOffset: linkeditCommandOffset
        )
    }
    
    // MARK: - Install
    
    static func install(
        signature: Data,
        into prepared: PreparedMachO
    ) throws -> Data {
        
        guard !signature.isEmpty,
              signature.count == Int(prepared.reservedSignatureSize) else {
            throw IDEAdhocMachOWriterError.signatureSizeMismatch
        }
        
        // Validate LC_CODE_SIGNATURE.
        guard prepared.commandOffset >= 0,
              prepared.commandOffset + signatureCommandSize <= prepared.data.count,
              readUInt32LE(
                prepared.data,
                at: prepared.commandOffset
              ) == signatureCommand,
              readUInt32LE(
                prepared.data,
                at: prepared.commandOffset + 8
              ) == prepared.signatureOffset,
              readUInt32LE(
                prepared.data,
                at: prepared.commandOffset + 12
              ) == prepared.reservedSignatureSize else {
            throw IDEAdhocMachOWriterError.invalidPreparedData
        }
        
        let start = Int(prepared.signatureOffset)
        
        let (end, endOverflow) =
        start.addingReportingOverflow(signature.count)
        
        guard !endOverflow,
              start >= 0,
              end >= start,
              end <= prepared.data.count else {
            throw IDEAdhocMachOWriterError.invalidPreparedData
        }
        
        guard start >= 0,
              end >= start,
              end <= prepared.data.count else {
            throw IDEAdhocMachOWriterError.invalidPreparedData
        }
        
        var output = prepared.data
        
        output.replaceSubrange(
            start..<end,
            with: signature
        )
        
        return output
    }
    
    // MARK: - Load Command Parsing
    
    private static func findCommands(
        _ data: Data,
        headerEnd: Int,
        commandCount: UInt32
    ) throws -> [Int] {
        
        var result: [Int] = []
        var cursor = 32
        
        for _ in 0..<commandCount {
            
            guard cursor >= 0,
                  cursor + 8 <= headerEnd,
                  cursor + 8 <= data.count else {
                throw IDEAdhocMachOWriterError.invalidCommandTable
            }
            
            let command = readUInt32LE(data, at: cursor)
            let size = readUInt32LE(data, at: cursor + 4)
            
            guard size >= 8,
                  UInt64(cursor) + UInt64(size) <= UInt64(headerEnd) else {
                throw IDEAdhocMachOWriterError.invalidCommandTable
            }
            
            if command == IDEAdhocMachOParser.loadCommandSegment64 {
                guard size >= 72 else {
                    throw IDEAdhocMachOWriterError.invalidCommandTable
                }
                result.append(cursor)
            }
            
            if command == signatureCommand {
                throw IDEAdhocMachOWriterError.alreadySigned
            }
            
            cursor += Int(size)
        }
        
        guard cursor == headerEnd else {
            throw IDEAdhocMachOWriterError.invalidCommandTable
        }
        
        return result
    }
    
    // MARK: - Binary Helpers
    
    private static func readName(
        _ data: Data,
        at offset: Int,
        length: Int
    ) -> String {
        
        guard offset >= 0,
              length >= 0,
              offset <= data.count - length else {
            return ""
        }
        
        return String(
            decoding: data[offset..<(offset + length)].prefix {
                $0 != 0
            },
            as: UTF8.self
        )
    }
    
    private static func readUInt32LE(
        _ data: Data,
        at offset: Int
    ) -> UInt32 {
        
        UInt32(data[offset])
        | (UInt32(data[offset + 1]) << 8)
        | (UInt32(data[offset + 2]) << 16)
        | (UInt32(data[offset + 3]) << 24)
    }
    
    private static func writeUInt32LE(
        _ value: UInt32,
        into data: inout Data,
        at offset: Int
    ) {
        data[offset] = UInt8(value & 0xFF)
        data[offset + 1] = UInt8((value >> 8) & 0xFF)
        data[offset + 2] = UInt8((value >> 16) & 0xFF)
        data[offset + 3] = UInt8((value >> 24) & 0xFF)
    }
    
    private static func writeUInt64LE(
        _ value: UInt64,
        into data: inout Data,
        at offset: Int
    ) {
        for index in 0..<8 {
            data[offset + index] = UInt8(
                (value >> UInt64(index * 8)) & 0xFF
            )
        }
    }
    
    private static func align(
        _ value: UInt64,
        to alignment: UInt64
    ) throws -> UInt64 {
        
        guard alignment > 0,
              alignment & (alignment - 1) == 0 else {
            throw IDEAdhocMachOWriterError.invalidPreparedData
        }
        
        let addition = alignment - 1
        
        guard value <= UInt64.max - addition else {
            throw IDEAdhocMachOWriterError.integerOverflow
        }
        
        return (value + addition) & ~(alignment - 1)
    }
}

enum IDEAdhocCodeResourcesError: Error, LocalizedError {
    case invalidBundle
    case enumerationFailed(String)
    case unsupportedFileType(String)
    case invalidRelativePath(String)
    case symbolicLinkFailed(String)
    case serializationFailed
    case invalidResourceManifest
    
    var errorDescription: String? {
        switch self {
        case .invalidBundle:
            return "Invalid application bundle."
        case .enumerationFailed(let path):
            return "Unable to enumerate resource: \(path)"
        case .unsupportedFileType(let path):
            return "Unsupported resource type: \(path)"
        case .invalidRelativePath(let path):
            return "Invalid resource path: \(path)"
        case .symbolicLinkFailed(let path):
            return "Unable to read symbolic link: \(path)"
        case .serializationFailed:
            return "Unable to serialize CodeResources."
        case .invalidResourceManifest:
            return "The generated CodeResources file failed validation."
        }
    }
}

struct IDEAdhocCodeResourcesBuilder {
    
    struct Result {
        let data: Data
        let sha256: Data
        let resourceCount: Int
    }
    
    // MARK: - Build
    
    static func build(bundleURL: URL) throws -> Result {
        
        let fm = FileManager.default
        let root = bundleURL.standardizedFileURL
        
        // MARK: Bundle Validation
        
        var isDirectory: ObjCBool = false
        
        guard fm.fileExists(
            atPath: root.path,
            isDirectory: &isDirectory
        ), isDirectory.boolValue else {
            throw IDEAdhocCodeResourcesError.invalidResourceManifest
        }
        
        let infoPlistURL = root.appendingPathComponent(
            "Info.plist",
            isDirectory: false
        )
        
        guard fm.fileExists(atPath: infoPlistURL.path) else {
            throw IDEAdhocCodeResourcesError.invalidResourceManifest
        }
        
        let infoPlistData = try Data(contentsOf: infoPlistURL)
        
        guard
            let infoPlist = try PropertyListSerialization.propertyList(
                from: infoPlistData,
                options: [],
                format: nil
            ) as? [String: Any],
            let executableName = infoPlist["CFBundleExecutable"] as? String,
            !executableName.isEmpty,
            !executableName.contains("/"),
            !executableName.contains("\\"),
            executableName != ".",
            executableName != ".."
        else {
            throw IDEAdhocCodeResourcesError.invalidResourceManifest
        }
        
        // MARK: Resource Collection
        
        var files2: [String: Any] = [:]
        var resourceCount = 0
        
        let enumerator = fm.enumerator(
            at: root,
            includingPropertiesForKeys: [
                .isRegularFileKey,
                .isDirectoryKey,
                .isSymbolicLinkKey
            ],
            options: []
        )
        
        guard let enumerator else {
            throw IDEAdhocCodeResourcesError.invalidResourceManifest
        }
        
        while let url = enumerator.nextObject() as? URL {
            
            let fileURL = url.standardizedFileURL
            
            let path = relativePath(
                from: root,
                to: fileURL
            )
            
            // MARK: Path Validation
            
            guard !path.isEmpty,
                  !path.hasPrefix("/"),
                  !path.contains("\\") else {
                throw IDEAdhocCodeResourcesError.invalidResourceManifest
            }
            
            let components = path.split(
                separator: "/",
                omittingEmptySubsequences: false
            )
            
            guard !components.contains(".."),
                  !components.contains(".") else {
                throw IDEAdhocCodeResourcesError.invalidResourceManifest
            }
            
            // MARK: Excluded Signature Directories
            
            // Exclude every _CodeSignature directory, including
            // those belonging to nested .appex bundles.
            //
            // Each nested bundle protects its own CodeResources
            // through its own CodeDirectory special slot -3.
            
            if components.contains("_CodeSignature") {
                enumerator.skipDescendants()
                continue
            }
            
            // MARK: Main Bundle Executable
            
            // Only exclude the executable at the root of this bundle.
            //
            // An executable inside PlugIns/*.appex is a nested
            // resource from the perspective of the outer iOS app.
            //
            // It must remain covered by the outer resource seal.
            
            if path == executableName {
                continue
            }
            
            // MARK: Main Bundle Info.plist
            
            // The current bundle's Info.plist is protected by
            // CodeDirectory special slot -1.
            //
            // Nested extension Info.plist files are not excluded.
            
            if path == "Info.plist" {
                continue
            }
            
            // MARK: .DS_Store
            
            if fileURL.lastPathComponent == ".DS_Store" {
                continue
            }
            
            // MARK: File Type
            
            let values = try fileURL.resourceValues(
                forKeys: [
                    .isRegularFileKey,
                    .isDirectoryKey,
                    .isSymbolicLinkKey
                ]
            )
            
            // MARK: Symbolic Links
            
            // Check symbolic links before directories.
            // A directory symlink must not be mistaken for
            // an ordinary directory.
            
            if values.isSymbolicLink == true {
                
                enumerator.skipDescendants()
                
                let destination: String
                
                do {
                    destination = try fm.destinationOfSymbolicLink(
                        atPath: fileURL.path
                    )
                } catch {
                    throw IDEAdhocCodeResourcesError.symbolicLinkFailed(
                        fileURL.path
                    )
                }
                
                guard !destination.isEmpty else {
                    throw IDEAdhocCodeResourcesError.invalidResourceManifest
                }
                
                files2[path] = [
                    "symlink": destination
                ]
                
                resourceCount += 1
                continue
            }
            
            // MARK: Directories
            
            if values.isDirectory == true {
                continue
            }
            
            // MARK: Regular Files
            
            guard values.isRegularFile == true else {
                throw IDEAdhocCodeResourcesError.unsupportedFileType(
                    path
                )
            }
            
            let fileData = try Data(contentsOf: fileURL)
            
            let digest = Data(
                SHA256.hash(data: fileData)
            )
            
            files2[path] = [
                "hash2": digest
            ]
            
            resourceCount += 1
        }
        
        // MARK: Resource Rules
        
        let rules2: [String: Any] = [
            "^Info\\.plist$": [
                "omit": true,
                "weight": 20
            ],
            "^(.*/)?\\.DS_Store$": [
                "omit": true,
                "weight": 2000
            ],
            "^.*\\.lproj/": [
                "optional": true,
                "weight": 1000
            ],
            ".*": [
                "weight": 1
            ]
        ]
        
        // MARK: CodeResources Property List
        
        let rootDictionary: [String: Any] = [
            "files2": files2,
            "rules2": rules2
        ]
        
        let codeResourcesData = try PropertyListSerialization.data(
            fromPropertyList: rootDictionary,
            format: .xml,
            options: 0
        )
        
        guard !codeResourcesData.isEmpty else {
            throw IDEAdhocCodeResourcesError.invalidResourceManifest
        }
        
        // MARK: SHA-256
        
        let codeResourcesHash = Data(
            SHA256.hash(data: codeResourcesData)
        )
        
        return Result(
            data: codeResourcesData,
            sha256: codeResourcesHash,
            resourceCount: resourceCount
        )
    }
    
    // MARK: - Write
    
    static func write(
        _ result: Result,
        to bundleURL: URL
    ) throws {
        
        let fm = FileManager.default
        let root = bundleURL.standardizedFileURL
        
        var isDirectory: ObjCBool = false
        
        guard fm.fileExists(
            atPath: root.path,
            isDirectory: &isDirectory
        ), isDirectory.boolValue else {
            throw IDEAdhocCodeResourcesError.invalidResourceManifest
        }
        
        let signatureDirectory = root.appendingPathComponent(
            "_CodeSignature",
            isDirectory: true
        )
        
        try fm.createDirectory(
            at: signatureDirectory,
            withIntermediateDirectories: true
        )
        
        let codeResourcesURL = signatureDirectory
            .appendingPathComponent(
                "CodeResources",
                isDirectory: false
            )
        
        try result.data.write(
            to: codeResourcesURL,
            options: .atomic
        )
        
        // MARK: Verify Written File
        
        let writtenData = try Data(
            contentsOf: codeResourcesURL
        )
        
        let actualHash = Data(
            SHA256.hash(data: writtenData)
        )
        
        guard writtenData == result.data,
              actualHash == result.sha256 else {
            
            try? fm.removeItem(at: codeResourcesURL)
            
            throw IDEAdhocCodeResourcesError.invalidResourceManifest
        }
    }
    
    // MARK: - Path Helpers
    
    private static func relativePath(
        from root: URL,
        to file: URL
    ) -> String {
        
        let rootPath = root.path.hasSuffix("/")
        ? root.path
        : root.path + "/"
        
        guard file.path.hasPrefix(rootPath) else {
            return ""
        }
        
        return String(
            file.path.dropFirst(rootPath.count)
        )
    }
}


enum IDEAdhocSpecialSlotError: Error, LocalizedError {
    case missingInfoPlist
    case missingCodeResources
    case missingXML
    case missingDER
    case invalidHashLength
    
    var errorDescription: String? {
        switch self {
        case .missingInfoPlist:
            return "Info.plist is missing."
        case .missingCodeResources:
            return "CodeResources is missing."
        case .missingXML:
            return "XML Entitlements are missing."
        case .missingDER:
            return "DER Entitlements are missing."
        case .invalidHashLength:
            return "Invalid SHA-256 hash length."
        }
    }
}

struct IDEAdhocSpecialSlots {
    
    let hashes: [Int: Data]
    
    static func make(
        infoPlist: Data,
        codeResources: Data,
        xmlEntitlements: Data,
        derEntitlements: Data
    ) throws -> IDEAdhocSpecialSlots {
        
        guard !infoPlist.isEmpty else {
            throw IDEAdhocSpecialSlotError.missingInfoPlist
        }
        
        guard !codeResources.isEmpty else {
            throw IDEAdhocSpecialSlotError.missingCodeResources
        }
        
        guard !xmlEntitlements.isEmpty else {
            throw IDEAdhocSpecialSlotError.missingXML
        }
        
        guard !derEntitlements.isEmpty else {
            throw IDEAdhocSpecialSlotError.missingDER
        }
        
        let values: [Int: Data] = [
            -1: sha256(infoPlist),
             -3: sha256(codeResources),
             -5: sha256(xmlEntitlements),
             -7: sha256(derEntitlements)
        ]
        
        for hash in values.values {
            guard hash.count == 32 else {
                throw IDEAdhocSpecialSlotError.invalidHashLength
            }
        }
        
        return IDEAdhocSpecialSlots(hashes: values)
    }
    
    func hash(for slot: Int) -> Data? {
        hashes[slot]
    }
    
    static func sha256(_ data: Data) -> Data {
        Data(SHA256.hash(data: data))
    }
}

enum IDEMachOValidatorError: Error, LocalizedError {
    case invalidHeader
    case unsupportedArchitecture
    case invalidLoadCommands
    case missingCodeSignature
    case duplicateCodeSignature
    case missingLinkedit
    case invalidSignatureRange
    case invalidSuperBlob
    case invalidCodeDirectory
    case invalidEntitlements
    case linkeditMismatch
    case invalidCodeLimit
    
    var errorDescription: String? {
        switch self {
        case .invalidHeader:
            return "Invalid Mach-O header."
        case .unsupportedArchitecture:
            return "Unsupported Mach-O architecture."
        case .invalidLoadCommands:
            return "Invalid Mach-O load commands."
        case .missingCodeSignature:
            return "LC_CODE_SIGNATURE was not found."
        case .duplicateCodeSignature:
            return "Multiple LC_CODE_SIGNATURE commands were found."
        case .missingLinkedit:
            return "__LINKEDIT was not found."
        case .invalidSignatureRange:
            return "Code signature is outside the Mach-O file."
        case .invalidSuperBlob:
            return "Invalid embedded signature SuperBlob."
        case .invalidCodeDirectory:
            return "Invalid CodeDirectory."
        case .invalidEntitlements:
            return "Invalid Entitlements blob."
        case .linkeditMismatch:
            return "__LINKEDIT does not contain the complete signature."
        case .invalidCodeLimit:
            return "CodeDirectory code limit is inconsistent."
        }
    }
}

struct IDEMachOValidator {
    
    static let machMagic64: UInt32 = 0xFEEDFACF
    static let cpuTypeARM64: UInt32 = 0x0100000C
    static let fileTypeExecute: UInt32 = 0x2
    
    static let lcSegment64: UInt32 = 0x19
    static let lcCodeSignature: UInt32 = 0x1D
    
    static let superBlobMagic: UInt32 = 0xFADE0CC0
    static let codeDirectoryMagic: UInt32 = 0xFADE0C02
    static let xmlEntitlementsMagic: UInt32 = 0xFADE7171
    static let derEntitlementsMagic: UInt32 = 0xFADE7172
    
    struct ValidationResult {
        let architecture: String
        let fileSize: UInt64
        let signatureOffset: UInt32
        let signatureSize: UInt32
        let codeDirectoryOffset: UInt32
        let codeLimit: UInt32
        let codeSlotCount: UInt32
        let hasXMLEntitlements: Bool
        let hasDEREntitlements: Bool
    }
    
    private struct Segment {
        let fileOffset: UInt64
        let fileSize: UInt64
    }
    
    private struct BlobIndex {
        let slot: UInt32
        let offset: UInt32
    }
    
    // MARK: - Public API
    
    static func validate(
        _ data: Data
    ) throws -> ValidationResult {
        
        guard data.count >= 32,
              readLE32(data, 0) == machMagic64 else {
            throw IDEMachOValidatorError.invalidHeader
        }
        
        guard readLE32(data, 4) == cpuTypeARM64,
              readLE32(data, 12) == fileTypeExecute else {
            throw IDEMachOValidatorError.unsupportedArchitecture
        }
        
        let ncmds = readLE32(data, 16)
        let sizeofcmds = readLE32(data, 20)
        
        let commandsStart = 32
        let commandsEnd = UInt64(commandsStart)
        + UInt64(sizeofcmds)
        
        guard commandsEnd <= UInt64(data.count),
              ncmds <= 100_000 else {
            throw IDEMachOValidatorError.invalidLoadCommands
        }
        
        var cursor = commandsStart
        var signature: (offset: UInt32, size: UInt32)?
        var linkedit: Segment?
        
        for _ in 0..<ncmds {
            
            guard cursor + 8 <= Int(commandsEnd) else {
                throw IDEMachOValidatorError.invalidLoadCommands
            }
            
            let command = readLE32(data, cursor)
            let commandSize = readLE32(data, cursor + 4)
            
            guard commandSize >= 8,
                  UInt64(cursor) + UInt64(commandSize)
                    <= commandsEnd else {
                throw IDEMachOValidatorError.invalidLoadCommands
            }
            
            if command == lcCodeSignature {
                
                guard commandSize == 16 else {
                    throw IDEMachOValidatorError.invalidLoadCommands
                }
                
                guard signature == nil else {
                    throw IDEMachOValidatorError.duplicateCodeSignature
                }
                
                signature = (
                    readLE32(data, cursor + 8),
                    readLE32(data, cursor + 12)
                )
            }
            
            if command == lcSegment64 {
                
                guard commandSize >= 72 else {
                    throw IDEMachOValidatorError.invalidLoadCommands
                }
                
                let nameData = data.subdata(
                    in: (cursor + 8)..<(cursor + 24)
                )
                
                let name = String(
                    decoding: nameData.prefix { $0 != 0 },
                    as: UTF8.self
                )
                
                if name == "__LINKEDIT" {
                    
                    guard linkedit == nil else {
                        throw IDEMachOValidatorError.invalidLoadCommands
                    }
                    
                    linkedit = Segment(
                        fileOffset: readLE64(data, cursor + 40),
                        fileSize: readLE64(data, cursor + 48)
                    )
                }
            }
            
            cursor += Int(commandSize)
        }
        
        guard cursor == Int(commandsEnd) else {
            throw IDEMachOValidatorError.invalidLoadCommands
        }
        
        guard let signature else {
            throw IDEMachOValidatorError.missingCodeSignature
        }
        
        guard let linkedit else {
            throw IDEMachOValidatorError.missingLinkedit
        }
        
        let signatureStart = UInt64(signature.offset)
        let signatureEnd = signatureStart + UInt64(signature.size)
        
        guard signature.size >= 12,
              signatureEnd >= signatureStart,
              signatureEnd <= UInt64(data.count) else {
            throw IDEMachOValidatorError.invalidSignatureRange
        }
        
        let linkeditEnd = linkedit.fileOffset + linkedit.fileSize
        
        guard linkeditEnd >= linkedit.fileOffset,
              signatureStart >= linkedit.fileOffset,
              signatureEnd <= linkeditEnd,
              linkeditEnd == UInt64(data.count) else {
            throw IDEMachOValidatorError.linkeditMismatch
        }
        
        let superBlob = data.subdata(
            in: Int(signatureStart)..<Int(signatureEnd)
        )
        
        let blobs = try parseSuperBlob(superBlob)
        
        guard let codeDirectory = blobs[0] else {
            throw IDEMachOValidatorError.invalidCodeDirectory
        }
        
        let codeDirectoryInfo = try validateCodeDirectory(
            codeDirectory,
            signatureOffset: signature.offset
        )
        
        let hasXML = blobs[5] != nil
        let hasDER = blobs[7] != nil
        
        if let xml = blobs[5] {
            try validateGenericBlob(
                xml,
                expectedMagic: xmlEntitlementsMagic
            )
        }
        
        if let der = blobs[7] {
            try validateGenericBlob(
                der,
                expectedMagic: derEntitlementsMagic
            )
        }
        
        guard hasXML == hasDER else {
            throw IDEMachOValidatorError.invalidEntitlements
        }
        
        return ValidationResult(
            architecture: "arm64",
            fileSize: UInt64(data.count),
            signatureOffset: signature.offset,
            signatureSize: signature.size,
            codeDirectoryOffset: 0,
            codeLimit: codeDirectoryInfo.codeLimit,
            codeSlotCount: codeDirectoryInfo.codeSlotCount,
            hasXMLEntitlements: hasXML,
            hasDEREntitlements: hasDER
        )
    }
    
    // MARK: - SuperBlob
    
    private static func parseSuperBlob(
        _ data: Data
    ) throws -> [UInt32: Data] {
        
        guard data.count >= 12,
              readBE32(data, 0) == superBlobMagic,
              readBE32(data, 4) == UInt32(data.count) else {
            throw IDEMachOValidatorError.invalidSuperBlob
        }
        
        let count = readBE32(data, 8)
        
        guard count > 0,
              count <= 64,
              12 + Int(count) * 8 <= data.count else {
            throw IDEMachOValidatorError.invalidSuperBlob
        }
        
        var result: [UInt32: Data] = [:]
        
        for index in 0..<Int(count) {
            
            let indexOffset = 12 + index * 8
            
            let slot = readBE32(data, indexOffset)
            let offset = readBE32(data, indexOffset + 4)
            
            guard result[slot] == nil,
                  offset >= 12 + count * 8,
                  UInt64(offset) + 8 <= UInt64(data.count) else {
                throw IDEMachOValidatorError.invalidSuperBlob
            }
            
            let blobOffset = Int(offset)
            let blobLength = readBE32(data, blobOffset + 4)
            
            guard blobLength >= 8,
                  UInt64(offset) + UInt64(blobLength)
                    <= UInt64(data.count) else {
                throw IDEMachOValidatorError.invalidSuperBlob
            }
            
            let blob = data.subdata(
                in: blobOffset..<(blobOffset + Int(blobLength))
            )
            
            result[slot] = blob
        }
        
        return result
    }
    
    // MARK: - CodeDirectory
    
    private static func validateCodeDirectory(
        _ data: Data,
        signatureOffset: UInt32
    ) throws -> (
        codeLimit: UInt32,
        codeSlotCount: UInt32
    ) {
        
        guard data.count >= 44,
              readBE32(data, 0) == codeDirectoryMagic,
              readBE32(data, 4) == UInt32(data.count) else {
            throw IDEMachOValidatorError.invalidCodeDirectory
        }
        
        let version = readBE32(data, 8)
        let flags = readBE32(data, 12)
        let hashOffset = readBE32(data, 16)
        let identifierOffset = readBE32(data, 20)
        let specialSlots = readBE32(data, 24)
        let codeSlots = readBE32(data, 28)
        let codeLimit = readBE32(data, 32)
        let hashSize = data[36]
        let hashType = data[37]
        let pageSize = data[39]
        
        guard version >= 0x20000,
              flags & 0x2 != 0,
              hashSize == 32,
              hashType == 2,
              pageSize == 12,
              specialSlots <= 32,
              identifierOffset < UInt32(data.count),
              hashOffset <= UInt32(data.count) else {
            throw IDEMachOValidatorError.invalidCodeDirectory
        }
        
        let specialBytes = UInt64(specialSlots) * UInt64(hashSize)
        let codeBytes = UInt64(codeSlots) * UInt64(hashSize)
        
        guard UInt64(hashOffset) >= specialBytes,
              UInt64(hashOffset) + codeBytes
                <= UInt64(data.count) else {
            throw IDEMachOValidatorError.invalidCodeDirectory
        }
        
        let expectedSlots = (
            UInt64(codeLimit) + 4095
        ) / 4096
        
        guard expectedSlots == UInt64(codeSlots),
              codeLimit == signatureOffset else {
            throw IDEMachOValidatorError.invalidCodeLimit
        }
        
        return (codeLimit, codeSlots)
    }
    
    // MARK: - Blob Validation
    
    private static func validateGenericBlob(
        _ data: Data,
        expectedMagic: UInt32
    ) throws {
        
        guard data.count >= 8,
              readBE32(data, 0) == expectedMagic,
              readBE32(data, 4) == UInt32(data.count) else {
            throw IDEMachOValidatorError.invalidEntitlements
        }
    }
    
    // MARK: - Integer Helpers
    
    private static func readLE32(
        _ data: Data,
        _ offset: Int
    ) -> UInt32 {
        
        UInt32(data[offset])
        | UInt32(data[offset + 1]) << 8
        | UInt32(data[offset + 2]) << 16
        | UInt32(data[offset + 3]) << 24
    }
    
    private static func readLE64(
        _ data: Data,
        _ offset: Int
    ) -> UInt64 {
        
        UInt64(readLE32(data, offset))
        | UInt64(readLE32(data, offset + 4)) << 32
    }
    
    private static func readBE32(
        _ data: Data,
        _ offset: Int
    ) -> UInt32 {
        
        UInt32(data[offset]) << 24
        | UInt32(data[offset + 1]) << 16
        | UInt32(data[offset + 2]) << 8
        | UInt32(data[offset + 3])
    }
}

enum IDEAdhocCodeHashError: Error, LocalizedError {
    case invalidCodeDirectory
    case invalidHashLayout
    case invalidCodeLimit
    case invalidPageSize
    case invalidCodeSlotCount
    case hashMismatch(page: Int)
    
    var errorDescription: String? {
        switch self {
        case .invalidCodeDirectory:
            return "Invalid CodeDirectory."
        case .invalidHashLayout:
            return "Invalid CodeDirectory hash layout."
        case .invalidCodeLimit:
            return "CodeDirectory code limit is invalid."
        case .invalidPageSize:
            return "Unsupported CodeDirectory page size."
        case .invalidCodeSlotCount:
            return "CodeDirectory code slot count is inconsistent."
        case .hashMismatch(let page):
            return "Code page hash mismatch at page \(page)."
        }
    }
}

struct IDEAdhocCodeHashValidator {
    
    static let codeDirectoryMagic: UInt32 = 0xFADE0C02
    static let expectedHashSize = 32
    static let expectedHashType: UInt8 = 2
    
    struct Result {
        let codeLimit: UInt64
        let pageSize: Int
        let verifiedPages: Int
    }
    
    static func validate(
        executable: Data,
        codeDirectory: Data
    ) throws -> Result {
        
        guard codeDirectory.count >= 44,
              readBE32(codeDirectory, 0) == codeDirectoryMagic,
              readBE32(codeDirectory, 4) == UInt32(codeDirectory.count) else {
            throw IDEAdhocCodeHashError.invalidCodeDirectory
        }
        
        let hashOffset = Int(readBE32(codeDirectory, 16))
        let specialSlots = Int(readBE32(codeDirectory, 24))
        let codeSlots = Int(readBE32(codeDirectory, 28))
        let codeLimit32 = UInt64(readBE32(codeDirectory, 32))
        
        let hashSize = Int(codeDirectory[36])
        let hashType = codeDirectory[37]
        let pageExponent = Int(codeDirectory[39])
        
        guard hashSize == expectedHashSize,
              hashType == expectedHashType else {
            throw IDEAdhocCodeHashError.invalidCodeDirectory
        }
        
        guard pageExponent > 0,
              pageExponent <= 20 else {
            throw IDEAdhocCodeHashError.invalidPageSize
        }
        
        let pageSize = 1 << pageExponent
        
        let codeLimit64: UInt64
        
        if readBE32(codeDirectory, 8) >= 0x20300 {
            guard codeDirectory.count >= 64 else {
                throw IDEAdhocCodeHashError.invalidCodeDirectory
            }
            
            codeLimit64 = readBE64(codeDirectory, 56)
        } else {
            codeLimit64 = 0
        }
        
        let codeLimit = codeLimit64 != 0
        ? codeLimit64
        : codeLimit32
        
        guard codeLimit > 0,
              codeLimit <= UInt64(executable.count) else {
            throw IDEAdhocCodeHashError.invalidCodeLimit
        }
        
        let expectedSlots = (
            codeLimit + UInt64(pageSize) - 1
        ) / UInt64(pageSize)
        
        guard expectedSlots == UInt64(codeSlots) else {
            throw IDEAdhocCodeHashError.invalidCodeSlotCount
        }
        
        let specialBytes = specialSlots * hashSize
        
        guard hashOffset >= specialBytes,
              hashOffset >= 0 else {
            throw IDEAdhocCodeHashError.invalidHashLayout
        }
        
        let hashArrayEnd = UInt64(hashOffset)
        + UInt64(codeSlots) * UInt64(hashSize)
        
        guard hashArrayEnd <= UInt64(codeDirectory.count) else {
            throw IDEAdhocCodeHashError.invalidHashLayout
        }
        
        for pageIndex in 0..<codeSlots {
            
            let start = pageIndex * pageSize
            let end = min(
                start + pageSize,
                Int(codeLimit)
            )
            
            guard start < end else {
                throw IDEAdhocCodeHashError.invalidCodeLimit
            }
            
            let page = executable.subdata(
                in: start..<end
            )
            
            let expected = Data(
                codeDirectory.subdata(
                    in: (
                        hashOffset + pageIndex * hashSize
                    )..<(
                        hashOffset + (pageIndex + 1) * hashSize
                    )
                )
            )
            
            let actual = Data(
                SHA256.hash(data: page)
            )
            
            guard actual == expected else {
                throw IDEAdhocCodeHashError.hashMismatch(
                    page: pageIndex
                )
            }
        }
        
        return Result(
            codeLimit: codeLimit,
            pageSize: pageSize,
            verifiedPages: codeSlots
        )
    }
    
    private static func readBE32(
        _ data: Data,
        _ offset: Int
    ) -> UInt32 {
        
        UInt32(data[offset]) << 24
        | UInt32(data[offset + 1]) << 16
        | UInt32(data[offset + 2]) << 8
        | UInt32(data[offset + 3])
    }
    
    private static func readBE64(
        _ data: Data,
        _ offset: Int
    ) -> UInt64 {
        
        UInt64(readBE32(data, offset)) << 32
        | UInt64(readBE32(data, offset + 4))
    }
}

// MARK: - Errors

enum IDEAdhocCodeDirectoryError: Error, LocalizedError {
    
    case invalidIdentifier
    case invalidCodeLimit
    case invalidSpecialSlot(Int)
    case invalidSpecialHash(Int)
    case invalidExecutableSegment
    case integerOverflow
    case codeDirectoryTooLarge
    
    var errorDescription: String? {
        switch self {
        case .invalidIdentifier:
            return "Invalid CodeDirectory identifier."
        case .invalidCodeLimit:
            return "Invalid CodeDirectory code limit."
        case .invalidSpecialSlot(let slot):
            return "Unsupported special slot: \(slot)."
        case .invalidSpecialHash(let slot):
            return "Invalid SHA-256 hash for special slot \(slot)."
        case .invalidExecutableSegment:
            return "Invalid executable segment information."
        case .integerOverflow:
            return "CodeDirectory integer overflow."
        case .codeDirectoryTooLarge:
            return "CodeDirectory exceeds the supported size."
        }
    }
}

// MARK: - Configuration

struct IDEAdhocCodeDirectoryConfiguration {
    
    enum BinaryKind {
        case mainApplication
        case extensionBundle
    }
    
    let identifier: String
    let binaryKind: BinaryKind
    
    /// Mach-O virtual address of the executable segment.
    let executableSegmentBase: UInt64
    
    /// Size of the executable segment in virtual memory.
    let executableSegmentSize: UInt64
    
    /// SHA-256 hashes of special slots.
    ///
    /// Supported keys:
    /// -1 Info.plist
    /// -3 CodeResources
    /// -5 XML Entitlements
    /// -7 DER Entitlements
    let specialHashes: [Int: Data]
}

// MARK: - Builder

struct IDEAdhocCodeDirectoryBuilder {
    
    static let magic: UInt32 = 0xFADE0C02
    
    static let version: UInt32 = 0x00020500
    
    static let adhocFlag: UInt32 = 0x00000002
    
    static let mainBinaryFlag: UInt64 = 0x00000001
    
    static let hashSize = 32
    
    static let hashType: UInt8 = 2
    
    static let pageSize = 4096
    
    static let pageSizeExponent: UInt8 = 12
    
    static let headerSize = 96
    
    static let specialSlotCount = 7
    
    static let specialSlotBytes =
    specialSlotCount * hashSize
    
    private static let supportedSpecialSlots: Set<Int> = [
        -1,
         -3,
         -5,
         -7
    ]
    
    // MARK: Public API
    
    static func build(
        configuration: IDEAdhocCodeDirectoryConfiguration,
        executableData: Data,
        codeLimit: Int
    ) throws -> Data {
        
        // MARK: Validate identifier
        
        let identifier = configuration.identifier
        
        guard !identifier.isEmpty,
              !identifier.contains("\0"),
              let identifierData = identifier.data(
                using: .utf8
              ) else {
            throw IDEAdhocCodeDirectoryError.invalidIdentifier
        }
        
        // MARK: Validate executable data
        
        guard codeLimit > 0,
              codeLimit <= executableData.count else {
            throw IDEAdhocCodeDirectoryError.invalidCodeLimit
        }
        
        guard configuration.executableSegmentSize > 0,
              configuration.executableSegmentBase
                <= UInt64.max - configuration.executableSegmentSize else {
            throw IDEAdhocCodeDirectoryError.invalidExecutableSegment
        }
        
        // MARK: Validate special hashes
        
        for (slot, hash) in configuration.specialHashes {
            
            guard supportedSpecialSlots.contains(slot) else {
                throw IDEAdhocCodeDirectoryError.invalidSpecialSlot(
                    slot
                )
            }
            
            guard hash.count == hashSize else {
                throw IDEAdhocCodeDirectoryError.invalidSpecialHash(
                    slot
                )
            }
        }
        
        // MARK: Calculate code slots
        
        let quotient = codeLimit / pageSize
        let remainder = codeLimit % pageSize
        
        let codeSlotCount = quotient + (remainder == 0 ? 0 : 1)
        
        guard codeSlotCount <= Int(UInt32.max) else {
            throw IDEAdhocCodeDirectoryError.codeDirectoryTooLarge
        }
        
        // MARK: Layout
        
        let identifierOffset = headerSize
        
        let (identifierLength, identifierLengthOverflow) =
        identifierData.count.addingReportingOverflow(1)
        
        guard !identifierLengthOverflow else {
            throw IDEAdhocCodeDirectoryError.integerOverflow
        }
        
        let identifierEnd = identifierOffset
            .addingReportingOverflow(identifierLength)
        
        guard !identifierEnd.overflow else {
            throw IDEAdhocCodeDirectoryError.integerOverflow
        }
        
        // Align special slot region to 4 bytes.
        guard identifierEnd.partialValue <= Int.max - 3 else {
            throw IDEAdhocCodeDirectoryError.integerOverflow
        }
        
        let specialRegionStart = align(
            identifierEnd.partialValue,
            to: 4
        )
        
        let hashOffsetResult = specialRegionStart
            .addingReportingOverflow(specialSlotBytes)
        
        guard !hashOffsetResult.overflow else {
            throw IDEAdhocCodeDirectoryError.integerOverflow
        }
        
        let hashOffset = hashOffsetResult.partialValue
        
        let codeHashBytes = codeSlotCount
            .multipliedReportingOverflow(by: hashSize)
        
        guard !codeHashBytes.overflow else {
            throw IDEAdhocCodeDirectoryError.integerOverflow
        }
        
        let totalLengthResult = hashOffset
            .addingReportingOverflow(codeHashBytes.partialValue)
        
        guard !totalLengthResult.overflow else {
            throw IDEAdhocCodeDirectoryError.integerOverflow
        }
        
        let totalLength = totalLengthResult.partialValue
        
        guard totalLength <= Int(UInt32.max) else {
            throw IDEAdhocCodeDirectoryError.codeDirectoryTooLarge
        }
        
        // MARK: Allocate
        
        var output = [UInt8](
            repeating: 0,
            count: totalLength
        )
        
        // MARK: Header
        
        putBE32(
            &output,
            offset: 0,
            value: magic
        )
        
        putBE32(
            &output,
            offset: 4,
            value: UInt32(totalLength)
        )
        
        putBE32(
            &output,
            offset: 8,
            value: version
        )
        
        putBE32(
            &output,
            offset: 12,
            value: adhocFlag
        )
        
        putBE32(
            &output,
            offset: 16,
            value: UInt32(hashOffset)
        )
        
        putBE32(
            &output,
            offset: 20,
            value: UInt32(identifierOffset)
        )
        
        putBE32(
            &output,
            offset: 24,
            value: UInt32(specialSlotCount)
        )
        
        putBE32(
            &output,
            offset: 28,
            value: UInt32(codeSlotCount)
        )
        
        // codeLimit32 / codeLimit64
        if UInt64(codeLimit) <= UInt64(UInt32.max) {
            
            putBE32(
                &output,
                offset: 32,
                value: UInt32(codeLimit)
            )
            
            putBE64(
                &output,
                offset: 56,
                value: 0
            )
            
        } else {
            
            putBE32(
                &output,
                offset: 32,
                value: 0
            )
            
            putBE64(
                &output,
                offset: 56,
                value: UInt64(codeLimit)
            )
        }
        
        // hashSize / hashType / platform / pageSize
        output[36] = UInt8(hashSize)
        output[37] = hashType
        output[38] = 0
        output[39] = pageSizeExponent
        
        // spare2
        putBE32(
            &output,
            offset: 40,
            value: 0
        )
        
        // scatterOffset
        putBE32(
            &output,
            offset: 44,
            value: 0
        )
        
        // teamOffset
        putBE32(
            &output,
            offset: 48,
            value: 0
        )
        
        // spare3
        putBE32(
            &output,
            offset: 52,
            value: 0
        )
        
        // Executable segment information
        putBE64(
            &output,
            offset: 64,
            value: configuration.executableSegmentBase
        )
        
        putBE64(
            &output,
            offset: 72,
            value: configuration.executableSegmentSize
        )
        
        let executableFlags = mainBinaryFlag
        
        putBE64(
            &output,
            offset: 80,
            value: executableFlags
        )
        
        // Runtime and pre-encrypt hashes are not used.
        putBE32(
            &output,
            offset: 88,
            value: 0
        )
        
        putBE32(
            &output,
            offset: 92,
            value: 0
        )
        
        // MARK: Identifier
        
        copy(
            identifierData,
            into: &output,
            at: identifierOffset
        )
        
        // NUL terminator is already zero-filled.
        
        // MARK: Special Slots
        
        // The special hash area occupies:
        //
        // hashOffset - (7 * 32) ... hashOffset
        //
        // Slot -7 is at the beginning.
        // Slot -1 is at the end.
        
        let specialAreaStart = hashOffset - specialSlotBytes
        
        for slot in supportedSpecialSlots {
            
            guard let hash = configuration.specialHashes[slot] else {
                continue
            }
            
            let slotOffset = hashOffset + slot * hashSize
            
            guard slotOffset >= specialAreaStart,
                  slotOffset + hashSize <= hashOffset else {
                throw IDEAdhocCodeDirectoryError.invalidSpecialSlot(
                    slot
                )
            }
            
            copy(
                hash,
                into: &output,
                at: slotOffset
            )
        }
        
        // MARK: Code Page Hashes
        
        for slot in 0..<codeSlotCount {
            
            let pageStart = slot * pageSize
            
            let pageEnd = min(
                pageStart + pageSize,
                codeLimit
            )
            
            let page = executableData.subdata(
                in: pageStart..<pageEnd
            )
            
            let digest = Data(
                SHA256.hash(data: page)
            )
            
            let digestOffset = hashOffset
            + slot * hashSize
            
            copy(
                digest,
                into: &output,
                at: digestOffset
            )
        }
        
        // MARK: Final Integrity Checks
        
        guard output.count == totalLength else {
            throw IDEAdhocCodeDirectoryError.codeDirectoryTooLarge
        }
        
        guard readBE32(output, offset: 0) == magic,
              readBE32(output, offset: 4) == UInt32(totalLength),
              readBE32(output, offset: 8) == version,
              readBE32(output, offset: 16) == UInt32(hashOffset),
              readBE32(output, offset: 24)
                == UInt32(specialSlotCount),
              readBE32(output, offset: 28)
                == UInt32(codeSlotCount) else {
            throw IDEAdhocCodeDirectoryError.codeDirectoryTooLarge
        }
        
        return Data(output)
    }
    
    // MARK: - Helpers
    
    private static func align(
        _ value: Int,
        to alignment: Int
    ) -> Int {
        
        let remainder = value % alignment
        
        return remainder == 0
        ? value
        : value + alignment - remainder
    }
    
    private static func putBE32(
        _ bytes: inout [UInt8],
        offset: Int,
        value: UInt32
    ) {
        
        bytes[offset] = UInt8((value >> 24) & 0xFF)
        bytes[offset + 1] = UInt8((value >> 16) & 0xFF)
        bytes[offset + 2] = UInt8((value >> 8) & 0xFF)
        bytes[offset + 3] = UInt8(value & 0xFF)
    }
    
    private static func putBE64(
        _ bytes: inout [UInt8],
        offset: Int,
        value: UInt64
    ) {
        
        bytes[offset] = UInt8((value >> 56) & 0xFF)
        bytes[offset + 1] = UInt8((value >> 48) & 0xFF)
        bytes[offset + 2] = UInt8((value >> 40) & 0xFF)
        bytes[offset + 3] = UInt8((value >> 32) & 0xFF)
        bytes[offset + 4] = UInt8((value >> 24) & 0xFF)
        bytes[offset + 5] = UInt8((value >> 16) & 0xFF)
        bytes[offset + 6] = UInt8((value >> 8) & 0xFF)
        bytes[offset + 7] = UInt8(value & 0xFF)
    }
    
    private static func copy(
        _ data: Data,
        into output: inout [UInt8],
        at offset: Int
    ) {
        
        for (index, byte) in data.enumerated() {
            output[offset + index] = byte
        }
    }
    
    private static func readBE32(
        _ bytes: [UInt8],
        offset: Int
    ) -> UInt32 {
        
        return
        (UInt32(bytes[offset]) << 24)
        | (UInt32(bytes[offset + 1]) << 16)
        | (UInt32(bytes[offset + 2]) << 8)
        | UInt32(bytes[offset + 3])
    }
}

import Foundation

enum IDEAdhocSuperBlobError: LocalizedError {
    case missingCodeDirectory
    case invalidCodeDirectory
    case invalidXMLEntitlements
    case invalidDEREntitlements
    case blobTooLarge
    case invalidBlob
    
    var errorDescription: String? {
        switch self {
        case .missingCodeDirectory:
            return "The CodeDirectory is missing."
        case .invalidCodeDirectory:
            return "The CodeDirectory is invalid."
        case .invalidXMLEntitlements:
            return "The XML entitlements are invalid."
        case .invalidDEREntitlements:
            return "The DER entitlements are invalid."
        case .blobTooLarge:
            return "The SuperBlob exceeds the supported size."
        case .invalidBlob:
            return "A signature blob is invalid."
        }
    }
}

enum IDEAdhocSuperBlobBuilder {
    
    private static let superBlobMagic: UInt32 = 0xFADE0CC0
    private static let codeDirectoryMagic: UInt32 = 0xFADE0C02
    private static let xmlEntitlementsMagic: UInt32 = 0xFADE7171
    private static let derEntitlementsMagic: UInt32 = 0xFADE7172
    
    private static let slotCodeDirectory: UInt32 = 0
    private static let slotXMLEntitlements: UInt32 = 5
    private static let slotDREntitlements: UInt32 = 7
    
    private struct Entry {
        let slot: UInt32
        let blob: Data
    }
    
    static func build(
        codeDirectory: Data,
        xmlEntitlements: Data,
        derEntitlements: Data?
    ) throws -> Data {
        
        try validateCodeDirectory(codeDirectory)
        try validateXMLEntitlements(xmlEntitlements)
        
        if let derEntitlements {
            try validateDREntitlements(derEntitlements)
        }
        
        var entries: [Entry] = []
        
        entries.append(
            Entry(
                slot: slotCodeDirectory,
                blob: codeDirectory
            )
        )
        
        entries.append(
            Entry(
                slot: slotXMLEntitlements,
                blob: try makeBlob(
                    magic: xmlEntitlementsMagic,
                    payload: xmlEntitlements
                )
            )
        )
        
        if let derEntitlements {
            entries.append(
                Entry(
                    slot: slotDREntitlements,
                    blob: try makeBlob(
                        magic: derEntitlementsMagic,
                        payload: derEntitlements
                    )
                )
            )
        }
        
        return try assemble(entries: entries)
    }
    
    // MARK: - Validation
    
    private static func validateCodeDirectory(
        _ data: Data
    ) throws {
        
        guard data.count >= 96 else {
            throw IDEAdhocSuperBlobError.invalidCodeDirectory
        }
        
        guard readUInt32(data, at: 0) == codeDirectoryMagic else {
            throw IDEAdhocSuperBlobError.invalidCodeDirectory
        }
        
        guard readUInt32(data, at: 4) == UInt32(data.count) else {
            throw IDEAdhocSuperBlobError.invalidCodeDirectory
        }
    }
    
    private static func validateXMLEntitlements(
        _ data: Data
    ) throws {
        
        guard !data.isEmpty else {
            throw IDEAdhocSuperBlobError.invalidXMLEntitlements
        }
        
        do {
            let object = try PropertyListSerialization.propertyList(
                from: data,
                options: [],
                format: nil
            )
            
            guard object is [String: Any] else {
                throw IDEAdhocSuperBlobError.invalidXMLEntitlements
            }
        } catch {
            throw IDEAdhocSuperBlobError.invalidXMLEntitlements
        }
    }
    
    private static func validateDREntitlements(
        _ data: Data
    ) throws {
        
        guard data.count >= 2,
              data.count <= 1_048_576,
              data[0] == 0x70 else {
            throw IDEAdhocSuperBlobError.invalidDEREntitlements
        }
        
        let firstLengthByte = data[1]
        
        let headerLength: Int
        let contentLength: Int
        
        if firstLengthByte < 0x80 {
            headerLength = 2
            contentLength = Int(firstLengthByte)
        } else {
            let count = Int(firstLengthByte & 0x7F)
            
            guard count > 0,
                  count <= 4,
                  data.count >= 2 + count,
                  data[2] != 0 else {
                throw IDEAdhocSuperBlobError.invalidDEREntitlements
            }
            
            var length = 0
            
            for index in 0..<count {
                let byte = Int(data[2 + index])
                
                guard length <= (Int.max - byte) / 256 else {
                    throw IDEAdhocSuperBlobError.invalidDEREntitlements
                }
                
                length = length * 256 + byte
            }
            
            guard length >= 128 else {
                throw IDEAdhocSuperBlobError.invalidDEREntitlements
            }
            
            headerLength = 2 + count
            contentLength = length
        }
        
        let (expectedLength, overflow) =
        headerLength.addingReportingOverflow(contentLength)
        
        guard !overflow,
              expectedLength == data.count else {
            throw IDEAdhocSuperBlobError.invalidDEREntitlements
        }
    }

    // MARK: - Generic Blob
    
    private static func makeBlob(
        magic: UInt32,
        payload: Data
    ) throws -> Data {
        
        let (length, overflow) =
        payload.count.addingReportingOverflow(8)
        
        guard !overflow,
              length <= Int(UInt32.max)
        else {
            throw IDEAdhocSuperBlobError.blobTooLarge
        }
        
        var result = Data()
        result.reserveCapacity(length)
        
        appendUInt32(magic, to: &result)
        appendUInt32(UInt32(length), to: &result)
        result.append(payload)
        
        return result
    }
    
    // MARK: - SuperBlob Assembly
    
    private static func assemble(
        entries: [Entry]
    ) throws -> Data {
        
        guard !entries.isEmpty else {
            throw IDEAdhocSuperBlobError.missingCodeDirectory
        }
        
        let headerSize = 12
        let indexSize = 8
        
        let (indexBytes, indexOverflow) =
        entries.count.multipliedReportingOverflow(by: indexSize)
        
        guard !indexOverflow else {
            throw IDEAdhocSuperBlobError.blobTooLarge
        }
        
        let (firstBlobOffset, headerOverflow) =
        headerSize.addingReportingOverflow(indexBytes)
        
        guard !headerOverflow else {
            throw IDEAdhocSuperBlobError.blobTooLarge
        }
        
        var offsets: [UInt32] = []
        var currentOffset = firstBlobOffset
        
        for entry in entries {
            guard currentOffset <= Int(UInt32.max) else {
                throw IDEAdhocSuperBlobError.blobTooLarge
            }
            
            offsets.append(UInt32(currentOffset))
            
            let paddedLength = try aligned(entry.blob.count, to: 4)
            
            let (nextOffset, overflow) =
            currentOffset.addingReportingOverflow(paddedLength)
            
            guard !overflow else {
                throw IDEAdhocSuperBlobError.blobTooLarge
            }
            
            currentOffset = nextOffset
        }
        
        guard currentOffset <= Int(UInt32.max) else {
            throw IDEAdhocSuperBlobError.blobTooLarge
        }
        
        var result = Data()
        result.reserveCapacity(currentOffset)
        
        // SuperBlob header
        appendUInt32(superBlobMagic, to: &result)
        appendUInt32(UInt32(currentOffset), to: &result)
        appendUInt32(UInt32(entries.count), to: &result)
        
        // Blob index table
        for (index, entry) in entries.enumerated() {
            appendUInt32(entry.slot, to: &result)
            appendUInt32(offsets[index], to: &result)
        }
        
        // Blob contents
        for entry in entries {
            result.append(entry.blob)
            
            let paddingCount =
            try aligned(entry.blob.count, to: 4)
            - entry.blob.count
            
            if paddingCount > 0 {
                result.append(
                    Data(repeating: 0, count: paddingCount)
                )
            }
        }
        
        guard result.count == currentOffset else {
            throw IDEAdhocSuperBlobError.invalidBlob
        }
        
        return result
    }
    
    // MARK: - Helpers
    
    private static func aligned(
        _ value: Int,
        to alignment: Int
    ) throws -> Int {
        
        guard alignment > 0 else {
            throw IDEAdhocSuperBlobError.invalidBlob
        }
        
        let remainder = value % alignment
        
        guard remainder != 0 else {
            return value
        }
        
        let (result, overflow) =
        value.addingReportingOverflow(alignment - remainder)
        
        guard !overflow else {
            throw IDEAdhocSuperBlobError.blobTooLarge
        }
        
        return result
    }
    
    private static func appendUInt32(
        _ value: UInt32,
        to data: inout Data
    ) {
        data.append(UInt8((value >> 24) & 0xFF))
        data.append(UInt8((value >> 16) & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8(value & 0xFF))
    }
    
    private static func readUInt32(
        _ data: Data,
        at offset: Int
    ) -> UInt32 {
        
        guard offset >= 0, offset + 4 <= data.count else {
            return 0
        }
        
        return
        (UInt32(data[offset]) << 24) |
        (UInt32(data[offset + 1]) << 16) |
        (UInt32(data[offset + 2]) << 8) |
        UInt32(data[offset + 3])
    }
}

// MARK: - DER Entitlements Builder

struct IDEAdhocDEREntitlementsBuilder {
    
    // MARK: - Constants
    
    static let blobMagic: UInt32 = 0xFADE7172
    
    private static let blobHeaderSize = 8
    private static let maximumDERSize = 16 * 1024 * 1024
    
    // MARK: - Result
    
    struct Result {
        /// Complete EntitlementDERBlob, including its 8-byte header.
        let blob: Data
        
        /// Raw DER payload without the EntitlementDERBlob header.
        let serializedDER: Data
        
        /// SHA-256 of the complete EntitlementDERBlob.
        let sha256: Data
    }
    
    // MARK: - Public API
    
    static func build(
        from xmlEntitlements: Data
    ) throws -> Result {
        
        let dictionary = try parseEntitlements(xmlEntitlements)
        
        let serializedDER: Data
        
        switch IDEAdhocDEREncoder.encode(dictionary) {
            
        case .success(let data):
            serializedDER = data
            
        case .failure(let error):
            print(
                "[AdhocSigning] DER encoding failed: "
                + error.localizedDescription
            )
            
            throw IDEAdhocDEREntitlementsError.serializationFailed
        }
        
        guard serializedDER.count <= maximumDERSize,
              serializedDER.first == 0x70 else {
            throw IDEAdhocDEREntitlementsError.invalidDER
        }
        
        let blob = try makeBlob(serializedDER)
        
        return Result(
            blob: blob,
            serializedDER: serializedDER,
            sha256: Data(SHA256.hash(data: blob))
        )
    }
    
    // MARK: - XML Parsing
    
    private static func parseEntitlements(
        _ data: Data
    ) throws -> [String: Any] {
        
        guard !data.isEmpty else {
            throw IDEAdhocDEREntitlementsError.invalidXML
        }
        
        var format = PropertyListSerialization.PropertyListFormat.xml
        
        let object: Any
        
        do {
            object = try PropertyListSerialization.propertyList(
                from: data,
                options: [],
                format: &format
            )
        } catch {
            throw IDEAdhocDEREntitlementsError.invalidXML
        }
        
        guard format == .xml,
              let dictionary = object as? [String: Any] else {
            throw IDEAdhocDEREntitlementsError.invalidXML
        }
        
        guard PropertyListSerialization.propertyList(
            dictionary,
            isValidFor: .xml
        ) else {
            throw IDEAdhocDEREntitlementsError.invalidXML
        }
        
        return dictionary
    }
    
    // MARK: - Blob Construction
    
    private static func makeBlob(
        _ serializedDER: Data
    ) throws -> Data {
        
        let (totalLength, overflow) =
        serializedDER.count.addingReportingOverflow(
            blobHeaderSize
        )
        
        guard !overflow,
              totalLength <= Int(UInt32.max) else {
            throw IDEAdhocDEREntitlementsError.invalidDER
        }
        
        var output = Data()
        output.reserveCapacity(totalLength)
        
        appendBigEndian(
            blobMagic,
            to: &output
        )
        
        appendBigEndian(
            UInt32(totalLength),
            to: &output
        )
        
        output.append(serializedDER)
        
        guard output.count == totalLength,
              readBigEndianUInt32(output, at: 0) == blobMagic,
              readBigEndianUInt32(output, at: 4) == UInt32(totalLength) else {
            throw IDEAdhocDEREntitlementsError.invalidDER
        }
        
        return output
    }
    
    // MARK: - Big Endian Helpers
    
    private static func appendBigEndian(
        _ value: UInt32,
        to data: inout Data
    ) {
        
        data.append(
            UInt8((value >> 24) & 0xFF)
        )
        
        data.append(
            UInt8((value >> 16) & 0xFF)
        )
        
        data.append(
            UInt8((value >> 8) & 0xFF)
        )
        
        data.append(
            UInt8(value & 0xFF)
        )
    }
    
    private static func readBigEndianUInt32(
        _ data: Data,
        at offset: Int
    ) -> UInt32 {
        
        guard offset >= 0,
              offset <= data.count - 4 else {
            return 0
        }
        
        return
        (UInt32(data[offset]) << 24)
        | (UInt32(data[offset + 1]) << 16)
        | (UInt32(data[offset + 2]) << 8)
        | UInt32(data[offset + 3])
    }
}


// MARK: - Errors

enum IDEAdhocDEREntitlementsError: LocalizedError {
    
    case invalidXML
    case invalidDER
    case serializerUnavailable
    case serializationFailed
    
    var errorDescription: String? {
        
        switch self {
            
        case .invalidXML:
            return "The XML entitlements are invalid."
            
        case .invalidDER:
            return "The generated DER entitlements are invalid."
            
        case .serializerUnavailable:
            return "The Apple DER entitlement serializer is unavailable."
            
        case .serializationFailed:
            return "DER entitlement serialization failed."
        }
    }
}

