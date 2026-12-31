
import Foundation
import CoreFoundation

enum IDEAdhocDEREncoder {
    
    // MARK: - Errors
    
    enum EncodingError: Error, LocalizedError {
        case emptyEntitlementKey
        case invalidInteger
        case unsupportedValueType(String)
        case invalidArrayElement(String)
        case invalidDER(String)
        case outputTooLarge
        case integerOverflow
        case nestingTooDeep
        
        var errorDescription: String? {
            switch self {
            case .emptyEntitlementKey:
                return "An entitlement key cannot be empty."
            case .invalidInteger:
                return "Negative or unsupported entitlement integers are not supported."
            case .unsupportedValueType(let type):
                return "Unsupported entitlement value type: \(type)."
            case .invalidArrayElement(let type):
                return "Unsupported entitlement array element: \(type)."
            case .invalidDER(let reason):
                return "Invalid DER entitlement data: \(reason)."
            case .outputTooLarge:
                return "The DER entitlement output is too large."
            case .integerOverflow:
                return "The DER integer exceeds the supported range."
            case .nestingTooDeep:
                return "The entitlement nesting depth is too large."
            }
        }
    }
    
    // MARK: - Constants
    
    private static let maximumOutputSize = 16 * 1024 * 1024
    private static let maximumNestingDepth = 64
    private static let octetStringTag: UInt8 = 0x04
    private static let applicationTag: UInt8 = 0x70
    private static let contextTag: UInt8 = 0xB0
    private static let sequenceTag: UInt8 = 0x30
    private static let integerTag: UInt8 = 0x02
    private static let booleanTag: UInt8 = 0x01
    private static let utf8StringTag: UInt8 = 0x0C
    
    // MARK: - Public API
    
    static func encode(
        _ entitlements: [String: Any]
    ) -> Swift.Result<Data, EncodingError> {
        
        switch encodeDictionary(
            entitlements,
            depth: 0
        ) {
        case .success(let encodedDictionary):
            
            var applicationContent = Data()
            
            let version = makeTLV(
                tag: integerTag,
                content: Data([0x01])
            )
            
            applicationContent.append(version)
            applicationContent.append(encodedDictionary)
            
            let result = makeTLV(
                tag: applicationTag,
                content: applicationContent
            )
            
            guard result.count <= maximumOutputSize else {
                return .failure(.outputTooLarge)
            }
            
            switch validate(result) {
            case .success:
                return .success(result)
                
            case .failure(let error):
                return .failure(error)
            }
            
        case .failure(let error):
            return .failure(error)
        }
    }
    
    // MARK: - Dictionary Encoding
    
    private static func encodeDictionary(
        _ dictionary: [String: Any],
        depth: Int
    ) -> Swift.Result<Data, EncodingError> {
        
        guard depth <= maximumNestingDepth else {
            return .failure(.nestingTooDeep)
        }
        
        var entries = Data()
        
        for key in dictionary.keys.sorted(by: {
            Array($0.utf8).lexicographicallyPrecedes(
                Array($1.utf8)
            )
        }) {
            guard !key.isEmpty else {
                return .failure(.emptyEntitlementKey)
            }
            
            guard let value = dictionary[key] else {
                return .failure(
                    .invalidDER("Missing entitlement value.")
                )
            }
            
            let encodedKey = makeTLV(
                tag: utf8StringTag,
                content: Data(key.utf8)
            )
            
            switch encodeValue(
                value,
                depth: depth + 1
            ) {
                
            case .success(let encodedValue):
                
                var pairContent = Data()
                pairContent.append(encodedKey)
                pairContent.append(encodedValue)
                
                let pair = makeTLV(
                    tag: sequenceTag,
                    content: pairContent
                )
                
                let (newCount, overflow) =
                entries.count.addingReportingOverflow(pair.count)
                
                guard !overflow,
                      newCount <= maximumOutputSize else {
                    return .failure(.outputTooLarge)
                }
                
                entries.append(pair)
                
            case .failure(let error):
                return .failure(error)
            }
        }
        
        return .success(
            makeTLV(
                tag: contextTag,
                content: entries
            )
        )
    }
    
    // MARK: - Value Encoding
    
    private static func encodeValue(
        _ value: Any,
        depth: Int
    ) -> Swift.Result<Data, EncodingError> {
        
        guard depth <= maximumNestingDepth else {
            return .failure(.nestingTooDeep)
        }
        
        if let number = value as? NSNumber {
            return encodeNumber(number)
        }
        if let data = value as? Data {
            return .success(
                makeTLV(
                    tag: octetStringTag,
                    content: data
                )
            )
        }
        if let string = value as? String {
            return .success(
                makeTLV(
                    tag: utf8StringTag,
                    content: Data(string.utf8)
                )
            )
        }
        
        if let dictionary = value as? [String: Any] {
            return encodeDictionary(
                dictionary,
                depth: depth
            )
        }
        
        if let array = value as? [Any] {
            
            var content = Data()
            
            for element in array {
                
                switch encodeValue(
                    element,
                    depth: depth + 1
                ) {
                    
                case .success(let encoded):
                    
                    let (newCount, overflow) =
                    content.count.addingReportingOverflow(
                        encoded.count
                    )
                    
                    guard !overflow,
                          newCount <= maximumOutputSize else {
                        return .failure(.outputTooLarge)
                    }
                    
                    content.append(encoded)
                    
                case .failure(let error):
                    
                    return .failure(
                        .invalidArrayElement(
                            String(describing: type(of: element))
                            + ": "
                            + error.localizedDescription
                        )
                    )
                }
            }
            
            return .success(
                makeTLV(
                    tag: sequenceTag,
                    content: content
                )
            )
        }
        
        return .failure(
            .unsupportedValueType(
                String(describing: type(of: value))
            )
        )
    }
    
    // MARK: - Number Encoding
    
    private static func encodeNumber(
        _ number: NSNumber
    ) -> Swift.Result<Data, EncodingError> {
        
        if CFGetTypeID(number) == CFBooleanGetTypeID() {
            return .success(
                makeTLV(
                    tag: booleanTag,
                    content: Data([
                        number.boolValue ? 0xFF : 0x00
                    ])
                )
            )
        }
        
        let type = String(cString: number.objCType)
        
        guard ["c", "s", "i", "l", "q",
               "C", "S", "I", "L", "Q"].contains(type) else {
            return .failure(.invalidInteger)
        }
        
        let value = number.int64Value
        
        return .success(makeInteger(value))
    }
    
    private static func makeInteger(
        _ value: Int64
    ) -> Data {
        
        var bytes = [UInt8]()
        
        var remaining = UInt64(bitPattern: value)
        
        repeat {
            bytes.insert(
                UInt8(remaining & 0xFF),
                at: 0
            )
            
            remaining >>= 8
            
        } while (remaining != 0 && value >= 0)
        || (bytes.first.map { $0 & 0x80 == 0 } == false
            && value < 0)
        
        return makeTLV(
            tag: integerTag,
            content: Data(bytes)
        )
    }
    
    // MARK: - TLV Encoding
    
    private static func makeTLV(
        tag: UInt8,
        content: Data
    ) -> Data {
        
        var result = Data()
        
        result.append(tag)
        result.append(encodeLength(content.count))
        result.append(content)
        
        return result
    }
    
    // MARK: - Length Encoding
    
    private static func encodeLength(
        _ length: Int
    ) -> Data {
        
        if length < 0x80 {
            return Data([UInt8(length)])
        }
        
        var value = length
        var bytes = [UInt8]()
        
        while value > 0 {
            bytes.insert(
                UInt8(value & 0xFF),
                at: 0
            )
            
            value >>= 8
        }
        
        var result = Data()
        
        result.append(0x80 | UInt8(bytes.count))
        result.append(contentsOf: bytes)
        
        return result
    }
    
    // MARK: - Structural Validation
    
    private static func validate(
        _ data: Data
    ) -> Swift.Result<Void, EncodingError> {
        
        guard data.count >= 7,
              data[0] == applicationTag else {
            return .failure(
                .invalidDER("Invalid application tag.")
            )
        }
        
        let applicationLength: (value: Int, nextIndex: Int)
        
        switch readLength(data, at: 1) {
        case .success(let value):
            applicationLength = value
        case .failure(let error):
            return .failure(error)
        }
        
        var cursor = applicationLength.nextIndex
        
        guard applicationLength.value == data.count - cursor else {
            return .failure(
                .invalidDER("Invalid application length.")
            )
        }
        
        // Version INTEGER
        
        guard cursor < data.count,
              data[cursor] == integerTag else {
            return .failure(
                .invalidDER("Missing version INTEGER.")
            )
        }
        
        cursor += 1
        
        let versionLength: (value: Int, nextIndex: Int)
        
        switch readLength(data, at: cursor) {
        case .success(let value):
            versionLength = value
        case .failure(let error):
            return .failure(error)
        }
        
        cursor = versionLength.nextIndex
        
        guard versionLength.value == 1,
              cursor < data.count,
              data[cursor] == 0x01 else {
            return .failure(
                .invalidDER("Invalid version value.")
            )
        }
        
        cursor += 1
        
        // Entitlement dictionary
        
        guard cursor < data.count,
              data[cursor] == contextTag else {
            return .failure(
                .invalidDER("Missing entitlement container.")
            )
        }
        
        cursor += 1
        
        let containerLength: (value: Int, nextIndex: Int)
        
        switch readLength(data, at: cursor) {
        case .success(let value):
            containerLength = value
        case .failure(let error):
            return .failure(error)
        }
        
        cursor = containerLength.nextIndex
        
        guard containerLength.value == data.count - cursor else {
            return .failure(
                .invalidDER("Invalid entitlement container length.")
            )
        }
        
        return validateDictionaryContent(
            data,
            from: cursor,
            to: data.count
        )
    }
    
    // MARK: - Dictionary Validation
    
    private static func validateDictionaryContent(
        _ data: Data,
        from start: Int,
        to end: Int
    ) -> Swift.Result<Void, EncodingError> {
        
        guard start >= 0,
              start <= end,
              end <= data.count else {
            return .failure(
                .invalidDER("Invalid dictionary boundary.")
            )
        }
        
        var cursor = start
        var previousKey: String?
        
        while cursor < end {
            
            guard data[cursor] == sequenceTag else {
                return .failure(
                    .invalidDER("Invalid dictionary entry.")
                )
            }
            
            cursor += 1
            
            let pairLength: (value: Int, nextIndex: Int)
            
            switch readLength(data, at: cursor) {
            case .success(let value):
                pairLength = value
            case .failure(let error):
                return .failure(error)
            }
            
            cursor = pairLength.nextIndex
            
            guard pairLength.value <= end - cursor else {
                return .failure(
                    .invalidDER("Dictionary entry exceeds its container.")
                )
            }
            
            let pairEnd = cursor + pairLength.value
            
            guard cursor < pairEnd,
                  data[cursor] == utf8StringTag else {
                return .failure(
                    .invalidDER("Invalid dictionary key.")
                )
            }
            
            cursor += 1
            
            let keyLength: (value: Int, nextIndex: Int)
            
            switch readLength(data, at: cursor) {
            case .success(let value):
                keyLength = value
            case .failure(let error):
                return .failure(error)
            }
            
            cursor = keyLength.nextIndex
            
            guard keyLength.value > 0,
                  keyLength.value <= pairEnd - cursor else {
                return .failure(
                    .invalidDER("Invalid dictionary key length.")
                )
            }
            
            let keyEnd = cursor + keyLength.value
            
            let keyData = data.subdata(
                in: cursor..<keyEnd
            )
            
            guard let key = String(
                data: keyData,
                encoding: .utf8
            ) else {
                return .failure(
                    .invalidDER("Invalid dictionary key encoding.")
                )
            }
            
            if let previousKey {
                guard previousKey < key else {
                    return .failure(
                        .invalidDER("Dictionary keys are not strictly sorted.")
                    )
                }
            }
            
            previousKey = key
            cursor = keyEnd
            
            switch validateValue(
                data,
                at: cursor,
                limit: pairEnd,
                depth: 0
            ) {
            case .success(let next):
                cursor = next
            case .failure(let error):
                return .failure(error)
            }
            
            guard cursor == pairEnd else {
                return .failure(
                    .invalidDER("Dictionary entry contains extra data.")
                )
            }
        }
        
        return .success(())
    }
    
    // MARK: - Value Validation
    
    private static func validateValue(
        _ data: Data,
        at start: Int,
        limit: Int,
        depth: Int
    ) -> Swift.Result<Int, EncodingError> {
        
        guard depth <= maximumNestingDepth else {
            return .failure(.nestingTooDeep)
        }
        
        guard start >= 0,
              start < limit,
              limit <= data.count else {
            return .failure(
                .invalidDER("Invalid value boundary.")
            )
        }
        
        let tag = data[start]
        
        let lengthResult: (value: Int, nextIndex: Int)
        
        switch readLength(data, at: start + 1) {
        case .success(let value):
            lengthResult = value
        case .failure(let error):
            return .failure(error)
        }
        
        let contentStart = lengthResult.nextIndex
        
        guard contentStart <= limit,
              lengthResult.value <= limit - contentStart else {
            return .failure(
                .invalidDER("Value exceeds its parent sequence.")
            )
        }
        
        let end = contentStart + lengthResult.value
        
        switch tag {
            
        case utf8StringTag:
            
            let value = data.subdata(
                in: contentStart..<end
            )
            
            guard String(data: value, encoding: .utf8) != nil else {
                return .failure(
                    .invalidDER("Invalid UTF-8 value.")
                )
            }
            
        case booleanTag:
            
            guard lengthResult.value == 1,
                  contentStart < end,
                  data[contentStart] == 0x00 ||
                    data[contentStart] == 0xFF else {
                return .failure(
                    .invalidDER("Invalid DER Boolean.")
                )
            }
            
        case integerTag:
            
            guard lengthResult.value > 0 else {
                return .failure(
                    .invalidDER("Invalid DER Integer.")
                )
            }
            
            if lengthResult.value > 1 {
                
                let first = data[contentStart]
                let second = data[contentStart + 1]
                
                let positiveRedundancy =
                first == 0x00 && (second & 0x80) == 0
                
                let negativeRedundancy =
                first == 0xFF && (second & 0x80) != 0
                
                guard !positiveRedundancy,
                      !negativeRedundancy else {
                    return .failure(
                        .invalidDER("Non-minimal DER Integer.")
                    )
                }
                
                guard first & 0x80 == 0 else {
                    return .failure(
                        .invalidDER("Negative entitlement integers are not supported.")
                    )
                }
            } else if data[contentStart] & 0x80 != 0 {
                return .failure(
                    .invalidDER("Negative entitlement integers are not supported.")
                )
            }
            
        case contextTag:
            
            switch validateDictionaryContent(
                data,
                from: contentStart,
                to: end
            ) {
            case .success:
                break
            case .failure(let error):
                return .failure(error)
            }
            
        case sequenceTag:
            
            var nestedCursor = contentStart
            
            while nestedCursor < end {
                
                switch validateValue(
                    data,
                    at: nestedCursor,
                    limit: end,
                    depth: depth + 1
                ) {
                case .success(let next):
                    nestedCursor = next
                case .failure(let error):
                    return .failure(error)
                }
            }
            
            guard nestedCursor == end else {
                return .failure(
                    .invalidDER("Invalid nested sequence.")
                )
            }
        case octetStringTag:
            break
        default:
            
            return .failure(
                .invalidDER("Unsupported DER value tag.")
            )
        }
        
        return .success(end)
    }
    
    // MARK: - Length Reader
    
    private static func readLength(
        _ data: Data,
        at index: Int
    ) -> Swift.Result<(value: Int, nextIndex: Int), EncodingError> {
        
        guard index >= 0,
              index < data.count else {
            return .failure(
                .invalidDER("Missing DER length.")
            )
        }
        
        let first = data[index]
        
        if first < 0x80 {
            return .success((
                value: Int(first),
                nextIndex: index + 1
            ))
        }
        
        let byteCount = Int(first & 0x7F)
        
        guard byteCount > 0,
              byteCount <= MemoryLayout<Int>.size,
              byteCount <= data.count - index - 1 else {
            return .failure(
                .invalidDER("Invalid DER length encoding.")
            )
        }
        
        let contentStart = index + 1
        
        guard data[contentStart] != 0 else {
            return .failure(
                .invalidDER("Non-minimal DER length.")
            )
        }
        
        var result = 0
        var cursor = contentStart
        
        for _ in 0..<byteCount {
            
            let (multiplied, overflow1) =
            result.multipliedReportingOverflow(by: 256)
            
            let (added, overflow2) =
            multiplied.addingReportingOverflow(
                Int(data[cursor])
            )
            
            guard !overflow1,
                  !overflow2 else {
                return .failure(.integerOverflow)
            }
            
            result = added
            cursor += 1
        }
        
        guard result >= 0x80 else {
            return .failure(
                .invalidDER("Long-form length used unnecessarily.")
            )
        }
        
        return .success((
            value: result,
            nextIndex: cursor
        ))
    }
}
