import Foundation
import CoreFoundation

public indirect enum PropertyListValue: Sendable, Equatable {
    case string(String)
    case data(Data)
    case integer(Int64)
    case real(Double)
    case boolean(Bool)
    case date(Date)
    case array([PropertyListValue])
    case dictionary([String: PropertyListValue])

    public var foundationObject: Any {
        switch self {
        case .string(let value): value
        case .data(let value): value
        case .integer(let value): NSNumber(value: value)
        case .real(let value): NSNumber(value: value)
        case .boolean(let value): NSNumber(value: value)
        case .date(let value): value
        case .array(let values): values.map(\.foundationObject)
        case .dictionary(let values): values.mapValues(\.foundationObject)
        }
    }

    public init?(foundationObject: Any) {
        switch foundationObject {
        case let value as String:
            self = .string(value)
        case let value as Data:
            self = .data(value)
        case let value as Date:
            self = .date(value)
        case let value as NSNumber where CFGetTypeID(value) == CFBooleanGetTypeID():
            self = .boolean(value.boolValue)
        case let value as NSNumber:
            if ["f", "d"].contains(String(cString: value.objCType)) {
                self = .real(value.doubleValue)
            } else {
                self = .integer(value.int64Value)
            }
        case let values as [Any]:
            var converted: [PropertyListValue] = []
            for value in values {
                guard let item = PropertyListValue(foundationObject: value) else { return nil }
                converted.append(item)
            }
            self = .array(converted)
        case let values as [String: Any]:
            var converted: [String: PropertyListValue] = [:]
            for (key, value) in values {
                guard let item = PropertyListValue(foundationObject: value) else { return nil }
                converted[key] = item
            }
            self = .dictionary(converted)
        default:
            return nil
        }
    }
}
