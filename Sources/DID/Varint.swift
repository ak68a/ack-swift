import Foundation

/// Unsigned varint encoding/decoding (used for multicodec prefixes in did:key)
enum Varint {
    /// Encode an unsigned integer as a varint
    static func encode(_ value: UInt) -> Data {
        var n = value
        var bytes = Data()
        while n >= 0x80 {
            bytes.append(UInt8(n & 0x7F) | 0x80)
            n >>= 7
        }
        bytes.append(UInt8(n))
        return bytes
    }

    /// Decode a varint from the start of data, returning (value, bytesRead)
    static func decode(_ data: Data) throws -> (value: UInt, bytesRead: Int) {
        var result: UInt = 0
        var shift: UInt = 0
        for (i, byte) in data.enumerated() {
            result |= UInt(byte & 0x7F) << shift
            if byte & 0x80 == 0 {
                return (result, i + 1)
            }
            shift += 7
            if shift > 63 {
                throw DIDError.decodingFailed
            }
        }
        throw DIDError.decodingFailed
    }
}
