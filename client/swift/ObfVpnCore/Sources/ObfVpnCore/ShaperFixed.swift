import Foundation

/// pad_mode=fixed — как native/src/shaper.c.
public enum ShaperFixed {
    public static func wireSize(packetSize: Int) -> Int { 4 + packetSize }

    public static func wrap(seq: UInt16, payload: Data, packetSize: Int) throws -> Data {
        guard payload.count <= packetSize else {
            throw NSError(domain: "ShaperFixed", code: 1, userInfo: [NSLocalizedDescriptionKey: "payload > packet_size"])
        }
        var out = [UInt8](repeating: 0, count: 4 + packetSize)
        let sb = seq.bigEndian
        out[0] = UInt8((sb >> 8) & 0xff)
        out[1] = UInt8(sb & 0xff)
        let rb = UInt16(payload.count).bigEndian
        out[2] = UInt8((rb >> 8) & 0xff)
        out[3] = UInt8(rb & 0xff)
        payload.withUnsafeBytes { src in
            guard let base = src.bindMemory(to: UInt8.self).baseAddress else { return }
            for i in 0 ..< payload.count { out[4 + i] = base[i] }
        }
        return Data(out)
    }

    public static func unwrap(wire: Data, packetSize: Int) throws -> (seq: UInt16, payload: Data) {
        let need = 4 + packetSize
        guard wire.count == need else {
            throw NSError(domain: "ShaperFixed", code: 2, userInfo: [NSLocalizedDescriptionKey: "bad wire len"])
        }
        let i = wire.startIndex
        let seq = (UInt16(wire[i]) << 8) | UInt16(wire[i + 1])
        let real = Int((UInt16(wire[i + 2]) << 8) | UInt16(wire[i + 3]))
        guard real <= packetSize else {
            throw NSError(domain: "ShaperFixed", code: 3, userInfo: [NSLocalizedDescriptionKey: "real_len"])
        }
        let pl = wire.subdata(in: 4 ..< (4 + real))
        return (seq, pl)
    }
}
