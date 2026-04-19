import Foundation

/// pad_mode=fixed — как native/src/shaper.c.
public enum ShaperFixed {
    public static func wireSize(packetSize: Int) -> Int { 4 + packetSize }

    public static func wrap(seq: UInt16, payload: Data, packetSize: Int) throws -> Data {
        guard payload.count <= packetSize else {
            throw NSError(domain: "ShaperFixed", code: 1, userInfo: [NSLocalizedDescriptionKey: "payload > packet_size"])
        }
        var out = [UInt8](repeating: 0, count: 4 + packetSize)
        /* Нельзя брать .bigEndian у UInt16 и потом >>8: на ARM64 это инвертирует байты.
         * Например, для 66 (0x0042): UInt16(66).bigEndian = 0x4200, и (0x4200 >> 8) = 0x42,
         * а (0x4200 & 0xFF) = 0x00 — на провод идёт [0x42, 0x00] = 16896 вместо [0x00, 0x42].
         * Правильно: UInt32-сдвиг напрямую (см. ObfHandshake.packHello). */
        out[0] = UInt8((UInt32(seq) >> 8) & 0xff)
        out[1] = UInt8(UInt32(seq) & 0xff)
        out[2] = UInt8((UInt32(payload.count) >> 8) & 0xff)
        out[3] = UInt8(UInt32(payload.count) & 0xff)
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
