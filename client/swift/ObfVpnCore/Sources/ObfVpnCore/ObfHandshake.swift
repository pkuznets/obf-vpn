import Darwin
import Foundation

/// HELLO/ACK — native/src/handshake.c
public enum ObfHandshake {
    public static let bytes = 16
    public static let ackExtendedBytes = 20
    /// Wire `proto_ver` в HELLO/ACK (native handshake.h).
    public static let protoVerWire1: UInt8 = 1
    public static let protoVerExtended: UInt8 = 2
    public static let msgHello: UInt8 = 1
    public static let msgAck: UInt8 = 2
    public static let msgNak: UInt8 = 3

    /// Bytes 12–15: same layout as native HELLO (`inet_pton` → wire octets). `0.0.0.0` → ask pool.
    public static func packHello(
        packetSize: UInt16,
        padMode: UInt8,
        port: UInt16,
        clientLocalIPForTail: String,
        protoVer: UInt8 = protoVerWire1
    ) -> Data {
        var o = [UInt8](repeating: 0, count: bytes)
        o[0] = 0x4f
        o[1] = 0x42
        o[2] = 0x46
        o[3] = 0x01
        o[4] = msgHello
        o[5] = protoVer
        o[6] = padMode
        o[7] = 0
        /* Big-endian на провод (как htons в C). Нельзя брать .bigEndian у UInt16 и потом >>8:
         * для 300 это давало 0x2c01 и байты 2c 01 вместо 01 2c. */
        o[8] = UInt8((UInt32(packetSize) >> 8) & 0xff)
        o[9] = UInt8(UInt32(packetSize) & 0xff)
        o[10] = UInt8((UInt32(port) >> 8) & 0xff)
        o[11] = UInt8(UInt32(port) & 0xff)
        var a = in_addr()
        if inet_pton(AF_INET, clientLocalIPForTail, &a) == 1 {
            withUnsafePointer(to: a.s_addr) { ptr in
                let b = UnsafeRawPointer(ptr).assumingMemoryBound(to: UInt8.self)
                o[12] = b[0]
                o[13] = b[1]
                o[14] = b[2]
                o[15] = b[3]
            }
        }
        return Data(o)
    }

    /// Dotted IPv4 from ACK bytes 12–15 (wire octets), or nil if absent / 0.0.0.0.
    public static func assignedIpv4String(fromAck buf: Data) -> String? {
        guard buf.count >= 16 else { return nil }
        let i = buf.startIndex
        let a = buf[i + 12], b = buf[i + 13], c = buf[i + 14], d = buf[i + 15]
        if a == 0 && b == 0 && c == 0 && d == 0 { return nil }
        return "\(a).\(b).\(c).\(d)"
    }

    /// Байты 16–19 расширенного ACK: IPv4 шлюза (TUN-сторона сервера) в порядке октетов на проводе.
    public static func gatewayIpv4String(fromExtendedAck buf: Data) -> String? {
        guard buf.count >= 20 else { return nil }
        let i = buf.startIndex
        let a = buf[i + 16], b = buf[i + 17], c = buf[i + 18], d = buf[i + 19]
        if a == 0 && b == 0 && c == 0 && d == 0 { return nil }
        return "\(a).\(b).\(c).\(d)"
    }

    public static func isAckMatching(_ buf: Data, packetSize: UInt16, padMode: UInt8, port: UInt16) -> Bool {
        guard buf.count >= 16 else { return false }
        let i = buf.startIndex
        let mag = (UInt32(buf[i]) << 24) | (UInt32(buf[i + 1]) << 16) | (UInt32(buf[i + 2]) << 8) | UInt32(buf[i + 3])
        guard mag == 0x4F42_4601 else { return false }
        let pv = buf[i + 5]
        guard buf[i + 4] == msgAck, pv == protoVerWire1 || pv == protoVerExtended else { return false }
        guard buf[i + 6] == padMode else { return false }
        let ps = (UInt16(buf[i + 8]) << 8) | UInt16(buf[i + 9])
        let pt = (UInt16(buf[i + 10]) << 8) | UInt16(buf[i + 11])
        return ps == packetSize && pt == port
    }

    public static func isNak(_ buf: Data) -> Bool {
        guard buf.count == bytes else { return false }
        let i = buf.startIndex
        let mag = (UInt32(buf[i]) << 24) | (UInt32(buf[i + 1]) << 16) | (UInt32(buf[i + 2]) << 8) | UInt32(buf[i + 3])
        return mag == 0x4F42_4601 && buf[i + 4] == msgNak
    }

    /// NAK byte 7 — как OBF_HS_NAK_* в native/src/handshake.h
    public static func nakReasonByte(_ buf: Data) -> UInt8? {
        guard buf.count >= 8 else { return nil }
        let i = buf.startIndex
        let mag = (UInt32(buf[i]) << 24) | (UInt32(buf[i + 1]) << 16) | (UInt32(buf[i + 2]) << 8) | UInt32(buf[i + 3])
        guard mag == 0x4F42_4601, buf[i + 4] == msgNak else { return nil }
        return buf[i + 7]
    }

    public static func describeNak(_ buf: Data) -> String {
        guard let b = nakReasonByte(buf) else { return "(not a NAK)" }
        switch b {
        case 1: return "NAK mismatch (packet_size / pad_mode / port или tunnel IP / pool)"
        case 2: return "NAK bad proto_ver"
        default: return "NAK reason=\(b)"
        }
    }

    /// Байты 8–11 в NAK — как `obf_hs_pack` на сервере: packet_size и port (big-endian).
    public static func nakServerEchoSummary(_ buf: Data) -> String? {
        guard isNak(buf), buf.count >= 12 else { return nil }
        let i = buf.startIndex
        let ps = (UInt16(buf[i + 8]) << 8) | UInt16(buf[i + 9])
        let port = (UInt16(buf[i + 10]) << 8) | UInt16(buf[i + 11])
        let pad = buf[i + 6]
        return
            "NAK: сервер ожидает packet_size=\(ps) pad_mode=\(pad) port=\(port) — в profile.json клиента выставь те же значения, либо на сервере убери жёсткий packet_size (режим negotiate по HELLO)."
    }

    public static func hex16(_ data: Data) -> String {
        data.prefix(bytes).map { String(format: "%02x", $0) }.joined()
    }
}
