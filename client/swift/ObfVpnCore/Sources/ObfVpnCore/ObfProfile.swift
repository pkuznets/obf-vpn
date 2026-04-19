import Foundation

/// Подмножество profile.json (совместимо с native/src/profile.h).
public struct ObfProfile: Codable {
    /// Как `OBF_PROFILE_DEFAULT_CLIENT_PACKET_PROPOSAL` в native/profile.h.
    public static let defaultClientHelloPacketSize = 1200

    public var mode: String
    public var localIP: String
    public var peerIP: String
    public var server: String
    public var port: Int
    /// В JSON можно `0` или опустить ключ: для клиента это «до HELLO» → в wire идёт `defaultClientHelloPacketSize`.
    public var packetSize: Int
    public var padMode: String
    /// Имена/адреса для обхода туннеля (как `direct_hosts` в native); на iOS → excludedRoutes.
    public var directHosts: [String]?
    /// Как `disable_ipv6` в native: на iOS — не вести IPv6 через Packet Tunnel (см. `NEIPv6Settings`).
    public var disableIpv6: Bool

    public enum CodingKeys: String, CodingKey {
        case mode
        case localIP = "local_ip"
        case peerIP = "peer_ip"
        case server
        case port
        case packetSize = "packet_size"
        case padMode = "pad_mode"
        case directHosts = "direct_hosts"
        case disableIpv6 = "disable_ipv6"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mode = try c.decode(String.self, forKey: .mode)
        localIP = try c.decodeIfPresent(String.self, forKey: .localIP) ?? "0.0.0.0"
        peerIP = try c.decodeIfPresent(String.self, forKey: .peerIP) ?? "0.0.0.0"
        server = try c.decode(String.self, forKey: .server)
        port = try c.decode(Int.self, forKey: .port)
        packetSize = try c.decodeIfPresent(Int.self, forKey: .packetSize) ?? 0
        padMode = try c.decode(String.self, forKey: .padMode)
        directHosts = try c.decodeIfPresent([String].self, forKey: .directHosts)
        disableIpv6 = try c.decodeIfPresent(Bool.self, forKey: .disableIpv6) ?? false
    }

    public init(
        mode: String,
        localIP: String = "0.0.0.0",
        peerIP: String = "0.0.0.0",
        server: String,
        port: Int,
        packetSize: Int = 0,
        padMode: String,
        directHosts: [String]? = nil,
        disableIpv6: Bool = false
    ) {
        self.mode = mode
        self.localIP = localIP
        self.peerIP = peerIP
        self.server = server
        self.port = port
        self.packetSize = packetSize
        self.padMode = padMode
        self.directHosts = directHosts
        self.disableIpv6 = disableIpv6
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(mode, forKey: .mode)
        try c.encode(localIP, forKey: .localIP)
        try c.encode(peerIP, forKey: .peerIP)
        try c.encode(server, forKey: .server)
        try c.encode(port, forKey: .port)
        try c.encode(packetSize, forKey: .packetSize)
        try c.encode(padMode, forKey: .padMode)
        try c.encodeIfPresent(directHosts, forKey: .directHosts)
        try c.encode(disableIpv6, forKey: .disableIpv6)
    }

    public static func parse(jsonData: Data) throws -> ObfProfile {
        try JSONDecoder().decode(ObfProfile.self, from: jsonData)
    }

    public var isPadFixed: Bool { padMode == "fixed" }
    /// PAD_FIXED = 0 в native (enum).
    public var padModeWire: UInt8 { 0 }

    /// Размер кадра для HELLO / шейпера / MTU на клиенте (`0` в JSON → предложение по умолчанию, как в native).
    public var clientWirePacketSize: Int {
        guard mode == "client" else { return packetSize }
        return packetSize == 0 ? Self.defaultClientHelloPacketSize : packetSize
    }

    public func validateClient() throws {
        guard mode == "client" else {
            throw NSError(domain: "ObfProfile", code: 1, userInfo: [NSLocalizedDescriptionKey: "Нужен mode=client"])
        }
        guard isPadFixed else {
            throw NSError(domain: "ObfProfile", code: 2, userInfo: [NSLocalizedDescriptionKey: "Поддержан только pad_mode=fixed"])
        }
        let w = clientWirePacketSize
        guard w >= 64, w <= 65531, port > 0, port <= 65535 else {
            throw NSError(domain: "ObfProfile", code: 3, userInfo: [NSLocalizedDescriptionKey: "packet_size / port вне диапазона"])
        }
    }
}
