import Darwin
import Foundation
import Network
import NetworkExtension
import OSLog

private let obfTunnelLog = Logger(subsystem: "myvpn.app.ObfVpn", category: "tunnel")

/// Packet Tunnel: HELLO → UDP (fixed shaper) ↔ TUN packetFlow.
final class PacketTunnelProvider: NEPacketTunnelProvider {

    /// `startTunnel` / `setTunnelNetworkSettings` completion — на **main** (требование NE на части версий iOS).
    private static func callStartCompletion(_ handler: @escaping (Error?) -> Void, _ error: Error?) {
        if Thread.isMainThread {
            handler(error)
        } else {
            DispatchQueue.main.async {
                handler(error)
            }
        }
    }

    private static func callVoidCompletion(_ handler: @escaping () -> Void) {
        if Thread.isMainThread {
            handler()
        } else {
            DispatchQueue.main.async {
                handler()
            }
        }
    }

    private static func requireValidClientIPv4(_ label: String, _ s: String) throws {
        var a = in_addr()
        guard inet_pton(AF_INET, s, &a) == 1 else {
            throw NSError(domain: "ObfVpn", code: 11,
                          userInfo: [NSLocalizedDescriptionKey: "Некорректный IPv4 (\(label)): \(s)"])
        }
        if a.s_addr == 0 {
            throw NSError(domain: "ObfVpn", code: 12,
                          userInfo: [NSLocalizedDescriptionKey: "Пустой IPv4 0.0.0.0 недопустим для \(label) после HELLO"])
        }
    }

    private let work = DispatchQueue(label: "obfvpn.tunnel")
    /// Очередь только для `NWConnection` (HELLO/UDP). Нельзя использовать `work`: `startTunnelLocked`
    /// уже выполняется на `work`, иначе `NWConnection.stateUpdateHandler` никогда не отработает — deadlock.
    private let nwHello = DispatchQueue(label: "obfvpn.nw.hello", qos: .userInitiated)
    private var udp: NWConnection?
    private var running = false
    private var seq: UInt16 = 0
    private var profile: ObfProfile?
    private var loggedFirstTunOut = false
    private var loggedFirstUdpIn = false

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        obfTunnelLog.info("startTunnel invoked")
        work.async { [weak self] in
            guard let self else {
                Self.callStartCompletion(completionHandler, NSError(domain: "ObfVpn", code: -1,
                    userInfo: [NSLocalizedDescriptionKey: "Туннель остановлен"]))
                return
            }
            do {
                try self.startTunnelLocked(options: options, completionHandler: completionHandler)
            } catch {
                obfTunnelLog.error("startTunnel failed: \(error.localizedDescription, privacy: .public)")
                Self.callStartCompletion(completionHandler, error)
            }
        }
    }

    private func startTunnelLocked(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) throws {
        loggedFirstTunOut = false
        loggedFirstUdpIn = false

        guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
              let dict = proto.providerConfiguration else {
            obfTunnelLog.error("missing providerConfiguration")
            throw NSError(domain: "ObfVpn", code: 1, userInfo: [NSLocalizedDescriptionKey: "Нет providerConfiguration"])
        }
        let raw: Data
        if let d = dict["profileJSON"] as? Data {
            raw = d
        } else if let nd = dict["profileJSON"] as? NSData {
            raw = nd as Data
        } else {
            throw NSError(domain: "ObfVpn", code: 1, userInfo: [NSLocalizedDescriptionKey: "Нет profileJSON"])
        }

        var prof = try ObfProfile.parse(jsonData: raw)
        try prof.validateClient()

        obfTunnelLog.info(
            "profile server=\(prof.server, privacy: .public) port=\(prof.port, privacy: .public) local=\(prof.localIP, privacy: .public) peer=\(prof.peerIP, privacy: .public) packet_size_wire=\(prof.clientWirePacketSize, privacy: .public)"
        )

        let wantHandshakeBeforeSettings =
            (prof.localIP == "0.0.0.0" || prof.peerIP == "0.0.0.0")

        if wantHandshakeBeforeSettings {
            /*
             * Только discovery: тот же NWConnection после setTunnelNetworkSettings часто
             * залипает в path migration → receive для данных не приходит. Закрываем conn;
             * второй HELLO — уже после маршрутов (см. completion ниже).
             */
            obfTunnelLog.info("HELLO discovery (dynamic tunnel IPv4) before setTunnelNetworkSettings")
            try ObfUdpHandshake.runHelloDiscovery(profile: &prof, nwConnectionQueue: nwHello)
            obfTunnelLog.info(
                "HELLO discovery ok local_ip=\(prof.localIP, privacy: .public) peer_ip=\(prof.peerIP, privacy: .public)"
            )
        }

        profile = prof

        try Self.requireValidClientIPv4("local_ip", prof.localIP)
        try Self.requireValidClientIPv4("peer_ip", prof.peerIP)

        /*
         * MTU туннеля = max размер IP-датаграммы, которую шейпер кладёт в один UDP-кадр
         * (как native: tun_open(..., p->packet_size, ...)). Нельзя ставить больше packet_size:
         * иначе ядро отдаёт в packetFlow пакеты > packet_size → ShaperFixed.wrap падает и трафик пропадает.
         */
        let mtu = NSNumber(value: prof.clientWirePacketSize)
        let ipv4 = NEIPv4Settings(addresses: [prof.localIP], subnetMasks: ["255.255.255.255"])
        /*
         * Полный туннель: два default-маршрута /1 (как split в native/setup.c для Linux-клиента),
         * а не один `NEIPv4Route.default()`. На iOS связка default + excludedRoutes к VPN-серверу
         * и DNS часто даёт «подключено», но трафик не уходит в utun / ломается порядок маршрутов.
         */
        ipv4.includedRoutes = [
            NEIPv4Route(destinationAddress: "0.0.0.0", subnetMask: "128.0.0.0"),
            NEIPv4Route(destinationAddress: "128.0.0.0", subnetMask: "128.0.0.0"),
        ]
        /* Иначе default-маршрут уводит и трафик к VPN-серверу в utun — NWConnection «висит», интернета нет. */
        var excluded = Self.excludedIPv4Routes(for: prof)
        /* DNS-резолверы из dnsSettings — вне туннеля (аналог bypass resolv в native/setup.c). */
        let dnsExcluded = Self.excludedRoutesForDNSServers(["1.1.1.1", "8.8.8.8"])
        var seenDest = Set(excluded.map(\.destinationAddress))
        for r in dnsExcluded where seenDest.insert(r.destinationAddress).inserted {
            excluded.append(r)
        }
        ipv4.excludedRoutes = excluded
        obfTunnelLog.info("mtu=\(prof.clientWirePacketSize, privacy: .public) excludedRoutes count=\(excluded.count, privacy: .public)")
        if excluded.isEmpty {
            obfTunnelLog.error("excludedRoutes пуст — трафик к VPN-серверу может уйти в utun и оборвать интернет")
        }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: prof.peerIP)
        settings.mtu = mtu
        settings.ipv4Settings = ipv4
        settings.dnsSettings = NEDNSSettings(servers: ["1.1.1.1", "8.8.8.8"])
        /*
         * `disable_ipv6` в JSON на iOS не маппим в NEIPv6Settings: комбинации маршрутов легко дают падение Extension
         * при setTunnelNetworkSettings на части прошивок. Резолв IPv4 для excludedRoutes (см. resolveAllIPv4) важнее.
         */
        settings.ipv6Settings = nil

        DispatchQueue.main.async { [weak self] in
            guard let self else {
                Self.callStartCompletion(completionHandler, NSError(domain: "ObfVpn", code: -1,
                    userInfo: [NSLocalizedDescriptionKey: "Туннель остановлен"]))
                return
            }
            self.setTunnelNetworkSettings(settings) { err in
                if let err {
                    obfTunnelLog.error("setTunnelNetworkSettings: \(err.localizedDescription, privacy: .public)")
                    Self.callStartCompletion(completionHandler, err)
                    return
                }
                obfTunnelLog.info("setTunnelNetworkSettings ok, starting pumps / HELLO")
                let p = prof
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    guard let self else {
                        Self.callStartCompletion(completionHandler, NSError(domain: "ObfVpn", code: -1,
                            userInfo: [NSLocalizedDescriptionKey: "Туннель остановлен"]))
                        return
                    }
                    do {
                        if wantHandshakeBeforeSettings {
                            var mut = p
                            obfTunnelLog.info("HELLO data path after setTunnelNetworkSettings (new NWConnection)")
                            self.udp = try ObfUdpHandshake.runHello(profile: &mut, nwConnectionQueue: self.nwHello)
                            self.profile = mut
                            obfTunnelLog.info(
                                "HELLO data ok local_ip=\(mut.localIP, privacy: .public) peer_ip=\(mut.peerIP, privacy: .public)"
                            )
                            self.work.async {
                                self.running = true
                                self.seq = 0
                                obfTunnelLog.info("pumps started (dynamic tunnel IPv4 path)")
                                self.pumpTun(profile: mut)
                                self.pumpUdp(profile: mut)
                                Self.callStartCompletion(completionHandler, nil)
                            }
                        } else {
                            var mut = p
                            obfTunnelLog.info("HELLO after setTunnelNetworkSettings (static tunnel IPv4)")
                            self.udp = try ObfUdpHandshake.runHello(profile: &mut, nwConnectionQueue: self.nwHello)
                            self.profile = mut
                            obfTunnelLog.info(
                                "HELLO ok local_ip=\(mut.localIP, privacy: .public) peer_ip=\(mut.peerIP, privacy: .public)"
                            )
                            self.work.async {
                                self.running = true
                                self.seq = 0
                                obfTunnelLog.info("pumps started")
                                self.pumpTun(profile: mut)
                                self.pumpUdp(profile: mut)
                                Self.callStartCompletion(completionHandler, nil)
                            }
                        }
                    } catch {
                        obfTunnelLog.error("post-settings HELLO/pumps: \(error.localizedDescription, privacy: .public)")
                        Self.callStartCompletion(completionHandler, error)
                    }
                }
            }
        }
    }

    private func pumpTun(profile: ObfProfile) {
        guard running else { return }
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self, self.running else { return }
            self.work.async {
                guard self.running else { return }
                autoreleasepool {
                    for (idx, packet) in packets.enumerated() {
                        guard idx < protocols.count else { break }
                        let currentSeq = self.seq
                        self.seq &+= 1
                        do {
                            let wire = try ShaperFixed.wrap(seq: currentSeq, payload: packet, packetSize: profile.clientWirePacketSize)
                            if !self.loggedFirstTunOut {
                                self.loggedFirstTunOut = true
                                obfTunnelLog.info("first TUN→UDP packet wireBytes=\(wire.count, privacy: .public)")
                            }
                            self.udp?.send(content: wire, contentContext: .defaultMessage, isComplete: true,
                                           completion: .contentProcessed { _ in })
                        } catch {
                            obfTunnelLog.error("ShaperFixed.wrap failed len=\(packet.count, privacy: .public) ps=\(profile.clientWirePacketSize, privacy: .public): \(String(describing: error), privacy: .public)")
                        }
                    }
                }
                self.pumpTun(profile: profile)
            }
        }
    }

    private func pumpUdp(profile: ObfProfile) {
        guard running else { return }
        let need = ShaperFixed.wireSize(packetSize: profile.clientWirePacketSize)
        udp?.receive(minimumIncompleteLength: need, maximumLength: 65535) { [weak self] data, _, _, recvError in
            guard let self else { return }
            self.work.async {
                guard self.running else { return }
                if let recvError {
                    /* Соединение упало (не наш stopTunnel — там running=false раньше). */
                    obfTunnelLog.error("UDP recv error — cancelling tunnel: \(recvError, privacy: .public)")
                    self.running = false
                    self.cancelTunnelWithError(recvError)
                    return
                }
                autoreleasepool {
                    if let data, !data.isEmpty {
                        if data.count == ObfHandshake.bytes || data.count == ObfHandshake.ackExtendedBytes {
                            /* игнорируем повторный ACK и прочий HS-подобный мусор */
                        } else if let (_, payload) = try? ShaperFixed.unwrap(wire: data, packetSize: profile.clientWirePacketSize) {
                            if !self.loggedFirstUdpIn {
                                self.loggedFirstUdpIn = true
                                obfTunnelLog.info("first UDP→TUN payloadBytes=\(payload.count, privacy: .public)")
                            }
                            let proto: NSNumber = (payload.first.map { ($0 >> 4) == 4 } ?? true) ? NSNumber(value: AF_INET) : NSNumber(value: AF_INET6)
                            self.packetFlow.writePackets([payload], withProtocols: [proto])
                        } else {
                            obfTunnelLog.debug("UDP recv wireBytes=\(data.count, privacy: .public) unwrap skipped")
                        }
                    }
                }
                self.pumpUdp(profile: profile)
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        obfTunnelLog.info("stopTunnel reason=\(String(describing: reason), privacy: .public)")
        work.async { [weak self] in
            self?.running = false
            self?.udp?.cancel()
            self?.udp = nil
            Self.callVoidCompletion(completionHandler)
        }
    }

    private static func excludedRoutesForDNSServers(_ ips: [String]) -> [NEIPv4Route] {
        var seen = Set<String>()
        var out: [NEIPv4Route] = []
        for ip in ips {
            let t = ip.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !t.isEmpty else { continue }
            for a in resolveAllIPv4(hostname: t) where seen.insert(a).inserted {
                out.append(NEIPv4Route(destinationAddress: a, subnetMask: "255.255.255.255"))
            }
        }
        return out
    }

    /// /32-маршруты вне туннеля: `server` + `direct_hosts` (как bypass в native).
    private static func excludedIPv4Routes(for profile: ObfProfile) -> [NEIPv4Route] {
        var hosts: [String] = [profile.server]
        if let d = profile.directHosts {
            hosts.append(contentsOf: d)
        }
        var seen = Set<String>()
        var routes: [NEIPv4Route] = []
        for h in hosts {
            let t = h.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !t.isEmpty else { continue }
            for ip in resolveAllIPv4(hostname: t) where seen.insert(ip).inserted {
                routes.append(NEIPv4Route(destinationAddress: ip, subnetMask: "255.255.255.255"))
            }
        }
        return routes
    }

    private static func resolveAllIPv4(hostname: String) -> [String] {
        let t = hostname.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !t.isEmpty else { return [] }
        var bin = in_addr()
        if inet_pton(AF_INET, t, &bin) == 1 {
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            inet_ntop(AF_INET, &bin, &buf, socklen_t(INET_ADDRSTRLEN))
            return [String(cString: buf)]
        }
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_DGRAM
        /* Без AI_ADDRCONFIG: в extension до поднятия маршрутов getaddrinfo мог вернуть пусто → не исключили server IP. */
        hints.ai_flags = 0
        var res: UnsafeMutablePointer<addrinfo>?
        let gai = t.withCString { getaddrinfo($0, nil, &hints, &res) }
        defer { if let res { freeaddrinfo(res) } }
        guard gai == 0, let first = res else { return [] }
        var out: [String] = []
        var p: UnsafeMutablePointer<addrinfo>? = first
        while let ai = p {
            if ai.pointee.ai_family == AF_INET,
               let sa = ai.pointee.ai_addr?.withMemoryRebound(to: sockaddr_in.self, capacity: 1, { $0 }) {
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                var addr = sa.pointee.sin_addr
                inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN))
                out.append(String(cString: buf))
            }
            p = ai.pointee.ai_next
        }
        return out
    }
}
