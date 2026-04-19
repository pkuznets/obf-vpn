import Darwin
import Foundation
import Network
import NetworkExtension
import OSLog

private let obfTunnelLog = Logger(subsystem: "myvpn.app.ObfVpn", category: "tunnel")

// MARK: - Жизненный цикл (NEPacketTunnelProvider)
/// HELLO discovery (POSIX UDP) → `setTunnelNetworkSettings` → HELLO на том же fd → TUN ↔ UDP.

/// Packet Tunnel: HELLO → UDP (fixed shaper) ↔ TUN packetFlow.
final class PacketTunnelProvider: NEPacketTunnelProvider {

    private static func callStartCompletion(_ handler: @escaping (Error?) -> Void, _ error: Error?) {
        if Thread.isMainThread {
            handler(error)
        } else {
            DispatchQueue.main.async { handler(error) }
        }
    }

    private static func callVoidCompletion(_ handler: @escaping () -> Void) {
        if Thread.isMainThread {
            handler()
        } else {
            DispatchQueue.main.async { handler() }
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

    /// Сериализация парсинга профиля и подготовки к `setTunnelNetworkSettings`.
    private let work = DispatchQueue(label: "obfvpn.tunnel.session")
    /// Очередь для POSIX UDP (`send`/`DispatchSourceRead`) и коротких сетевых колбэков.
    private let nwHello = DispatchQueue(label: "obfvpn.nw.udp", qos: .userInitiated)

    private var dataSock: Int32 = -1
    private var posixReadSource: DispatchSourceRead?
    private var running = false
    private var seq: UInt16 = 0
    private var profile: ObfProfile?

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
                try self.runStartPipeline(options: options, completionHandler: completionHandler)
            } catch {
                obfTunnelLog.error("startTunnel failed: \(error.localizedDescription, privacy: .public)")
                Self.callStartCompletion(completionHandler, error)
            }
        }
    }

    /// Вся подготовка до вызова `setTunnelNetworkSettings` — на `work`.
    private func runStartPipeline(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) throws {
        _ = options
        tearDownPosixDataPlane()

        var prof = try Self.loadProfile(from: self.protocolConfiguration)
        try prof.validateClient()
        profile = prof

        obfTunnelLog.info(
            "profile server=\(prof.server, privacy: .public) port=\(prof.port, privacy: .public) local=\(prof.localIP, privacy: .public) peer=\(prof.peerIP, privacy: .public) packet_size_wire=\(prof.clientWirePacketSize, privacy: .public)"
        )

        let dynamicTunnel = (prof.localIP == "0.0.0.0" || prof.peerIP == "0.0.0.0")

        if dynamicTunnel {
            obfTunnelLog.info("HELLO discovery (POSIX UDP, same fd as data) before setTunnelNetworkSettings")
            let (ifIdx, _) = Self.sampleOutboundIfIndex()
            try openConnectedPosixUdp(profile: prof, ifIndex: ifIdx)
            try ObfUdpHandshake.runHelloDiscoveryPosix(profile: &prof, fd: dataSock)
            obfTunnelLog.info(
                "HELLO discovery ok local_ip=\(prof.localIP, privacy: .public) peer_ip=\(prof.peerIP, privacy: .public)"
            )
        }

        try Self.requireValidClientIPv4("local_ip", prof.localIP)
        try Self.requireValidClientIPv4("peer_ip", prof.peerIP)

        let settings = Self.buildPacketTunnelSettings(for: prof)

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
                obfTunnelLog.info("setTunnelNetworkSettings ok → HELLO data path")

                let profCopy = prof
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                    guard let self else {
                        Self.callStartCompletion(completionHandler, NSError(domain: "ObfVpn", code: -1,
                            userInfo: [NSLocalizedDescriptionKey: "Туннель остановлен"]))
                        return
                    }
                    self.runHelloDataChannelAndStartForwarding(
                        initialProfile: profCopy,
                        completionHandler: completionHandler
                    )
                }
            }
        }
    }

    /// HELLO после `setTunnelNetworkSettings` на том же POSIX fd + read source + TUN.
    private func runHelloDataChannelAndStartForwarding(
        initialProfile: ObfProfile,
        completionHandler: @escaping (Error?) -> Void
    ) {
        var mut = initialProfile
        do {
            if dataSock < 0 {
                let (ifIdx, _) = Self.sampleOutboundIfIndex()
                try openConnectedPosixUdp(profile: mut, ifIndex: ifIdx)
            }
            obfTunnelLog.info("HELLO after settings (POSIX, same fd as discovery/data)")
            try ObfUdpHandshake.runHelloAfterSettingsPosix(profile: &mut, fd: dataSock)
        } catch {
            obfTunnelLog.error("post-settings HELLO: \(error.localizedDescription, privacy: .public)")
            Self.callStartCompletion(completionHandler, error)
            return
        }
        profile = mut
        obfTunnelLog.info(
            "HELLO data ok local_ip=\(mut.localIP, privacy: .public) peer_ip=\(mut.peerIP, privacy: .public)"
        )

        nwHello.async { [weak self] in
            guard let self else {
                Self.callStartCompletion(completionHandler, NSError(domain: "ObfVpn", code: -1,
                    userInfo: [NSLocalizedDescriptionKey: "Туннель остановлен"]))
                return
            }
            do {
                try self.attachPosixReadSource(for: mut)
                self.work.async { [weak self] in
                    guard let self else {
                        Self.callStartCompletion(completionHandler, NSError(domain: "ObfVpn", code: -1,
                            userInfo: [NSLocalizedDescriptionKey: "Туннель остановлен"]))
                        return
                    }
                    self.nwHello.async { self.pumpTun(profile: mut) }
                    Self.callStartCompletion(completionHandler, nil)
                }
            } catch {
                obfTunnelLog.error("POSIX read source: \(error.localizedDescription, privacy: .public)")
                Self.callStartCompletion(completionHandler, error)
            }
        }
    }

    /// Индекс интерфейса для `IP_BOUND_IF`: не берём `utun*` (петля в туннель), предпочитаем Wi‑Fi → Ethernet → LTE.
    private static func bestOutboundIfIndex(from path: Network.NWPath) -> (UInt32, String) {
        func usable(_ name: String) -> Bool {
            if name.hasPrefix("utun") { return false }
            if name.hasPrefix("ipsec") { return false }
            return true
        }
        let priority: [Network.NWInterface.InterfaceType] = [.wifi, .wiredEthernet, .cellular, .other]
        for t in priority {
            for iface in path.availableInterfaces where iface.type == t {
                guard usable(iface.name) else { continue }
                let i = if_nametoindex(iface.name)
                if i > 0 { return (UInt32(i), iface.name) }
            }
        }
        return (0, "")
    }

    /// Ждём до ~4 s путь `.satisfied`, иначе `ifIndex=0` (без `IP_BOUND_IF`).
    private static func sampleOutboundIfIndex() -> (UInt32, String) {
        let sem = DispatchSemaphore(value: 0)
        var picked: (UInt32, String) = (0, "")
        let mon = NWPathMonitor()
        mon.pathUpdateHandler = { path in
            guard path.status == .satisfied else { return }
            let cand = bestOutboundIfIndex(from: path)
            if cand.0 > 0 {
                picked = cand
                sem.signal()
            }
        }
        let q = DispatchQueue(label: "obfvpn.tunnel.path")
        mon.start(queue: q)
        if sem.wait(timeout: .now() + 4.0) == .timedOut {
            let p = mon.currentPath
            if p.status == .satisfied {
                let cand = bestOutboundIfIndex(from: p)
                if cand.0 > 0 { picked = cand }
            }
        }
        mon.cancel()
        return picked
    }

    /// `connect` + опционально `IP_BOUND_IF`. Не создаёт read source. Повторный вызов — no-op, если `dataSock` уже открыт.
    private func openConnectedPosixUdp(profile: ObfProfile, ifIndex: UInt32) throws {
        if dataSock >= 0 { return }
        let ips = Self.resolveAllIPv4(hostname: profile.server)
        guard let ip = ips.first else {
            throw NSError(domain: "ObfVpn", code: 20,
                          userInfo: [NSLocalizedDescriptionKey: "Не удалось разрешить server=\(profile.server) в IPv4"])
        }
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else {
            throw NSError(domain: "ObfVpn", code: 21,
                          userInfo: [NSLocalizedDescriptionKey: "socket(AF_INET,SOCK_DGRAM): errno=\(errno)"])
        }
        if ifIndex > 0 {
            var idx = Int32(ifIndex)
            let rc = Darwin.setsockopt(fd, IPPROTO_IP, IP_BOUND_IF,
                                       &idx, socklen_t(MemoryLayout<Int32>.size))
            if rc != 0 {
                obfTunnelLog.warning("IP_BOUND_IF ifIdx=\(ifIndex, privacy: .public) errno=\(errno, privacy: .public)")
            } else {
                obfTunnelLog.info("IP_BOUND_IF ok ifIdx=\(ifIndex, privacy: .public)")
            }
        }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(UInt16(profile.port).bigEndian)
        guard inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else {
            Darwin.close(fd)
            throw NSError(domain: "ObfVpn", code: 22,
                          userInfo: [NSLocalizedDescriptionKey: "inet_pton failed for \(ip)"])
        }
        let cr: Int32 = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard cr == 0 else {
            let e = errno
            Darwin.close(fd)
            throw NSError(domain: "ObfVpn", code: 23,
                          userInfo: [NSLocalizedDescriptionKey: "connect \(ip):\(profile.port) errno=\(e)"])
        }
        dataSock = fd
    }

    private func attachPosixReadSource(for profile: ObfProfile) throws {
        guard dataSock >= 0 else {
            throw NSError(domain: "ObfVpn", code: 40,
                          userInfo: [NSLocalizedDescriptionKey: "Нет POSIX UDP fd"])
        }
        if posixReadSource != nil { return }
        let fl = fcntl(dataSock, F_GETFL, 0)
        guard fl >= 0 else {
            throw NSError(domain: "ObfVpn", code: 24, userInfo: [NSLocalizedDescriptionKey: "fcntl F_GETFL"])
        }
        guard fcntl(dataSock, F_SETFL, fl | O_NONBLOCK) == 0 else {
            throw NSError(domain: "ObfVpn", code: 25, userInfo: [NSLocalizedDescriptionKey: "fcntl O_NONBLOCK"])
        }
        let src = DispatchSource.makeReadSource(fileDescriptor: dataSock, queue: nwHello)
        src.setEventHandler { [weak self] in
            self?.drainPosixUdpInbound(profile: profile)
        }
        posixReadSource = src
        running = true
        seq = 0
        src.resume()
    }

    private func tearDownPosixDataPlane() {
        if let src = posixReadSource {
            posixReadSource = nil
            let fd = dataSock
            dataSock = -1
            src.setCancelHandler {
                if fd >= 0 {
                    Darwin.shutdown(fd, SHUT_RDWR)
                    Darwin.close(fd)
                }
            }
            src.cancel()
        } else if dataSock >= 0 {
            let fd = dataSock
            dataSock = -1
            Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
    }

    private func drainPosixUdpInbound(profile: ObfProfile) {
        guard running, dataSock >= 0 else { return }
        var buf = [UInt8](repeating: 0, count: 65536)
        while true {
            let n = Darwin.recv(dataSock, &buf, buf.count, 0)
            if n < 0 {
                if errno == EINTR { continue }
                if errno == EWOULDBLOCK || errno == EAGAIN { break }
                let e = errno
                work.async { [weak self] in
                    guard let self, self.running else { return }
                    self.running = false
                    self.cancelTunnelWithError(NSError(domain: NSPOSIXErrorDomain, code: Int(e),
                                                       userInfo: [NSLocalizedDescriptionKey: "recv UDP"]))
                }
                break
            }
            if n == 0 { break }
            let chunk = Data(buf.prefix(Int(n)))
            work.async { [weak self] in
                guard let self, self.running else { return }
                self.processInboundWire(chunk, profile: profile)
            }
        }
    }

    private func processInboundWire(_ data: Data, profile: ObfProfile) {
        guard running else { return }
        if data.count == ObfHandshake.bytes || data.count == ObfHandshake.ackExtendedBytes {
            return
        }
        if let (_, payload) = try? ShaperFixed.unwrap(wire: data, packetSize: profile.clientWirePacketSize) {
            let proto: NSNumber = (payload.first.map { ($0 >> 4) == 4 } ?? true) ? NSNumber(value: AF_INET) : NSNumber(value: AF_INET6)
            packetFlow.writePackets([payload], withProtocols: [proto])
            return
        }
    }

    private static func loadProfile(from proto: NEVPNProtocol?) throws -> ObfProfile {
        guard let proto = proto as? NETunnelProviderProtocol,
              let dict = proto.providerConfiguration else {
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
        return try ObfProfile.parse(jsonData: raw)
    }

    private static func buildPacketTunnelSettings(for prof: ObfProfile) -> NEPacketTunnelNetworkSettings {
        let mtu = NSNumber(value: prof.clientWirePacketSize)
        let ipv4 = NEIPv4Settings(addresses: [prof.localIP], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [
            NEIPv4Route(destinationAddress: "0.0.0.0", subnetMask: "128.0.0.0"),
            NEIPv4Route(destinationAddress: "128.0.0.0", subnetMask: "128.0.0.0"),
        ]
        let excluded = excludedIPv4Routes(for: prof)
        ipv4.excludedRoutes = excluded
        obfTunnelLog.info("mtu=\(prof.clientWirePacketSize, privacy: .public) excludedRoutes count=\(excluded.count, privacy: .public)")
        if excluded.isEmpty {
            obfTunnelLog.error("excludedRoutes пуст — трафик к VPN-серверу может уйти в utun и оборвать интернет")
        }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: prof.peerIP)
        settings.mtu = mtu
        settings.ipv4Settings = ipv4
        let dns = NEDNSSettings(servers: ["1.1.1.1", "8.8.8.8"])
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        settings.ipv6Settings = nil
        return settings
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
                            let wireData = wire
                            self.nwHello.async { [weak self] in
                                self?.sendPosixWire(wireData)
                            }
                        } catch {
                            obfTunnelLog.error("ShaperFixed.wrap failed len=\(packet.count, privacy: .public) ps=\(profile.clientWirePacketSize, privacy: .public): \(String(describing: error), privacy: .public)")
                        }
                    }
                }
                self.pumpTun(profile: profile)
            }
        }
    }

    private func sendPosixWire(_ wire: Data) {
        guard dataSock >= 0 else { return }
        wire.withUnsafeBytes { raw in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return }
            let sn = Darwin.send(dataSock, base, wire.count, 0)
            if sn < 0, errno != EINTR {
                obfTunnelLog.error("POSIX send errno=\(errno, privacy: .public)")
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        obfTunnelLog.info("stopTunnel reason=\(String(describing: reason), privacy: .public)")
        work.async { [weak self] in
            self?.running = false
            self?.nwHello.async {
                self?.tearDownPosixDataPlane()
                Self.callVoidCompletion(completionHandler)
            }
        }
    }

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
