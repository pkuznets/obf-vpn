import Darwin
import Foundation
import Network

/// UDP HELLO/ACK (NWConnection). Общий для iOS Packet Tunnel и macOS CLI.
///
/// `nwConnectionQueue` — очередь для `NWConnection` (callbacks). **Не вызывайте этот метод
/// с того же потока/сериальной очереди**, что и `nwConnectionQueue`, иначе `sem.wait` deadlock.
public enum ObfUdpHandshake {
    public static let defaultTimeout: TimeInterval = 15

    /// Тот же HELLO, что уйдёт на провод в `runHello` (включая `proto_ver` и tail IPv4).
    public static func helloWire(for profile: ObfProfile) -> Data {
        let wantLocal = (profile.localIP == "0.0.0.0")
        let wantPeer = (profile.peerIP == "0.0.0.0")
        let helloProto: UInt8 = helloProtoFor(wantLocal: wantLocal, wantPeer: wantPeer)
        return ObfHandshake.packHello(
            packetSize: UInt16(profile.clientWirePacketSize),
            padMode: profile.padModeWire,
            port: UInt16(profile.port),
            clientLocalIPForTail: profile.localIP,
            protoVer: helloProto
        )
    }

    /// Типичный VPN: шлюз в том же /24, что и клиент — `a.b.c.1`. Не универсально; при несовпадении задайте `peer_ip` в JSON.
    static func heuristicGatewaySameSlash24(as clientDotted: String) -> String? {
        let p = clientDotted.split(separator: ".")
        guard p.count == 4,
              let _ = UInt8(String(p[0])),
              let _ = UInt8(String(p[1])),
              let _ = UInt8(String(p[2])),
              let _ = UInt8(String(p[3]))
        else { return nil }
        return "\(p[0]).\(p[1]).\(p[2]).1"
    }

    /// Расширенный HELLO (2) только если нужен `peer_ip` с сервера; иначе достаточно proto 1 (совместимость со старым obfvpn).
    static func helloProtoFor(wantLocal: Bool, wantPeer: Bool) -> UInt8 {
        if wantPeer { return ObfHandshake.protoVerExtended }
        if wantLocal { return ObfHandshake.protoVerWire1 }
        return ObfHandshake.protoVerWire1
    }

    // MARK: - POSIX UDP (один fd на HELLO + данные — совпадает с ephemeral-портом на сервере)

    private static func setSocketBlocking(_ fd: Int32, _ blocking: Bool) throws {
        let fl = fcntl(fd, F_GETFL, 0)
        guard fl >= 0 else {
            throw NSError(domain: "ObfVpn", code: 30,
                          userInfo: [NSLocalizedDescriptionKey: "fcntl F_GETFL errno=\(errno)"])
        }
        let next = blocking ? (fl & ~O_NONBLOCK) : (fl | O_NONBLOCK)
        guard fcntl(fd, F_SETFL, next) == 0 else {
            throw NSError(domain: "ObfVpn", code: 31,
                          userInfo: [NSLocalizedDescriptionKey: "fcntl F_SETFL errno=\(errno)"])
        }
    }

    /// Разбор ACK/NAK после HELLO (общая логика с `runHelloOnce`).
    private static func applyHelloResponse(
        _ data: Data,
        profile: inout ObfProfile,
        ps: UInt16,
        wantLocal: Bool,
        wantPeer: Bool,
        allowShortAckPeerHeuristic: Bool
    ) throws {
        guard data.count >= 16 else {
            throw NSError(domain: "ObfVpn", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "Пустой ответ HELLO"])
        }
        if wantPeer, data.count < ObfHandshake.ackExtendedBytes, !allowShortAckPeerHeuristic {
            throw NSError(domain: "ObfVpn", code: 7,
                          userInfo: [NSLocalizedDescriptionKey:
                              "Нужен расширенный ACK 20 B для peer_ip (обновите сервер)"])
        }
        let head = data.prefix(16)
        if ObfHandshake.isNak(Data(head)) {
            let detail = ObfHandshake.describeNak(Data(head))
            let nakData = Data(head)
            var ui: [String: Any] = [
                NSLocalizedDescriptionKey: "Сервер NAK — \(detail)",
                "nakHex": ObfHandshake.hex16(nakData),
            ]
            if let hint = ObfHandshake.nakServerEchoSummary(nakData) {
                ui["nakHint"] = hint
            }
            throw NSError(domain: "ObfVpn", code: 3, userInfo: ui)
        }
        if ObfHandshake.isAckMatching(Data(head), packetSize: ps, padMode: profile.padModeWire, port: UInt16(profile.port)) {
            if wantLocal {
                guard let assigned = ObfHandshake.assignedIpv4String(fromAck: Data(head)) else {
                    throw NSError(domain: "ObfVpn", code: 6,
                                  userInfo: [NSLocalizedDescriptionKey:
                                      "Сервер не выдал tunnel IPv4 (ACK tail пуст)"])
                }
                profile.localIP = assigned
            }
            if wantPeer {
                if data.count >= ObfHandshake.ackExtendedBytes {
                    guard let gw = ObfHandshake.gatewayIpv4String(fromExtendedAck: data) else {
                        throw NSError(domain: "ObfVpn", code: 8,
                                      userInfo: [NSLocalizedDescriptionKey:
                                          "Расширенный ACK без gateway IPv4"])
                    }
                    profile.peerIP = gw
                } else if allowShortAckPeerHeuristic {
                    guard let guess = heuristicGatewaySameSlash24(as: profile.localIP) else {
                        throw NSError(domain: "ObfVpn", code: 9,
                                      userInfo: [NSLocalizedDescriptionKey:
                                          "Не удалось угадать peer_ip по local_ip (задайте peer_ip вручную или обновите сервер)"])
                    }
                    if guess == profile.localIP {
                        throw NSError(domain: "ObfVpn", code: 10,
                                      userInfo: [NSLocalizedDescriptionKey:
                                          "Эвристика peer_ip совпала с local_ip — укажите peer_ip в profile.json"])
                    }
                    profile.peerIP = guess
                }
            }
            return
        }
        throw NSError(domain: "ObfVpn", code: 4,
                      userInfo: [NSLocalizedDescriptionKey: "Не ACK после HELLO"])
    }

    private static func posixSendAll(fd: Int32, _ data: Data) throws {
        try data.withUnsafeBytes { raw in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return }
            var off = 0
            let total = data.count
            while off < total {
                let n = send(fd, base + off, total - off, 0)
                if n < 0 {
                    if errno == EINTR { continue }
                    throw NSError(domain: "ObfVpn", code: 32,
                                  userInfo: [NSLocalizedDescriptionKey: "send HELLO errno=\(errno)"])
                }
                off += n
            }
        }
    }

    private static func posixRecvUntilAck(fd: Int32, deadline: Date) throws -> Data {
        var buf = [UInt8](repeating: 0, count: 4096)
        while Date() < deadline {
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let pr = poll(&pfd, 1, 250)
            if pr < 0 {
                if errno == EINTR { continue }
                throw NSError(domain: "ObfVpn", code: 33,
                              userInfo: [NSLocalizedDescriptionKey: "poll errno=\(errno)"])
            }
            if pr == 0 { continue }
            if (pfd.revents & Int16(POLLERR)) != 0 || (pfd.revents & Int16(POLLHUP)) != 0 {
                throw NSError(domain: "ObfVpn", code: 34,
                              userInfo: [NSLocalizedDescriptionKey: "poll POLLERR/HUP"])
            }
            if (pfd.revents & Int16(POLLIN)) == 0 { continue }
            let n = recv(fd, &buf, buf.count, 0)
            if n < 0 {
                if errno == EINTR { continue }
                if errno == EWOULDBLOCK || errno == EAGAIN { continue }
                throw NSError(domain: "ObfVpn", code: 35,
                              userInfo: [NSLocalizedDescriptionKey: "recv errno=\(errno)"])
            }
            if n == 0 { continue }
            let data = Data(buf.prefix(Int(n)))
            if data.count >= 16 { return data }
        }
        throw NSError(
            domain: "ObfVpn",
            code: 5,
            userInfo: [
                NSLocalizedDescriptionKey: "Таймаут HELLO (POSIX)",
                NSLocalizedRecoverySuggestionErrorKey:
                    "Проверьте, что на сервере запущен obfvpn и UDP не блокируется.",
            ]
        )
    }

    /// Один HELLO по уже `connect()`'нутому UDP fd (блокирующий recv с poll).
    private static func posixHelloOnce(
        profile: inout ObfProfile,
        fd: Int32,
        timeout: TimeInterval,
        helloProto: UInt8,
        wantLocal: Bool,
        wantPeer: Bool,
        allowShortAckPeerHeuristic: Bool
    ) throws {
        try setSocketBlocking(fd, true)
        defer { try? setSocketBlocking(fd, false) }
        let ps = UInt16(profile.clientWirePacketSize)
        let pr = UInt16(profile.port)
        let hello = ObfHandshake.packHello(
            packetSize: ps,
            padMode: profile.padModeWire,
            port: pr,
            clientLocalIPForTail: profile.localIP,
            protoVer: helloProto
        )
        try posixSendAll(fd: fd, hello)
        let deadline = Date().addingTimeInterval(timeout)
        let data = try posixRecvUntilAck(fd: fd, deadline: deadline)
        try applyHelloResponse(
            data,
            profile: &profile,
            ps: ps,
            wantLocal: wantLocal,
            wantPeer: wantPeer,
            allowShortAckPeerHeuristic: allowShortAckPeerHeuristic
        )
    }

    /// HELLO discovery по POSIX (тот же fd, что потом пойдёт на wire-трафик).
    public static func runHelloDiscoveryPosix(
        profile: inout ObfProfile,
        fd: Int32,
        timeout: TimeInterval = defaultTimeout
    ) throws {
        let wantLocal = (profile.localIP == "0.0.0.0")
        let wantPeer = (profile.peerIP == "0.0.0.0")

        if wantPeer && wantLocal {
            do {
                var p = profile
                try posixHelloOnce(
                    profile: &p,
                    fd: fd,
                    timeout: min(6.0, timeout),
                    helloProto: ObfHandshake.protoVerExtended,
                    wantLocal: wantLocal,
                    wantPeer: wantPeer,
                    allowShortAckPeerHeuristic: false
                )
                profile = p
                return
            } catch let err as NSError where err.domain == "ObfVpn" && err.code == 5 {
                var p2 = profile
                try posixHelloOnce(
                    profile: &p2,
                    fd: fd,
                    timeout: timeout,
                    helloProto: ObfHandshake.protoVerWire1,
                    wantLocal: wantLocal,
                    wantPeer: wantPeer,
                    allowShortAckPeerHeuristic: true
                )
                profile = p2
                return
            }
        }

        var profCopy = profile
        try posixHelloOnce(
            profile: &profCopy,
            fd: fd,
            timeout: timeout,
            helloProto: helloProtoFor(wantLocal: wantLocal, wantPeer: wantPeer),
            wantLocal: wantLocal,
            wantPeer: wantPeer,
            allowShortAckPeerHeuristic: false
        )
        profile = profCopy
    }

    /// HELLO после смены маршрутов (тот же POSIX fd).
    public static func runHelloAfterSettingsPosix(
        profile: inout ObfProfile,
        fd: Int32,
        timeout: TimeInterval = defaultTimeout
    ) throws {
        let wantLocal = (profile.localIP == "0.0.0.0")
        let wantPeer = (profile.peerIP == "0.0.0.0")

        if wantPeer && wantLocal {
            do {
                var p = profile
                try posixHelloOnce(
                    profile: &p,
                    fd: fd,
                    timeout: min(6.0, timeout),
                    helloProto: ObfHandshake.protoVerExtended,
                    wantLocal: wantLocal,
                    wantPeer: wantPeer,
                    allowShortAckPeerHeuristic: false
                )
                profile = p
                return
            } catch let err as NSError where err.domain == "ObfVpn" && err.code == 5 {
                var p2 = profile
                try posixHelloOnce(
                    profile: &p2,
                    fd: fd,
                    timeout: timeout,
                    helloProto: ObfHandshake.protoVerWire1,
                    wantLocal: wantLocal,
                    wantPeer: wantPeer,
                    allowShortAckPeerHeuristic: true
                )
                profile = p2
                return
            }
        }

        var profCopy = profile
        try posixHelloOnce(
            profile: &profCopy,
            fd: fd,
            timeout: timeout,
            helloProto: helloProtoFor(wantLocal: wantLocal, wantPeer: wantPeer),
            wantLocal: wantLocal,
            wantPeer: wantPeer,
            allowShortAckPeerHeuristic: false
        )
        profile = profCopy
    }

    /// HELLO только чтобы получить `local_ip` / `peer_ip` из ACK; **`NWConnection` сразу закрывается**.
    /// Нужно для iOS Packet Tunnel **до** `setTunnelNetworkSettings`: иначе после смены маршрутов тот же
    /// `NWConnection` зависает в path migration и `receive` для данных не вызывается.
    public static func runHelloDiscovery(
        profile: inout ObfProfile,
        nwConnectionQueue: DispatchQueue,
        timeout: TimeInterval = defaultTimeout
    ) throws {
        let wantLocal = (profile.localIP == "0.0.0.0")
        let wantPeer = (profile.peerIP == "0.0.0.0")

        if wantPeer && wantLocal {
            do {
                var p = profile
                _ = try runHelloOnce(
                    profile: &p,
                    nwConnectionQueue: nwConnectionQueue,
                    timeout: min(6.0, timeout),
                    helloProto: ObfHandshake.protoVerExtended,
                    wantLocal: wantLocal,
                    wantPeer: wantPeer,
                    allowShortAckPeerHeuristic: false,
                    cancelConnectionAfterAck: true
                )
                profile = p
                return
            } catch let err as NSError where err.domain == "ObfVpn" && err.code == 5 {
                var p2 = profile
                _ = try runHelloOnce(
                    profile: &p2,
                    nwConnectionQueue: nwConnectionQueue,
                    timeout: timeout,
                    helloProto: ObfHandshake.protoVerWire1,
                    wantLocal: wantLocal,
                    wantPeer: wantPeer,
                    allowShortAckPeerHeuristic: true,
                    cancelConnectionAfterAck: true
                )
                profile = p2
                return
            }
        }

        var profCopy = profile
        _ = try runHelloOnce(
            profile: &profCopy,
            nwConnectionQueue: nwConnectionQueue,
            timeout: timeout,
            helloProto: helloProtoFor(wantLocal: wantLocal, wantPeer: wantPeer),
            wantLocal: wantLocal,
            wantPeer: wantPeer,
            allowShortAckPeerHeuristic: false,
            cancelConnectionAfterAck: true
        )
        profile = profCopy
    }

    /// Выполняет HELLO; при `localIP` и/или `peerIP == 0.0.0.0` дополняет профиль из ACK (расширенный ACK при необходимости).
    @discardableResult
    public static func runHello(
        profile: inout ObfProfile,
        nwConnectionQueue: DispatchQueue,
        timeout: TimeInterval = defaultTimeout
    ) throws -> NWConnection {
        let wantLocal = (profile.localIP == "0.0.0.0")
        let wantPeer = (profile.peerIP == "0.0.0.0")

        if wantPeer && wantLocal {
            do {
                var p = profile
                let conn = try runHelloOnce(
                    profile: &p,
                    nwConnectionQueue: nwConnectionQueue,
                    timeout: min(6.0, timeout),
                    helloProto: ObfHandshake.protoVerExtended,
                    wantLocal: wantLocal,
                    wantPeer: wantPeer,
                    allowShortAckPeerHeuristic: false,
                    cancelConnectionAfterAck: false
                )
                profile = p
                return conn
            } catch let err as NSError where err.domain == "ObfVpn" && err.code == 5 {
                var p2 = profile
                let conn = try runHelloOnce(
                    profile: &p2,
                    nwConnectionQueue: nwConnectionQueue,
                    timeout: timeout,
                    helloProto: ObfHandshake.protoVerWire1,
                    wantLocal: wantLocal,
                    wantPeer: wantPeer,
                    allowShortAckPeerHeuristic: true,
                    cancelConnectionAfterAck: false
                )
                profile = p2
                return conn
            }
        }

        var profCopy = profile
        let conn = try runHelloOnce(
            profile: &profCopy,
            nwConnectionQueue: nwConnectionQueue,
            timeout: timeout,
            helloProto: helloProtoFor(wantLocal: wantLocal, wantPeer: wantPeer),
            wantLocal: wantLocal,
            wantPeer: wantPeer,
            allowShortAckPeerHeuristic: false,
            cancelConnectionAfterAck: false
        )
        profile = profCopy
        return conn
    }

    /// Одна попытка: один NWConnection, один HELLO, один receive.
    private static func runHelloOnce(
        profile: inout ObfProfile,
        nwConnectionQueue: DispatchQueue,
        timeout: TimeInterval,
        helloProto: UInt8,
        wantLocal: Bool,
        wantPeer: Bool,
        allowShortAckPeerHeuristic: Bool,
        cancelConnectionAfterAck: Bool
    ) throws -> NWConnection {
        var profCopy = profile
        let host = NWEndpoint.Host(profCopy.server)
        let port = NWEndpoint.Port(integerLiteral: UInt16(profCopy.port))
        let params = NWParameters(dtls: nil, udp: NWProtocolUDP.Options())
        let conn = NWConnection(host: host, port: port, using: params)

        let sem = DispatchSemaphore(value: 0)
        var handshakeError: Error?
        var signalled = false
        var helloSent = false

        func signalOnce(_ err: Error?) {
            guard !signalled else { return }
            signalled = true
            handshakeError = err
            sem.signal()
        }

        conn.stateUpdateHandler = { state in
            switch state {
            case .ready:
                guard !helloSent else { return }
                helloSent = true
                let ps = UInt16(profCopy.clientWirePacketSize)
                let pr = UInt16(profCopy.port)
                let hello = ObfHandshake.packHello(
                    packetSize: ps,
                    padMode: profCopy.padModeWire,
                    port: pr,
                    clientLocalIPForTail: profCopy.localIP,
                    protoVer: helloProto
                )
                conn.send(content: hello, contentContext: .defaultMessage, isComplete: true, completion: .contentProcessed { err in
                    if let err {
                        signalOnce(err)
                        return
                    }
                    conn.receiveMessage { data, _, _, recvErr in
                        if let recvErr {
                            signalOnce(recvErr)
                            return
                        }
                        guard let data else {
                            signalOnce(NSError(domain: "ObfVpn", code: 2,
                                               userInfo: [NSLocalizedDescriptionKey: "Пустой ответ HELLO"]))
                            return
                        }
                        do {
                            try applyHelloResponse(
                                data,
                                profile: &profCopy,
                                ps: ps,
                                wantLocal: wantLocal,
                                wantPeer: wantPeer,
                                allowShortAckPeerHeuristic: allowShortAckPeerHeuristic
                            )
                            signalOnce(nil)
                        } catch {
                            signalOnce(error)
                        }
                    }
                })
            case .failed(let e):
                signalOnce(e)
            default:
                break
            }
        }

        conn.start(queue: nwConnectionQueue)

        let timedOut = sem.wait(timeout: .now() + timeout) == .timedOut

        if timedOut {
            conn.cancel()
            throw NSError(
                domain: "ObfVpn",
                code: 5,
                userInfo: [
                    NSLocalizedDescriptionKey: "Таймаут HELLO",
                    NSLocalizedRecoverySuggestionErrorKey:
                        "Проверьте, что на \(profCopy.server):\(profCopy.port) запущен obfvpn и UDP не блокируется. "
                        + "Старый сервер не отвечает на HELLO proto=2 — клиент повторит с proto=1, если запрошены оба адреса.",
                ]
            )
        }
        if let handshakeError { throw handshakeError }
        profile = profCopy
        if cancelConnectionAfterAck {
            conn.cancel()
        }
        return conn
    }
}
