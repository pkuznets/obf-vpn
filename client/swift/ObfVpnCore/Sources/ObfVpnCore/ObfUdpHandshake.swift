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
        var helloSent = false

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
                        handshakeError = err
                        sem.signal()
                        return
                    }
                    conn.receive(minimumIncompleteLength: 16, maximumLength: 65535) { data, _, _, recvErr in
                        if let recvErr {
                            handshakeError = recvErr
                            sem.signal()
                            return
                        }
                        guard let data, data.count >= 16 else {
                            handshakeError = NSError(
                                domain: "ObfVpn",
                                code: 2,
                                userInfo: [NSLocalizedDescriptionKey: "Пустой ответ HELLO"]
                            )
                            sem.signal()
                            return
                        }
                        if wantPeer, data.count < ObfHandshake.ackExtendedBytes, !allowShortAckPeerHeuristic {
                            handshakeError = NSError(
                                domain: "ObfVpn",
                                code: 7,
                                userInfo: [
                                    NSLocalizedDescriptionKey:
                                        "Нужен расширенный ACK 20 B для peer_ip (обновите сервер)"
                                ]
                            )
                            sem.signal()
                            return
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
                            handshakeError = NSError(domain: "ObfVpn", code: 3, userInfo: ui)
                            sem.signal()
                            return
                        }
                        if ObfHandshake.isAckMatching(Data(head), packetSize: ps, padMode: profCopy.padModeWire, port: pr) {
                            if wantLocal {
                                guard let assigned = ObfHandshake.assignedIpv4String(fromAck: Data(head)) else {
                                    handshakeError = NSError(
                                        domain: "ObfVpn",
                                        code: 6,
                                        userInfo: [NSLocalizedDescriptionKey: "Сервер не выдал tunnel IPv4 (ACK tail пуст)"]
                                    )
                                    sem.signal()
                                    return
                                }
                                profCopy.localIP = assigned
                            }
                            if wantPeer {
                                if data.count >= ObfHandshake.ackExtendedBytes {
                                    guard let gw = ObfHandshake.gatewayIpv4String(fromExtendedAck: data) else {
                                        handshakeError = NSError(
                                            domain: "ObfVpn",
                                            code: 8,
                                            userInfo: [NSLocalizedDescriptionKey: "Расширенный ACK без gateway IPv4"]
                                        )
                                        sem.signal()
                                        return
                                    }
                                    profCopy.peerIP = gw
                                } else if allowShortAckPeerHeuristic {
                                    guard let guess = heuristicGatewaySameSlash24(as: profCopy.localIP) else {
                                        handshakeError = NSError(
                                            domain: "ObfVpn",
                                            code: 9,
                                            userInfo: [
                                                NSLocalizedDescriptionKey:
                                                    "Не удалось угадать peer_ip по local_ip (задайте peer_ip вручную или обновите сервер)"
                                            ]
                                        )
                                        sem.signal()
                                        return
                                    }
                                    if guess == profCopy.localIP {
                                        handshakeError = NSError(
                                            domain: "ObfVpn",
                                            code: 10,
                                            userInfo: [
                                                NSLocalizedDescriptionKey:
                                                    "Эвристика peer_ip совпала с local_ip — укажите peer_ip в profile.json"
                                            ]
                                        )
                                        sem.signal()
                                        return
                                    }
                                    profCopy.peerIP = guess
                                }
                            }
                            sem.signal()
                            return
                        }
                        handshakeError = NSError(
                            domain: "ObfVpn",
                            code: 4,
                            userInfo: [NSLocalizedDescriptionKey: "Не ACK после HELLO"]
                        )
                        sem.signal()
                    }
                })
            case .failed(let e):
                if !helloSent {
                    handshakeError = e
                    sem.signal()
                }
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
