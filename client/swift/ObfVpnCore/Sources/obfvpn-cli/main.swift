import Darwin
import Foundation
import ObfVpnCore

func printUsage() {
    let name = (CommandLine.arguments.first as NSString?)?.lastPathComponent ?? "obfvpn-cli"
    fputs(
        """
        \(name) — отладка HELLO/ACK на Mac (тот же код, что ObfVpnCore / iOS tunnel).

        Использование:
          \(name) hello <profile.json>     — проверить UDP + HELLO, вывести local_ip после ACK
          \(name) wrap <profile.json> <hex-payload>  — собрать один кадр shaper (seq=0), hex без пробелов

        hello и wrap — только сеть пользователя; sudo не нужен.

        Полный туннель (utun, маршруты) на macOS из стороннего CLI без прав root
        ОС не даёт — для этого есть ./native/obfvpn (sudo) или подписанное приложение
        с Network Extension (как iOS ObfVpn).

        Пример:
          \(name) hello ../../profile.json

        """,
        stderr
    )
}

@main
enum ObfVpnCli {
    static func main() {
        let argv = Array(CommandLine.arguments.dropFirst())
        guard argv.count >= 1 else {
            printUsage()
            exit(1)
        }
        let cmd = argv[0]
        switch cmd {
        case "hello":
            guard argv.count >= 2 else { printUsage(); exit(1) }
            do {
                try runHello(path: argv[1])
                exit(0)
            } catch {
                fputs("error: \(error.localizedDescription)\n", stderr)
                if let e = error as NSError? {
                    if let nakHex = e.userInfo["nakHex"] as? String {
                        fputs("NAK wire (hex): \(nakHex)\n", stderr)
                    }
                    if let hint = e.userInfo["nakHint"] as? String {
                        fputs("\(hint)\n", stderr)
                    }
                }
                exit(1)
            }
        case "wrap":
            guard argv.count >= 3 else { printUsage(); exit(1) }
            do {
                try runWrap(path: argv[1], hexPayload: argv[2])
                exit(0)
            } catch {
                fputs("error: \(error.localizedDescription)\n", stderr)
                exit(1)
            }
        default:
            printUsage()
            exit(1)
        }
    }

    static func runHello(path: String) throws {
        if geteuid() == 0 {
            fputs("note: для hello sudo не нужен — достаточно обычного пользователя.\n", stderr)
        }
        let url = URL(fileURLWithPath: path)
        let data = try Data(contentsOf: url)
        var profile = try ObfProfile.parse(jsonData: data)
        try profile.validateClient()

        fputs(
            "server=\(profile.server) port=\(profile.port) packet_size=\(profile.clientWirePacketSize) local_ip=\(profile.localIP) peer_ip=\(profile.peerIP)\n",
            stderr
        )

        let hello = ObfUdpHandshake.helloWire(for: profile)
        fputs("HELLO wire (hex): \(ObfHandshake.hex16(hello))\n", stderr)

        let nwQ = DispatchQueue(label: "obfvpn.cli.nw")
        let conn = try ObfUdpHandshake.runHello(profile: &profile, nwConnectionQueue: nwQ)

        print("HELLO_OK local_ip=\(profile.localIP) peer_ip=\(profile.peerIP)")
        conn.cancel()
    }

    static func runWrap(path: String, hexPayload: String) throws {
        let url = URL(fileURLWithPath: path)
        let data = try Data(contentsOf: url)
        let profile = try ObfProfile.parse(jsonData: data)
        try profile.validateClient()

        var bytes = [UInt8]()
        var idx = hexPayload.startIndex
        while idx < hexPayload.endIndex {
            let j = hexPayload.index(idx, offsetBy: 2, limitedBy: hexPayload.endIndex) ?? hexPayload.endIndex
            let pair = hexPayload[idx ..< j]
            guard pair.count == 2, let b = UInt8(pair, radix: 16) else {
                throw NSError(domain: "cli", code: 1, userInfo: [NSLocalizedDescriptionKey: "bad hex at \(pair)"])
            }
            bytes.append(b)
            idx = j
        }
        let payload = Data(bytes)
        let wire = try ShaperFixed.wrap(seq: 0, payload: payload, packetSize: profile.clientWirePacketSize)
        print(wire.map { String(format: "%02x", $0) }.joined())
    }
}
