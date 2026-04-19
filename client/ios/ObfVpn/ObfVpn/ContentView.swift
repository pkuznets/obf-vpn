import Combine
import Foundation
import NetworkExtension
import OSLog
import SwiftUI
import UniformTypeIdentifiers

private let obfAppLog = Logger(subsystem: "myvpn.app.ObfVpn", category: "app")

struct ContentView: View {
    private let tunnelBundleId = "myvpn.app.ObfVpn.ObfVpnTunnel"
    private let profileDefaultsKey = "obfvpn_profile_json_utf8"

    @State private var profile = ContentView.defaultProfile()
    @State private var status = "Готово"
    @State private var busy = false
    @State private var importProfile = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("obfvpn").font(.title2).frame(maxWidth: .infinity, alignment: .center)

                Text(status)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: .infinity)

                Text("Профиль")
                    .font(.subheadline.weight(.semibold))

                profileFields

                HStack(spacing: 12) {
                    Button("Загрузить JSON…") { importProfile = true }
                        .buttonStyle(.bordered)
                        .disabled(busy)
                    Button("Сохранить") { saveProfile() }
                        .buttonStyle(.bordered)
                        .disabled(busy)
                    Button("Сброс") { resetProfile() }
                        .buttonStyle(.bordered)
                        .disabled(busy)
                }
                .frame(maxWidth: .infinity)

                HStack(spacing: 16) {
                    Button("Подключить") { connect() }
                        .buttonStyle(.borderedProminent)
                        .disabled(busy)
                    Button("Отключить") { disconnect() }
                        .buttonStyle(.bordered)
                        .disabled(busy)
                }
                .frame(maxWidth: .infinity)
            }
            .padding()
        }
        .onAppear {
            obfAppLog.info("onAppear")
            loadProfileFromStorageOrBundle()
            refreshVpnStatusFromPreferences()
        }
        .fileImporter(
            isPresented: $importProfile,
            allowedContentTypes: [.json],
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case .success(let urls):
                guard let url = urls.first else { return }
                let ok = url.startAccessingSecurityScopedResource()
                defer {
                    if ok { url.stopAccessingSecurityScopedResource() }
                }
                do {
                    let data = try Data(contentsOf: url)
                    let p = try ObfProfile.parse(jsonData: data)
                    profile = p
                    status = "Профиль загружен из файла"
                    obfAppLog.info("profile imported from file")
                } catch {
                    status = "Не удалось прочитать профиль: \(error.localizedDescription)"
                    obfAppLog.error("import: \(error.localizedDescription, privacy: .public)")
                }
            case .failure(let err):
                status = "Импорт: \(err.localizedDescription)"
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { note in
            obfAppLog.info("NEVPNStatusDidChange")
            if let conn = note.object as? NEVPNConnection {
                applyVpnStatus(conn)
                return
            }
            obfAppLog.debug("NEVPNStatusDidChange: note.object is not NEVPNConnection; skipping")
        }
    }

    private var profileFields: some View {
        VStack(alignment: .leading, spacing: 10) {
            fieldRow("mode") {
                TextField("client", text: $profile.mode)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            }
            fieldRow("local_ip") {
                TextField("0.0.0.0", text: $profile.localIP)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            }
            fieldRow("peer_ip") {
                TextField("0.0.0.0", text: $profile.peerIP)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            }
            fieldRow("server") {
                TextField("хост или IP", text: $profile.server)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            }
            fieldRow("port") {
                TextField("5555", text: Binding(
                    get: { String(profile.port) },
                    set: { profile.port = Int($0) ?? profile.port }
                ))
                .keyboardType(.numberPad)
            }
            fieldRow("packet_size") {
                TextField("0 = по умолчанию", text: Binding(
                    get: { String(profile.packetSize) },
                    set: { profile.packetSize = Int($0) ?? profile.packetSize }
                ))
                .keyboardType(.numberPad)
            }
            fieldRow("pad_mode") {
                TextField("fixed", text: $profile.padMode)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            }
            fieldRow("direct_hosts") {
                TextField("через запятую, пусто = нет", text: Binding(
                    get: { profile.directHosts?.joined(separator: ", ") ?? "" },
                    set: { s in
                        let parts = s.split { $0 == "," || $0.isWhitespace }
                            .map { String($0) }
                            .filter { !$0.isEmpty }
                        profile.directHosts = parts.isEmpty ? nil : parts
                    }
                ))
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            }
            Toggle("disable_ipv6", isOn: $profile.disableIpv6)
                .font(.subheadline)
        }
        .padding(10)
        .background(RoundedRectangle(cornerRadius: 10).stroke(.quaternary, lineWidth: 1))
    }

    @ViewBuilder
    private func fieldRow(_ key: String, @ViewBuilder content: () -> some View) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(key).font(.caption).foregroundStyle(.secondary)
            content()
                .font(.body)
                .padding(.horizontal, 8)
                .padding(.vertical, 6)
                .background(RoundedRectangle(cornerRadius: 6).fill(Color(.secondarySystemBackground)))
        }
    }

    private static func defaultProfile() -> ObfProfile {
        ObfProfile(
            mode: "client",
            localIP: "0.0.0.0",
            peerIP: "0.0.0.0",
            server: "",
            port: 5555,
            packetSize: 0,
            padMode: "fixed",
            directHosts: nil,
            disableIpv6: true
        )
    }

    private func loadEmbeddedProfile() throws -> ObfProfile {
        guard let url = Bundle.main.url(forResource: "profile", withExtension: "json"),
              let data = try? Data(contentsOf: url)
        else {
            return Self.defaultProfile()
        }
        return try ObfProfile.parse(jsonData: data)
    }

    private func loadProfileFromStorageOrBundle() {
        if let saved = UserDefaults.standard.string(forKey: profileDefaultsKey), !saved.isEmpty,
           let d = saved.data(using: .utf8) {
            do {
                profile = try ObfProfile.parse(jsonData: d)
                obfAppLog.info("profile loaded from UserDefaults")
                return
            } catch {
                obfAppLog.error("UserDefaults profile invalid: \(error.localizedDescription, privacy: .public)")
            }
        }
        do {
            profile = try loadEmbeddedProfile()
            obfAppLog.info("profile from bundle or default")
        } catch {
            profile = Self.defaultProfile()
            status = "Встроенный profile.json: \(error.localizedDescription)"
        }
    }

    private func encodeProfileToJSON() throws -> String {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try enc.encode(profile)
        guard let s = String(data: data, encoding: .utf8) else {
            throw NSError(domain: "ObfVpn", code: 0, userInfo: [NSLocalizedDescriptionKey: "UTF-8"])
        }
        return s
    }

    private func saveProfile() {
        do {
            try profile.validateClient()
        } catch {
            status = error.localizedDescription
            obfAppLog.error("saveProfile validate: \(error.localizedDescription, privacy: .public)")
            return
        }
        do {
            let s = try encodeProfileToJSON()
            UserDefaults.standard.set(s, forKey: profileDefaultsKey)
            status = "Профиль сохранён"
            obfAppLog.info("profile saved to UserDefaults")
        } catch {
            status = "Ошибка кодирования: \(error.localizedDescription)"
        }
    }

    private func resetProfile() {
        UserDefaults.standard.removeObject(forKey: profileDefaultsKey)
        do {
            profile = try loadEmbeddedProfile()
        } catch {
            profile = Self.defaultProfile()
        }
        status = "Восстановлен профиль из приложения"
    }

    private func profileDataForTunnel() throws -> Data {
        try profile.validateClient()
        let enc = JSONEncoder()
        enc.outputFormatting = [.sortedKeys]
        return try enc.encode(profile)
    }

    private func applyVpnStatus(_ conn: NEVPNConnection) {
        obfAppLog.info("NEVPNConnection.status raw=\(conn.status.rawValue, privacy: .public)")
        switch conn.status {
        case .invalid:
            status = "Профиль VPN недействителен"
        case .disconnected:
            status = "Отключено"
        case .connecting, .reasserting:
            status = "Подключение…"
        case .connected:
            status = "Подключено"
        case .disconnecting:
            status = "Отключение…"
        @unknown default:
            status = "Состояние VPN: \(conn.status.rawValue)"
        }
    }

    private func refreshVpnStatusFromPreferences() {
        NETunnelProviderManager.loadAllFromPreferences { managers, err in
            if let err {
                DispatchQueue.main.async {
                    status = "Ошибка настроек VPN: \(err.localizedDescription)"
                    obfAppLog.error("loadAllFromPreferences: \(err.localizedDescription, privacy: .public)")
                }
                return
            }
            guard let m = managers?.first(where: { mgr in
                guard let p = mgr.protocolConfiguration as? NETunnelProviderProtocol else { return false }
                return p.providerBundleIdentifier == tunnelBundleId
            }) else {
                DispatchQueue.main.async {
                    status = "Готово"
                    obfAppLog.info("no NETunnelProviderManager for bundle \(self.tunnelBundleId, privacy: .public)")
                }
                return
            }
            DispatchQueue.main.async {
                applyVpnStatus(m.connection)
            }
        }
    }

    private func connect() {
        let json: Data
        do {
            json = try profileDataForTunnel()
        } catch {
            status = error.localizedDescription
            obfAppLog.error("connect validate: \(error.localizedDescription, privacy: .public)")
            return
        }
        do {
            let s = try encodeProfileToJSON()
            UserDefaults.standard.set(s, forKey: profileDefaultsKey)
        } catch {
            obfAppLog.error("connect: could not mirror profile to UserDefaults: \(error.localizedDescription, privacy: .public)")
        }

        busy = true
        status = "Загрузка VPN-профиля…"

        NETunnelProviderManager.loadAllFromPreferences { managers, err in
            if let err {
                DispatchQueue.main.async {
                    status = "Ошибка load: \(err.localizedDescription)"
                    busy = false
                    obfAppLog.error("connect loadAllFromPreferences: \(err.localizedDescription, privacy: .public)")
                }
                return
            }
            let mgr: NETunnelProviderManager
            if let existing = managers?.first(where: { m in
                guard let p = m.protocolConfiguration as? NETunnelProviderProtocol else { return false }
                return p.providerBundleIdentifier == tunnelBundleId
            }) {
                mgr = existing
            } else {
                mgr = NETunnelProviderManager()
            }

            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = tunnelBundleId
            proto.serverAddress = "obfvpn"
            proto.providerConfiguration = ["profileJSON": NSData(data: json)]

            mgr.protocolConfiguration = proto
            mgr.localizedDescription = "obfvpn"
            mgr.isEnabled = true

            mgr.saveToPreferences { err2 in
                if let err2 {
                    DispatchQueue.main.async {
                        status = "Ошибка save: \(err2.localizedDescription)"
                        busy = false
                        obfAppLog.error("saveToPreferences: \(err2.localizedDescription, privacy: .public)")
                    }
                    return
                }
                do {
                    try mgr.connection.startVPNTunnel()
                    DispatchQueue.main.async {
                        status = "Подключение…"
                        busy = false
                        obfAppLog.info("startVPNTunnel() ok")
                    }
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) {
                        refreshVpnStatusFromPreferences()
                    }
                } catch {
                    DispatchQueue.main.async {
                        status = "startVPNTunnel: \(error.localizedDescription)"
                        busy = false
                        obfAppLog.error("startVPNTunnel: \(error.localizedDescription, privacy: .public)")
                    }
                }
            }
        }
    }

    private func disconnect() {
        busy = true
        obfAppLog.info("disconnect requested")
        NETunnelProviderManager.loadAllFromPreferences { managers, err in
            DispatchQueue.main.async {
                if let e = err {
                    obfAppLog.error("disconnect load: \(e.localizedDescription, privacy: .public)")
                } else if let m = managers?.first(where: { m in
                    guard let p = m.protocolConfiguration as? NETunnelProviderProtocol else { return false }
                    return p.providerBundleIdentifier == self.tunnelBundleId
                }) {
                    m.connection.stopVPNTunnel()
                    obfAppLog.info("stopVPNTunnel sent")
                }
                status = "Отключено"
                busy = false
            }
        }
    }
}

#Preview {
    ContentView()
}
