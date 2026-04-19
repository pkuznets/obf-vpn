import Combine
import Foundation
import NetworkExtension
import OSLog
import SwiftUI

private let obfAppLog = Logger(subsystem: "myvpn.app.ObfVpn", category: "app")

struct ContentView: View {
    private let tunnelBundleId = "myvpn.app.ObfVpn.ObfVpnTunnel"
    private let profileDefaultsKey = "obfvpn_profile_json_utf8"

    @State private var profileText = ""
    @State private var status = "Готово"
    @State private var busy = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("obfvpn").font(.title2).frame(maxWidth: .infinity, alignment: .center)

            Text(status)
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: .infinity)

            Text("Профиль (JSON)")
                .font(.subheadline.weight(.semibold))

            TextEditor(text: $profileText)
                .font(.system(.caption, design: .monospaced))
                .frame(minHeight: 200, maxHeight: 320)
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(.quaternary, lineWidth: 1))
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()

            HStack(spacing: 12) {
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
        .onAppear {
            obfAppLog.info("onAppear")
            loadProfileFromStorageOrBundle()
            refreshVpnStatusFromPreferences()
        }
        .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { note in
            // Never call loadAllFromPreferences on every status ping: it triggers heavy
            // ne_session / XPC work and can exhaust Mach ports (ExcResource) or hang the
            // main thread (scene-update watchdog). Prefer the connection attached to the note.
            obfAppLog.info("NEVPNStatusDidChange")
            if let conn = note.object as? NEVPNConnection {
                applyVpnStatus(conn)
                return
            }
            obfAppLog.debug("NEVPNStatusDidChange: note.object is not NEVPNConnection; skipping (no loadAll)")
        }
    }

    private func loadEmbeddedProfileString() -> String {
        guard let url = Bundle.main.url(forResource: "profile", withExtension: "json"),
              let s = try? String(contentsOf: url, encoding: .utf8)
        else {
            return "{\n  \"mode\": \"client\",\n  \"server\": \"\",\n  \"port\": 5555\n}\n"
        }
        return s
    }

    private func loadProfileFromStorageOrBundle() {
        if let saved = UserDefaults.standard.string(forKey: profileDefaultsKey), !saved.isEmpty {
            profileText = saved
            obfAppLog.info("profile loaded from UserDefaults, \(saved.count, privacy: .public) chars")
        } else {
            profileText = loadEmbeddedProfileString()
            obfAppLog.info("profile from bundle, \(self.profileText.count, privacy: .public) chars")
        }
    }

    private func saveProfile() {
        if let err = jsonValidationError(profileText) {
            status = err
            obfAppLog.error("saveProfile validation: \(err, privacy: .public)")
            return
        }
        UserDefaults.standard.set(profileText, forKey: profileDefaultsKey)
        status = "Профиль сохранён"
        obfAppLog.info("profile saved to UserDefaults")
    }

    private func resetProfile() {
        UserDefaults.standard.removeObject(forKey: profileDefaultsKey)
        profileText = loadEmbeddedProfileString()
        status = "Восстановлен профиль из приложения"
    }

    private func jsonValidationError(_ s: String) -> String? {
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.isEmpty {
            return "Профиль пуст"
        }
        guard let d = t.data(using: .utf8) else {
            return "Не UTF-8"
        }
        do {
            let obj = try JSONSerialization.jsonObject(with: d)
            if obj is [String: Any] {
                return nil
            }
            return "JSON должен быть объектом { … }"
        } catch {
            return "Невалидный JSON: \(error.localizedDescription)"
        }
    }

    private func profileDataForTunnel() -> Data? {
        let t = profileText.trimmingCharacters(in: .whitespacesAndNewlines)
        return t.data(using: .utf8)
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
        obfAppLog.info("UI status → \(self.status, privacy: .public)")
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
        if let err = jsonValidationError(profileText) {
            status = err
            obfAppLog.error("connect cancelled: \(err, privacy: .public)")
            return
        }
        UserDefaults.standard.set(profileText, forKey: profileDefaultsKey)
        obfAppLog.info("connect: profile JSON bytes=\(profileText.utf8.count, privacy: .public)")

        busy = true
        status = "Загрузка VPN-профиля…"
        guard let json = profileDataForTunnel(), !json.isEmpty else {
            status = "Пустой профиль"
            busy = false
            obfAppLog.error("connect: empty profile after trim")
            return
        }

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
                DispatchQueue.main.async { obfAppLog.info("connect: reusing existing VPN manager") }
            } else {
                mgr = NETunnelProviderManager()
                DispatchQueue.main.async { obfAppLog.info("connect: new NETunnelProviderManager") }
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
                        // Do not call applyVpnStatus(mgr.connection) here: status is often still
                        // .disconnected until the system posts NEVPNStatusDidChange, which would
                        // incorrectly show «Отключено». Prefer notifications + one delayed sync.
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
                } else {
                    if let m = managers?.first(where: { m in
                        guard let p = m.protocolConfiguration as? NETunnelProviderProtocol else { return false }
                        return p.providerBundleIdentifier == self.tunnelBundleId
                    }) {
                        m.connection.stopVPNTunnel()
                        obfAppLog.info("stopVPNTunnel sent")
                    }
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
