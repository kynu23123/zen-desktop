import Combine
import Foundation
import Network
import NetworkExtension
import Security

enum DNSProfile: String, CaseIterable, Identifiable {
    case ads, trackers
    case both = "ads-and-trackers"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .ads: "Ads"
        case .trackers: "Trackers"
        case .both: "Ads and trackers"
        }
    }
}

enum SetupError: LocalizedError {
    case dnsOrigin, dnsToken, bootstrap, vpnCredentials, vpnActive, filterConfiguration, keychain(OSStatus)

    var errorDescription: String? {
        switch self {
        case .dnsOrigin: "Enter an HTTPS DNS server origin, such as https://dns.example.com."
        case .dnsToken: "Enter the DNS server’s private access token."
        case .bootstrap: "Enter one or more IPv4 or IPv6 addresses separated by commas."
        case .vpnCredentials: "Enter the VPN server’s DNS name, username, and password."
        case .vpnActive: "Disconnect the VPN before replacing its configuration."
        case .filterConfiguration: "The build needs a PIR server address and its matching Bloom filter data."
        case .keychain(let status): "The VPN password could not be stored (Keychain error \(status))."
        }
    }
}

@MainActor
final class Protection: ObservableObject {
    @Published private(set) var dnsStatus = "Unknown"
    @Published private(set) var vpnStatus = "Unknown"
    @Published private(set) var urlStatus = "Unknown"

    func refresh() async {
        let dns = NEDNSSettingsManager.shared()
        let vpn = NEVPNManager.shared()
        let filter = NEURLFilterManager.shared
        do {
            try await dns.loadFromPreferences()
            dnsStatus = dns.dnsSettings == nil ? "Not configured" : (dns.isEnabled ? "Enabled" : "Saved, disabled in Settings")
        } catch {
            dnsStatus = "Couldn’t read DNS settings"
        }
        do {
            try await vpn.loadFromPreferences()
            updateVPNStatus(vpn.connection.status)
        } catch {
            vpnStatus = "Couldn’t read VPN settings"
        }
        do {
            try await filter.loadFromPreferences()
            let status = await filter.status
            if filter.isEnabled {
                urlStatus = switch status {
                case .invalid: "Not configured"
                case .stopped: "Stopped"
                case .starting: "Starting"
                case .running: "Running"
                case .stopping: "Stopping"
                @unknown default: "Unknown"
                }
            } else {
                urlStatus = "Disabled"
            }
        } catch {
            urlStatus = "Couldn’t read URL filter settings"
        }
    }

    func configureDNS(origin: String, accessToken: String, bootstrap: String, profile: DNSProfile) async throws {
        guard let server = Self.httpsOrigin(origin) else { throw SetupError.dnsOrigin }
        let token = accessToken.trimmingCharacters(in: .whitespacesAndNewlines)
        let ascii = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        guard (32...86).contains(token.utf8.count),
              token.unicodeScalars.allSatisfy(ascii.contains) else { throw SetupError.dnsToken }

        let addresses = bootstrap.split(separator: ",", omittingEmptySubsequences: false).map {
            $0.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        guard !addresses.isEmpty, addresses.allSatisfy({ IPv4Address($0) != nil || IPv6Address($0) != nil }) else {
            throw SetupError.bootstrap
        }
        let settings = NEDNSOverHTTPSSettings(servers: addresses)
        settings.serverURL = server.appendingPathComponent("dns-query")
            .appendingPathComponent(token).appendingPathComponent(profile.rawValue)

        let manager = NEDNSSettingsManager.shared()
        try await manager.loadFromPreferences()
        manager.localizedDescription = "Zen Encrypted DNS"
        manager.dnsSettings = settings
        try await manager.saveToPreferences()
    }

    func removeDNS() async throws {
        let manager = NEDNSSettingsManager.shared()
        try await manager.loadFromPreferences()
        if manager.dnsSettings != nil { try await manager.removeFromPreferences() }
    }

    func configureVPN(gateway: String, username: String, password: String) async throws {
        let host = gateway.trimmingCharacters(in: .whitespacesAndNewlines)
        let account = username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let gatewayURL = Self.httpsOrigin("https://" + host), gatewayURL.host == host, gatewayURL.port == nil,
              host.contains("."), IPv4Address(host) == nil, !account.isEmpty, !password.isEmpty else {
            throw SetupError.vpnCredentials
        }

        let manager = NEVPNManager.shared()
        try await manager.loadFromPreferences()
        let status = manager.connection.status
        guard status == .invalid || status == .disconnected else { throw SetupError.vpnActive }

        let priorPassword = manager.protocolConfiguration?.passwordReference
        let reference = try VPNKeychain.store(password)
        let protocolConfig = NEVPNProtocolIKEv2()
        protocolConfig.serverAddress = host
        protocolConfig.remoteIdentifier = host
        // EAP authenticates the user. The gateway presents a system-trusted certificate for this name.
        protocolConfig.authenticationMethod = .none
        protocolConfig.useExtendedAuthentication = true
        protocolConfig.username = account
        protocolConfig.passwordReference = reference
        protocolConfig.includeAllNetworks = true

        manager.protocolConfiguration = protocolConfig
        manager.localizedDescription = "Zen VPN"
        manager.isEnabled = true
        do {
            try await manager.saveToPreferences()
        } catch {
            VPNKeychain.remove(reference)
            throw error
        }
        if let priorPassword { VPNKeychain.remove(priorPassword) }
    }

    func connectVPN() async throws {
        let manager = NEVPNManager.shared()
        try await manager.loadFromPreferences()
        try manager.connection.startVPNTunnel()
    }

    func disconnectVPN() {
        NEVPNManager.shared().connection.stopVPNTunnel()
    }

    func removeVPN() async throws {
        let manager = NEVPNManager.shared()
        try await manager.loadFromPreferences()
        guard manager.connection.status == .invalid || manager.connection.status == .disconnected else {
            throw SetupError.vpnActive
        }
        guard let configuration = manager.protocolConfiguration else { return }
        try await manager.removeFromPreferences()
        if let reference = configuration.passwordReference { VPNKeychain.remove(reference) }
    }

    func updateVPNStatus(_ status: NEVPNStatus) {
        vpnStatus = switch status {
        case .invalid: "Not configured"
        case .disconnected: "Disconnected"
        case .connecting: "Connecting"
        case .connected: "Connected"
        case .reasserting: "Reconnecting"
        case .disconnecting: "Disconnecting"
        @unknown default: "Unknown"
        }
    }

    static var pirOrigin: String? {
        let configuration = Bundle.main.object(forInfoDictionaryKey: "NSPIRConfiguration") as? [String: String]
        return configuration?["PIRServerURL"]
    }

    func enableURLFilter(token: String) async throws {
        let extensionURL = Bundle.main.bundleURL.appendingPathComponent("Extensions/ZenURLFilter.appex")
        guard let provider = Bundle(url: extensionURL),
              let providerID = provider.bundleIdentifier,
              provider.url(forResource: "bloom_filter", withExtension: "plist", subdirectory: "FilterData") != nil,
              let origin = Self.pirOrigin, let server = Self.httpsOrigin(origin),
              server.host?.hasSuffix(".invalid") == false,
              !token.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw SetupError.filterConfiguration
        }
        let configuration = Bundle.main.object(forInfoDictionaryKey: "NSPIRConfiguration") as? [String: String]
        let issuer = configuration?["PrivacyPassIssuerURL"].flatMap(Self.httpsOrigin)
        let manager = NEURLFilterManager.shared
        try await manager.loadFromPreferences()
        try manager.setConfiguration(
            pirServerURL: server,
            pirPrivacyPassIssuerURL: issuer,
            pirAuthenticationToken: token.trimmingCharacters(in: .whitespacesAndNewlines),
            controlProviderBundleIdentifier: providerID
        )
        manager.prefilterFetchInterval = 3600
        manager.shouldFailClosed = false
        manager.isEnabled = true
        do {
            try await manager.saveToPreferences()
        } catch NEURLFilterManager.Error.configurationUnchanged {
            return
        }
    }

    func removeURLFilter() async throws {
        let manager = NEURLFilterManager.shared
        try await manager.loadFromPreferences()
        try await manager.removeFromPreferences()
    }

    private static func httpsOrigin(_ raw: String) -> URL? {
        guard let parts = URLComponents(string: raw.trimmingCharacters(in: .whitespacesAndNewlines)),
              parts.scheme == "https", let host = parts.host, !host.isEmpty,
              parts.user == nil, parts.password == nil, parts.query == nil, parts.fragment == nil,
              parts.path.isEmpty || parts.path == "/" else { return nil }
        return parts.url
    }
}

private enum VPNKeychain {
    static func store(_ password: String) throws -> Data {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: (Bundle.main.bundleIdentifier ?? "org.zenfork.ios") + ".vpn",
            kSecAttrAccount as String: UUID().uuidString,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: Data(password.utf8),
            kSecReturnPersistentRef as String: true
        ]
        var result: CFTypeRef?
        let status = SecItemAdd(query as CFDictionary, &result)
        guard status == errSecSuccess, let reference = result as? Data else { throw SetupError.keychain(status) }
        return reference
    }

    static func remove(_ reference: Data) {
        let query = [kSecValuePersistentRef as String: reference]
        _ = SecItemDelete(query as CFDictionary)
    }
}
