import NetworkExtension
import SwiftUI

@main
struct ZenMobileApp: App {
    var body: some Scene {
        WindowGroup { ProtectionView() }
    }
}

private struct ProtectionView: View {
    @StateObject private var protection = Protection()
    @Environment(\.scenePhase) private var phase
    @State private var busy = false
    @State private var message: String?

    @State private var dnsOrigin = ""
    @State private var dnsToken = ""
    @State private var bootstrap = ""
    @State private var dnsProfile: DNSProfile = .both

    @State private var gateway = ""
    @State private var account = ""
    @State private var password = ""
    @State private var pirToken = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("Encrypted DNS") {
                    LabeledContent("Status", value: protection.dnsStatus)
                    TextField("HTTPS server origin", text: $dnsOrigin)
                        .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                    TextField("Resolver IP addresses", text: $bootstrap)
                        .keyboardType(.numbersAndPunctuation).autocorrectionDisabled()
                    SecureField("DNS access token", text: $dnsToken)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                    Picker("Filter", selection: $dnsProfile) {
                        ForEach(DNSProfile.allCases) { Text($0.title).tag($0) }
                    }
                    Button("Save DNS settings") {
                        perform("Enable Zen Encrypted DNS in iOS Settings if prompted.") {
                            try await protection.configureDNS(origin: dnsOrigin, accessToken: dnsToken, bootstrap: bootstrap, profile: dnsProfile)
                            dnsToken = ""
                        }
                    }
                    Button("Remove Zen DNS settings", role: .destructive) { perform { try await protection.removeDNS() } }
                }

                Section {
                    LabeledContent("Status", value: protection.vpnStatus)
                    TextField("IKEv2 gateway hostname", text: $gateway)
                        .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                    TextField("Username", text: $account)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                    SecureField("VPN password", text: $password)
                    Button("Save VPN configuration") {
                        perform {
                            try await protection.configureVPN(gateway: gateway, username: account, password: password)
                            password = ""
                        }
                    }
                    Button("Connect VPN") { perform { try await protection.connectVPN() } }
                    Button("Disconnect VPN") { protection.disconnectVPN() }
                    Button("Remove Zen VPN", role: .destructive) { perform { try await protection.removeVPN() } }
                } header: {
                    Text("VPN")
                } footer: {
                    Text("The VPN gateway controls DNS while connected. Use a gateway configured with Zen DNS to keep filtering active inside the tunnel.")
                }

                Section("App URL filter") {
                    LabeledContent("Status", value: protection.urlStatus)
                    if let origin = Protection.pirOrigin { LabeledContent("PIR server", value: origin) }
                    SecureField("PIR access token", text: $pirToken)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                    Button("Enable URL filter") {
                        perform {
                            try await protection.enableURLFilter(token: pirToken)
                            pirToken = ""
                        }
                    }
                    Button("Remove Zen URL filter", role: .destructive) { perform { try await protection.removeURLFilter() } }
                }
                if let message { Section { Text(message) } }
            }
            .disabled(busy)
            .navigationTitle("Zen")
            .task { await protection.refresh() }
            .onChange(of: phase) { _, phase in
                if phase == .active && !busy { Task { await protection.refresh() } }
            }
            .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { notification in
                if let connection = notification.object as? NEVPNConnection {
                    protection.updateVPNStatus(connection.status)
                }
            }
            .toolbar {
                Button("Refresh", systemImage: "arrow.clockwise") { perform {} }.disabled(busy)
            }
        }
    }

    private func perform(_ success: String? = nil, operation: @escaping () async throws -> Void) {
        busy = true
        message = nil
        Task { @MainActor in
            defer { busy = false }
            do {
                try await operation()
                message = success
            } catch let error as SetupError {
                message = error.localizedDescription
            } catch {
                // Some provider errors can embed a private resolver URL or account information.
                message = "iOS couldn’t complete the operation (error \((error as NSError).code)). Check Settings and the server configuration."
            }
            await protection.refresh()
        }
    }
}
