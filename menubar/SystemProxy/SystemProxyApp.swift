// PawsOff System Proxy — macOS Menu Bar App
//
// Enterprise system-wide protection. Not just for developers —
// protects everyone in the organisation using any AI tool:
// ChatGPT in Safari, Claude in Slack, Copilot in VS Code,
// Notion AI, Grammarly, any AI API call from any app.
//
// Central policy with locked rules that users cannot override.
// Everything vaulted locally on each machine.

import Cocoa
import NetworkExtension
import os.log

class SystemProxyApp: NSObject, NSApplicationDelegate {

    var statusItem: NSStatusItem!
    let logger = Logger(subsystem: "dev.mdkt.pawsoff.proxy", category: "app")

    // Enterprise policy: synced from org, locked rules can't be changed locally
    struct OrgPolicy: Codable {
        let orgName: String
        let orgId: String
        let syncUrl: String          // Where to fetch the latest policy
        let syncInterval: Int        // Seconds between syncs
        let lockedRules: [String]    // Glob patterns that users CANNOT override
        let customRulesAllowed: Bool // Can users add their own rules?
        let redactionTypes: [String] // Which PII types are enforced org-wide
        let reportingUrl: String?    // Where to send anonymized compliance reports
        let forceEnabled: Bool       // Can the user disable the proxy?
    }

    // Protection stats
    struct Stats {
        var redactions: Int = 0
        var blocked: Int = 0
        var sessionsProtected: Int = 0
        var appsProtected: Set<String> = []
        var lastActivity: Date?
    }

    var stats = Stats()
    var proxyManager: NETunnelProviderManager?

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupMenuBar()
        loadOrCreateProxyConfiguration()
    }

    // MARK: - Menu Bar

    func setupMenuBar() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)

        if let button = statusItem.button {
            if #available(macOS 11.0, *) {
                button.image = NSImage(systemSymbolName: "shield.checkered",
                                       accessibilityDescription: "PawsOff Protection")
                button.image?.isTemplate = true
            } else {
                button.title = "🛡"
            }
        }

        let menu = NSMenu()

        let statusItem = NSMenuItem(title: "Protection: Active", action: nil, keyEquivalent: "")
        statusItem.isEnabled = false
        menu.addItem(statusItem)

        menu.addItem(NSMenuItem.separator())

        let statsItem = NSMenuItem(title: "0 redactions today", action: nil, keyEquivalent: "")
        statsItem.isEnabled = false
        statsItem.tag = 100 // For updating
        menu.addItem(statsItem)

        let appsItem = NSMenuItem(title: "0 apps protected", action: nil, keyEquivalent: "")
        appsItem.isEnabled = false
        appsItem.tag = 101
        menu.addItem(appsItem)

        menu.addItem(NSMenuItem.separator())

        menu.addItem(NSMenuItem(title: "Open Dashboard", action: #selector(openDashboard), keyEquivalent: "d"))
        menu.addItem(NSMenuItem(title: "View Policy", action: #selector(viewPolicy), keyEquivalent: "p"))

        menu.addItem(NSMenuItem.separator())

        let orgItem = NSMenuItem(title: "Managed by: (not enrolled)", action: nil, keyEquivalent: "")
        orgItem.isEnabled = false
        orgItem.tag = 102
        menu.addItem(orgItem)

        menu.addItem(NSMenuItem.separator())
        menu.addItem(NSMenuItem(title: "Quit PawsOff", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q"))

        self.statusItem.menu = menu
    }

    // MARK: - Proxy Management

    func loadOrCreateProxyConfiguration() {
        NETunnelProviderManager.loadAllFromPreferences { managers, error in
            if let error = error {
                self.logger.error("Failed to load proxy config: \(error.localizedDescription)")
                return
            }

            if let existing = managers?.first {
                self.proxyManager = existing
                self.logger.info("Loaded existing proxy configuration")
                self.startProxy()
            } else {
                self.createProxyConfiguration()
            }
        }
    }

    func createProxyConfiguration() {
        let manager = NETunnelProviderManager()
        manager.localizedDescription = "PawsOff AI Protection"

        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = "dev.mdkt.pawsoff.proxy.extension"
        proto.serverAddress = "127.0.0.1" // Local only
        manager.protocolConfiguration = proto
        manager.isEnabled = true

        manager.saveToPreferences { error in
            if let error = error {
                self.logger.error("Failed to save proxy config: \(error.localizedDescription)")
                return
            }

            self.proxyManager = manager
            self.logger.info("Created proxy configuration")
            self.startProxy()
        }
    }

    func startProxy() {
        guard let manager = proxyManager else { return }

        do {
            try manager.connection.startVPNTunnel()
            logger.info("System proxy started — all AI traffic is now protected")
        } catch {
            logger.error("Failed to start proxy: \(error.localizedDescription)")
        }
    }

    // MARK: - Actions

    @objc func openDashboard() {
        // Launch pawsoff dashboard or open in browser
        if let url = URL(string: "http://127.0.0.1:4400") {
            NSWorkspace.shared.open(url)
        }
    }

    @objc func viewPolicy() {
        // Open the policy file in the default editor
        let home = FileManager.default.homeDirectoryForCurrentUser
        let policyFile = home.appendingPathComponent(".pawsoff.yml")
        if FileManager.default.fileExists(atPath: policyFile.path) {
            NSWorkspace.shared.open(policyFile)
        }
    }
}

// MARK: - Entry Point

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = SystemProxyApp()
app.delegate = delegate
app.run()
