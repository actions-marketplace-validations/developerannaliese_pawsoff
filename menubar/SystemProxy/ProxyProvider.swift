// PawsOff System Proxy — NETransparentProxyProvider
//
// Intercepts HTTPS traffic to AI API domains system-wide.
// Non-AI traffic passes through untouched.
// AI traffic is decrypted, PII is redacted, then forwarded.
//
// This is the enterprise component — installed by IT, runs for all users,
// reports to the central dashboard.

import NetworkExtension
import os.log

class ProxyProvider: NETransparentProxyProvider {

    private let logger = Logger(subsystem: "dev.mdkt.pawsoff.proxy", category: "proxy")

    // AI API domains to intercept — all others pass through
    private let aiDomains: Set<String> = [
        "api.anthropic.com",
        "api.openai.com",
        "generativelanguage.googleapis.com",
        "api.cohere.com",
        "api.mistral.ai",
        "api.together.xyz",
        "api.groq.com",
    ]

    override func startProxy(options: [String: Any]? = nil) async throws {
        logger.info("PawsOff system proxy starting")

        // Load policy and vault config
        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")

        // Only intercept HTTPS (port 443) to AI domains
        let rules = aiDomains.map { domain in
            NENetworkRule(
                remoteNetwork: NWHostEndpoint(hostname: domain, port: "443"),
                remotePrefix: 0,
                localNetwork: nil,
                localPrefix: 0,
                protocol: .TCP,
                direction: .outbound
            )
        }

        settings.includedNetworkRules = rules

        try await setTunnelNetworkSettings(settings)
        logger.info("PawsOff system proxy started — intercepting \(self.aiDomains.count) AI domains")
    }

    override func stopProxy(with reason: NEProviderStopReason) async {
        logger.info("PawsOff system proxy stopping: \(String(describing: reason))")
    }

    override func handleNewFlow(_ flow: NETransparentProxyFlow) -> Bool {
        guard let tcpFlow = flow as? NETransparentProxyTCPFlow else {
            return false
        }

        // Check if this flow is to an AI domain
        guard let endpoint = tcpFlow.remoteEndpoint as? NWHostEndpoint,
              aiDomains.contains(endpoint.hostname) else {
            return false // Let non-AI traffic pass through
        }

        logger.debug("Intercepting flow to \(endpoint.hostname)")

        // Handle the flow in a background task
        Task {
            await handleAIFlow(tcpFlow, domain: endpoint.hostname)
        }

        return true
    }

    private func handleAIFlow(_ flow: NETransparentProxyTCPFlow, domain: String) async {
        // Open connection to the AI API
        flow.open(withLocalEndpoint: nil) { error in
            if let error = error {
                self.logger.error("Failed to open flow: \(error.localizedDescription)")
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }

            // Start reading data from the app
            self.readAndRedact(flow, domain: domain)
        }
    }

    private func readAndRedact(_ flow: NETransparentProxyTCPFlow, domain: String) {
        flow.readData { data, error in
            if let error = error {
                self.logger.error("Read error: \(error.localizedDescription)")
                flow.closeReadWithError(error)
                return
            }

            guard let data = data, !data.isEmpty else {
                flow.closeReadWithError(nil)
                return
            }

            // TODO: TLS decryption, PII detection, redaction
            // For now, pass through and log
            // The actual implementation will:
            // 1. Terminate TLS using the PawsOff CA cert
            // 2. Parse the HTTP request body (JSON)
            // 3. Run PawsOff redaction on text content
            // 4. Re-encrypt and forward to the real API
            // 5. On response, restore real values from vault

            self.logger.info("[\(domain)] \(data.count) bytes — redaction pending")

            // Forward data (passthrough for now)
            flow.write(data) { writeError in
                if let writeError = writeError {
                    self.logger.error("Write error: \(writeError.localizedDescription)")
                    flow.closeWriteWithError(writeError)
                    return
                }

                // Continue reading
                self.readAndRedact(flow, domain: domain)
            }
        }
    }
}
