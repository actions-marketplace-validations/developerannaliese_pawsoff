// PawsOff — native macOS menu bar + window app with real vibrancy.
//
// Build:  swiftc -framework Cocoa -framework WebKit PawsOff.swift -o PawsOff
// Run:    ./PawsOff

import Cocoa
import WebKit

class AppDelegate: NSObject, NSApplicationDelegate, WKNavigationDelegate {
    var statusItem: NSStatusItem!
    var window: NSWindow!
    var webView: WKWebView!
    var serverProcess: Process?
    let port = 4400

    func applicationDidFinishLaunching(_ notification: Notification) {
        startServer()

        // ── Menu bar icon ──
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        if let button = statusItem.button {
            let trayB64 = "iVBORw0KGgoAAAANSUhEUgAAACQAAAAkCAYAAADhAJiYAAAAAXNSR0IArs4c6QAAAERlWElmTU0AKgAAAAgAAYdpAAQAAAABAAAAGgAAAAAAA6ABAAMAAAABAAEAAKACAAQAAAABAAAAJKADAAQAAAABAAAAJAAAAAAqDuP8AAAELklEQVRYCe1WzW8bRRSfNzNrO/EXqdKINARV9IDUipZDC4dW/AFcEJUqQFQo2ImTSD2ggsKBSyQ+RImEuFRKiJ3mwAUCCKiKOKEqouUAqkAcOAASrRRTyKfdOKm9OzO8t2adzWI7dm8Iz8HzPn6/N2/evJ0xY53RqUCnAv+zCsC97nd8fKPH1l1PGCiv5KYT17w4qdGN40J2Ddqlwrfz8323PXurM28V6McNja0ftJW4KgR8JsBaTGeKF8ifHi2+IiB0nRv+qYxEr2Uym4/4ea3ILSc0OWlqWKH5hBWKHXWcbaa1g3bzcnrkzrPMmNeMMZbjbDEpIg8po173kvDzPVu9ec8jS42uHxMsPMk4DBjlXIlHY+8US8VFLkLHtar8E5PC6EXG4CQKgoycS0r2FwZ6GJg8D1z2a6dypTiQeHthEjwiQXcNuUsLKC9k1h4Exi8LGR7UusJkKHqiUCrEObAisJ29AAAuDrdxqg1jNBbO7MfUPhEy0muMw6xw/LFkvhBD0EQNGBBqxxCwu6oF/DlLxgZte5MprIZtbzFc/HnD+A0AwXDXTMouXFcvM67fQuevUkZxQh/gXoGFUO6lIyS+g3zDYPhsZrm/3npka5qQMexhY1SNW90160P757ZTmsIqLWlt/4SVGZqb6fmRa5ZSuvw9cJE3qjKNxK/o6Lzh8hkko2ANeLbg3DQhMLBEu/UGHQ3usGxrvTT3/n0T2u46urG69nh2JvklYWZnE9cLq7+fBGUfy84mx7FEP3NueXSqLsp6uwxmpWYMCDvpBxykKhAfgbP1khDhGDYos6woHlvx8qEHkjfJn8vBGs3+sbBwhBrWXVAZ/TE4d4kf9fjlcvGLg/cnb/k5ftnXhn7zjvzi8PpT0oq8SQ2Kx3dVVTbPXbrUv0yIVGr5ALe6H9XMOUQ6Z/I3bW/9MDe3P086jZGR4tNMiDdQ7NVafx2xzLmLFxOrrrPOz54JESeTyXdrnYhns7E/SU+nC/twkVeBm7P4FR6g5qZhsIqG6bzR8AF28YVcLulWMMh3wQ1+WkrIz6WqgAx/KK3uU1qV6a7xu937h4swfVHfGKf8jL9au4ANlKZNHeScOWMEyNCUlN2nHLv0r2QITwmSjzCEJU4wTjO9rYSSydIR/HJOK7XdLKbrq2LgdJWzJ7wGaCshA+ow3iuR6n1Si1FXIIyLRU5dQANjewkxXcbWbRCqntlQkyOn9dFWQqDZDeyRFe+rarYMYVwscprhgr62Esrlem4C5+9xsPDWbUwln4tBLHGCizbTG0dtwCqs3ppSzt13cVFND2v1IcVXDZ8Fkqs2rglD2AZhGprbvoe8SEPDhSeF5KN4jCewU/aRHVNaw79x3ylHz8xnq++bh291vueEvAXGxu70VQy4fydCYP6Yno7/5fk6c6cCnQp0KvBfrMDfQLSnp2TMEN0AAAAASUVORK5CYII="
            if let data = Data(base64Encoded: trayB64), let img = NSImage(data: data) {
                img.size = NSSize(width: 18, height: 18)
                img.isTemplate = true
                button.image = img
            } else {
                button.title = "\u{1F43E}"
            }
            button.action = #selector(toggleWindow)
            button.target = self
        }

        // ── Web view — transparent so native vibrancy shows through ──
        let config = WKWebViewConfiguration()
        config.preferences.setValue(true, forKey: "developerExtrasEnabled")
        webView = WKWebView(frame: .zero, configuration: config)
        webView.navigationDelegate = self
        webView.setValue(false, forKey: "drawsBackground")

        // ── Vibrancy view — real macOS frosted glass ──
        let vibrancy = NSVisualEffectView()
        vibrancy.blendingMode = .behindWindow
        vibrancy.material = .sidebar
        vibrancy.state = .active

        // Layer the WebView on top of the vibrancy
        vibrancy.addSubview(webView)
        webView.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            webView.topAnchor.constraint(equalTo: vibrancy.topAnchor),
            webView.bottomAnchor.constraint(equalTo: vibrancy.bottomAnchor),
            webView.leadingAnchor.constraint(equalTo: vibrancy.leadingAnchor),
            webView.trailingAnchor.constraint(equalTo: vibrancy.trailingAnchor),
        ])

        // ── Window ──
        let w: CGFloat = 420, h: CGFloat = 640
        let screen = NSScreen.main?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)

        window = NSWindow(
            contentRect: NSRect(x: screen.maxX - w - 16, y: screen.maxY - h - 8, width: w, height: h),
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered, defer: false
        )
        window.title = "PawsOff"
        window.titlebarAppearsTransparent = true
        window.titleVisibility = .hidden
        window.isMovableByWindowBackground = true
        window.minSize = NSSize(width: 380, height: 500)
        window.contentView = vibrancy
        window.isReleasedWhenClosed = false
        window.level = .floating
        window.collectionBehavior = [.canJoinAllSpaces, .transient]
        window.isOpaque = true
        window.backgroundColor = .white

        // Hide the document icon in the title bar
        window.standardWindowButton(.documentIconButton)?.isHidden = true

        // ── App icon — embedded PawsOff logo ──
        let b64 = "iVBORw0KGgoAAAANSUhEUgAAAIAAAACACAYAAADDPmHLAAAEHklEQVR4nO3cP4gUSRTH8UGRMxNB8B9oJhgYGYjJgYHgcuIhCCYeCA8eJiYqCC4IBmJmIIeRgVx+IJgYHN5FB4fZLmhyGCwGBqL+MFe3sAaWwXG3Z6qmqru+H3iw7tjV9d4bdvpP9YxGAAAAAAAAAAAAAAAAAAAAAAAAAFAFcx0212Vz3YkRfj5cy3jIxFzHzfXMXF+mRHjteKnxkJG5rv+gUZNxfdHjISNzLXdo1jiWFzUeMjLX2RmaNY6zucdDZub6MEfDPuQeDxmZ6+oczRrH1VzjITNzrSVo2Fqu8ZCRufYkaNY49qQer3R9esVcR8x1yVw3Y4Sfj2yyzcWEDbuYerxUeQ6auc6b6+8fFDK8dn7KtncTNuxu6vFS5TlY5nrcoaCPv7P9o4QNe5R6vFR5Do65tpnrnxmKGrbZtmGcqt8AqfIcHHM9maOwTzaMU/VHQKo8B8Vc1xIU99qo/oPAP1LlORjm+slcnxMU5nMcq+bTwGR5lu5bMua6lbDAt0b1Xgj6mDrPQTDX64SFeT2q91Lwu9R59p65DiQsyjgOjOq7GaRcefaauS5kKMyFUX23g+/lyrPXZlxgsVkszzl+8gUhufPsLXPdz1CY+xP7KL4kbBF59tKiClN6UShvgCkW/aex1LJwPgKmyHkQWJNW8uws52lgTVrJcyY5LgTVqJU8O8txKbhGreTZWeqbQaXzmaaVPGeS8nZwzVrJcyatLJRoJc/OWlkq1UqeMyuxWNJce811zFw/m2vJXL/GWIq/C6/tTbGvDftkUeg0uZdLm+uQuX6J1/Ufmuvp+r9fmOt/c7011/sYb+PvXsT/8zBuE7Y9VHuevZfygQlz7TTX6fWj6NuxmfOs8lmLY9yOY+6sJU9MMNcOc50z1wNzrSY4Cp+M1Th22MeO0vliA3OdiIsxcjT+e2+EsK8TpfNunrm2m+u3+Gc6d+Mn42nc9/bSdWhSXMZ9w1wrBZo/jpU4B54GXiRz7YsHZimWcc8ba3Eu+0rXpQnm2hVvuLypoPnjeBPntKt0fQZv/Zz9irleVdD0yQhzulK6PoNmrjPm+quCZk+LMLczpes0SOY6GM/DSzd5swhzPFi6XoMTr5q9rKDBm0WY46XS9RoUc+2P1+dLN3erEea6v3TdBiPerfuvgsZuNcJcl0rXbTDiCptPFTR2q/FpsCt6Fs1cu831ewVN7RphzrtL16/3zHXUXH9W0NCuEeZ8tHT9es9cJ831vIKGdo0w55Ol69d75jplrn8raGjXCHM+Vbp+vccboHF8BDSOg8DGcRoILgS1jkvBjeNmELgd3DoWhIAlYWBRaPNYFg4eDAGPhoGHQzHG4+HgCyLwTc1fEYMFq+VLolCJEl8TBwAAAAAAAAAAAAAAAAAAAAAAAAAAAABpfAX7YLzxvLC4rwAAAABJRU5ErkJggg=="
        if let data = Data(base64Encoded: b64), let icon = NSImage(data: data) {
            NSApp.applicationIconImage = icon
        }

        // Clear WebView cache so UI changes always show
        WKWebsiteDataStore.default().removeData(
            ofTypes: WKWebsiteDataStore.allWebsiteDataTypes(),
            modifiedSince: Date.distantPast) { [self] in
            webView.load(URLRequest(url: URL(string: "http://127.0.0.1:\(port)?t=\(Int(Date().timeIntervalSince1970))")!))
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        serverProcess?.terminate()
    }

    @objc func toggleWindow() {
        if window.isVisible {
            window.orderOut(nil)
        } else {
            window.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            webView.load(URLRequest(url: URL(string: "http://127.0.0.1:\(port)?t=\(Int(Date().timeIntervalSince1970))")!))
        }
    }

    func startServer() {
        let myDir = URL(fileURLWithPath: #file).deletingLastPathComponent().path
        let possiblePaths = [
            myDir + "/../bin/pawsoff.js",
            myDir + "/bin/pawsoff.js",
        ]
        let nodePaths = ["/opt/homebrew/bin/node", "/usr/local/bin/node", "/usr/bin/env"]
        let nodePath = nodePaths.first { FileManager.default.fileExists(atPath: $0) } ?? "/usr/bin/env"

        guard let scriptPath = possiblePaths.first(where: { FileManager.default.fileExists(atPath: $0) }) else {
            NSLog("PawsOff: Could not find pawsoff.js"); return
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: nodePath)
        process.arguments = nodePath.hasSuffix("/env")
            ? ["node", scriptPath, "dashboard", "--no-open", "--port", String(port)]
            : [scriptPath, "dashboard", "--no-open", "--port", String(port)]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        process.currentDirectoryURL = URL(fileURLWithPath: scriptPath)
            .deletingLastPathComponent().deletingLastPathComponent()

        do { try process.run(); serverProcess = process }
        catch { NSLog("PawsOff: \(error)") }
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) {
            webView.load(URLRequest(url: URL(string: "http://127.0.0.1:\(self.port)")!))
        }
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
