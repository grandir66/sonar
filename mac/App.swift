// Finestra per Mac: avvia il motore e mostra la sua pagina locale.
import Cocoa
import WebKit

final class App: NSObject, NSApplicationDelegate, WKUIDelegate, WKNavigationDelegate {
    var finestra: NSWindow!
    var web: WKWebView!
    let motore = Process()
    var resto = Data()
    var chiudo = false

    func applicationDidFinishLaunching(_ n: Notification) {
        menu()
        finestra = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1600, height: 960),
                            styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
        finestra.title = "Sonar"
        finestra.minSize = NSSize(width: 1100, height: 700)
        finestra.center()
        finestra.setFrameAutosaveName("principale")
        web = WKWebView(frame: .zero)
        web.uiDelegate = self
        web.navigationDelegate = self
        finestra.contentView = web
        finestra.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        avvia()
    }

    func avvia() {
        motore.executableURL = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/engine")
        motore.arguments = ["--no-open"]
        let uscita = Pipe()
        motore.standardOutput = uscita
        uscita.fileHandleForReading.readabilityHandler = { h in
            let d = h.availableData
            if d.isEmpty { h.readabilityHandler = nil; return }
            DispatchQueue.main.async {
                self.resto.append(d)
                guard self.web.url == nil, let i = self.resto.firstIndex(of: 10),
                      let s = String(data: self.resto[..<i], encoding: .utf8), let u = URL(string: s) else { return }
                self.web.load(URLRequest(url: u))
            }
        }
        motore.terminationHandler = { _ in DispatchQueue.main.async { if !self.chiudo { self.errore("The engine stopped. Saved sessions are in Documents, in the Sonar folder.") } } }
        do { try motore.run() } catch { errore("The engine does not start: \(error.localizedDescription)") }
    }

    func errore(_ t: String) {
        let a = NSAlert()
        a.messageText = "Sonar"
        a.informativeText = t
        a.runModal()
        NSApp.terminate(nil)
    }

    func menu() {
        let m = NSMenu()
        func voce(_ titolo: String, _ v: [(String, Selector, String)]) {
            let i = NSMenuItem(), s = NSMenu(title: titolo)
            for (t, a, k) in v { s.addItem(withTitle: t, action: a, keyEquivalent: k) }
            i.submenu = s
            m.addItem(i)
        }
        voce("Sonar", [("Register This Computer…", #selector(codiceInvio), ""), ("Hide Sonar", #selector(NSApplication.hide(_:)), "h"), ("Quit Sonar", #selector(NSApplication.terminate(_:)), "q")])
        voce("Edit", [("Undo", Selector(("undo:")), "z"), ("Cut", #selector(NSText.cut(_:)), "x"), ("Copy", #selector(NSText.copy(_:)), "c"),
                          ("Paste", #selector(NSText.paste(_:)), "v"), ("Select All", #selector(NSText.selectAll(_:)), "a")])
        voce("Window", [("Minimize", #selector(NSWindow.performMiniaturize(_:)), "m"), ("Enter Full Screen", #selector(NSWindow.toggleFullScreen(_:)), "f")])
        NSApp.mainMenu = m
    }

    // Il codice che autorizza questo computer a inviare le sessioni: la finestra è nella pagina.
    @objc func codiceInvio() { web?.evaluateJavaScript("codiceInvio()", completionHandler: nil) }

    func webView(_ w: WKWebView, runOpenPanelWith p: WKOpenPanelParameters, initiatedByFrame f: WKFrameInfo, completionHandler fine: @escaping ([URL]?) -> Void) {
        let o = NSOpenPanel()
        o.message = "Choose a saved session (.json) or a capture (.pcap, .pcapng)"
        o.beginSheetModal(for: finestra) { fine($0 == .OK ? o.urls : nil) }
    }

    // La finestra resta sulla pagina locale: niente navigazione altrove.
    func webView(_ w: WKWebView, decidePolicyFor a: WKNavigationAction, decisionHandler d: @escaping (WKNavigationActionPolicy) -> Void) {
        d(a.request.url?.host == "127.0.0.1" ? .allow : .cancel)
    }

    // Prova automatica: con SONAR_PHOTO=<file.png> l'app fotografa la propria finestra e si chiude.
    func webView(_ w: WKWebView, didFinish n: WKNavigation!) {
        guard let f = ProcessInfo.processInfo.environment["SONAR_PHOTO"] else { return }
        DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
            w.takeSnapshot(with: nil) { i, _ in
                if let d = i?.tiffRepresentation, let r = NSBitmapImageRep(data: d) { try? r.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: f)) }
                NSApp.terminate(nil)
            }
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ s: NSApplication) -> Bool { true }
    func applicationWillTerminate(_ n: Notification) {
        chiudo = true
        if motore.isRunning { motore.terminate(); let t = Date(); while motore.isRunning && Date().timeIntervalSince(t) < 5 { usleep(50_000) } }
    }
}

let app = NSApplication.shared
let delegato = App()
app.delegate = delegato
app.setActivationPolicy(.regular)
app.run()
