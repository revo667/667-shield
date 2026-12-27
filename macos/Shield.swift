import Cocoa
import WebKit

@main
@MainActor
final class Shield: NSObject, NSApplicationDelegate, WKUIDelegate, WKNavigationDelegate {
    private let window = NSWindow(contentRect: NSRect(x:0,y:0,width:1120,height:752),
        styleMask: [.titled,.closable,.miniaturizable,.resizable], backing:.buffered, defer:false)
    private var initial = true
    private let view = WKWebView()
    private let worker = FileWorker()
    static func main() {
        let app = NSApplication.shared
        let delegate = Shield()
        app.delegate = delegate
        app.setActivationPolicy(.regular)
        withExtendedLifetime(delegate) { app.run() }
    }

    func applicationDidFinishLaunching(_ note: Notification) {
        let menu = NSMenu()
        let main = NSMenu()
        menu.addItem(withTitle:"", action:nil, keyEquivalent:"").submenu = main
        main.addItem(withTitle:"667 Shield’dan çık", action:#selector(NSApplication.terminate(_:)), keyEquivalent:"q")
        let edit = NSMenu(title:"Düzen")
        menu.addItem(withTitle:"", action:nil, keyEquivalent:"").submenu = edit
        for (title,action,key) in [("Kes","cut:","x"),("Kopyala","copy:","c"),("Yapıştır","paste:","v"),("Tümünü seç","selectAll:","a")] {
            edit.addItem(withTitle:title, action:Selector(action), keyEquivalent:key)
        }
        NSApp.mainMenu = menu
        window.title = "667 Shield"
        window.appearance = NSAppearance(named:.darkAqua)
        window.minSize = NSSize(width:840,height:580)
        window.isReleasedWhenClosed = false
        view.configuration.userContentController.addScriptMessageHandler(self, contentWorld:.page, name:"tools")
        view.uiDelegate = self
        view.navigationDelegate = self
        view.underPageBackgroundColor = .black
        window.contentView = view
        window.center()
        #if SMOKE
        DispatchQueue.main.asyncAfter(deadline:.now()+6) { exit(2) }
        #else
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps:true)
        #endif
        Task { await connect() }
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender:NSApplication) -> Bool { true }

    private func connect() async {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 0.6
        let client = URLSession(configuration:cfg)
        defer { client.invalidateAndCancel() }
        guard let html = Bundle.main.url(forResource:"panel",withExtension:"html"),
              let page = try? String(contentsOf:html, encoding:.utf8) else { return }
        for attempt in 0...8 {
            for port in 6670..<6680 {
                let url = URL(string:"http://127.0.0.1:\(port)/")!
                guard let (data,response) = try? await client.data(from:url), response.url == url,
                      let body = String(data:data,encoding:.utf8),
                      body.contains("<title>667 Shield</title>"),
                      let match = body.range(of:#"(?<=const TOKEN=")[0-9a-f]{64}(?=")"#, options:.regularExpression) else { continue }
                view.loadHTMLString(page.replacingOccurrences(of:"__SHIELD_TOKEN__",with:String(body[match])), baseURL:url)
                #if SMOKE
                try? await Task.sleep(nanoseconds:2_000_000_000)
                let state = try? await view.evaluateJavaScript("document.querySelector('#heroState').textContent")
                print(state ?? "Missing dashboard")
                let check = try? await view.evaluateJavaScript("""
                  (() => {
                    const mono = [...document.querySelectorAll('body *')].every(node => {
                      const css = getComputedStyle(node);
                      return [css.color,css.backgroundColor,css.borderTopColor].every(value => {
                        if (value.startsWith('oklab(')) {
                          const [l,a,b] = value.slice(6,-1).split(' ').map(Number);
                          return a===0 && b===0;
                        }
                        const channels = value.match(/[0-9]+/g);
                        return !channels || (channels[0]===channels[1] && channels[1]===channels[2]);
                      });
                    });
                    return JSON.stringify({
                      files: !!STATE?.files,
                      monitor: STATE?.monitor?.sections?.length === 4,
                      modules: document.querySelectorAll('.module').length === 3,
                      width: document.body.scrollWidth <= innerWidth,
                      clean: !document.querySelector('#crest,#waves,#ramFoot,#platFoot'),
                      inv: document.querySelectorAll('#inventory button span').length === Math.min(3, STATE?.browsers?.length ?? -1),
                      mono
                    });
                  })()
                """) as? String
                if let check, let data = check.data(using:.utf8),
                   let map = try? JSONSerialization.jsonObject(with:data) as? [String:Bool],
                   map.values.allSatisfy({ $0 }) {
                    exit(0)
                }
                print("Smoke check failed:", check ?? "nil")
                exit(1)
                #else
                return
                #endif
            }
            if attempt == 0, let exe = Bundle.main.url(forResource:"shield667",withExtension:nil) {
                let p = Process()
                p.executableURL = exe
                p.arguments = ["start"]
                try? p.run()
            }
            try? await Task.sleep(nanoseconds:350_000_000)
        }
        let alert = NSAlert()
        alert.messageText = "667 Shield servisine ulaşılamadı."
        alert.runModal()
        NSApp.terminate(nil)
    }
    func webView(_ webView:WKWebView, decidePolicyFor action:WKNavigationAction,
                 decisionHandler:@escaping (WKNavigationActionPolicy)->Void) {
        let allowed = initial && action.navigationType == .other
        initial = false
        decisionHandler(allowed ? .allow : .cancel)
    }
    func webView(_ webView:WKWebView, runJavaScriptConfirmPanelWithMessage message:String,
                 initiatedByFrame frame:WKFrameInfo, completionHandler:@escaping (Bool)->Void) {
        let alert = NSAlert()
        alert.messageText = message
        alert.addButton(withTitle:"İptal")
        alert.addButton(withTitle:"Devam et")
        completionHandler(alert.runModal() == .alertSecondButtonReturn)
    }
    func webView(_ webView:WKWebView, runJavaScriptAlertPanelWithMessage message:String,
                 initiatedByFrame frame:WKFrameInfo, completionHandler:@escaping ()->Void) {
        let alert = NSAlert()
        alert.messageText = message
        alert.runModal()
        completionHandler()
    }
}

// Older installed residents do not expose the new file APIs. In that case
// run the bundled scanner as this user, with no second HTTP listener.
private actor FileWorker {
    private var child: Process?
    private let input = Pipe()
    private let output = Pipe()
    func request(_ body: String) throws -> String {
        if child == nil {
            guard let exe = Bundle.main.url(forResource:"shield667",withExtension:nil) else { return "{}" }
            let p = Process()
            p.executableURL = exe
            p.arguments = ["desktop-tools"]
            p.standardInput = input
            p.standardOutput = output
            try p.run()
            child = p
        }
        guard child?.isRunning == true else { return "{}" }
        try input.fileHandleForWriting.write(contentsOf:Data((body+"\n").utf8))
        var bytes = Data()
        while bytes.last != 10 {
            let part = output.fileHandleForReading.availableData
            if part.isEmpty { return "{}" }
            bytes.append(part)
        }
        return String(decoding:bytes,as:UTF8.self)
    }
}

extension Shield: WKScriptMessageHandlerWithReply {
    func userContentController(_ userContentController: WKUserContentController,
        didReceive message: WKScriptMessage, replyHandler: @escaping (Any?, String?) -> Void) {
        guard message.frameInfo.isMainFrame, let body = message.body as? String,
              body.utf8.count <= 256, !body.contains("\n"), !body.contains("\r") else {
            replyHandler(nil,"Geçersiz istek")
            return
        }
        Task {
            do { replyHandler(try await worker.request(body),nil) }
            catch { replyHandler(nil,"Tarayıcı başlatılamadı.") }
        }
    }
}
