import Cocoa
import WebKit

class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, WKUIDelegate, WKNavigationDelegate, WKScriptMessageHandler {
    var window: NSWindow!
    var webView: WKWebView!
    var backendProcess: Process?
    let port: Int = 8765

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupMainMenu()
        guard startBackend() else { return }

        let screenFrame = NSScreen.main?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1200, height: 800)
        let width: CGFloat = min(1040, screenFrame.width * 0.85)
        let height: CGFloat = min(700, screenFrame.height * 0.85)
        let rect = NSRect(
            x: screenFrame.midX - width / 2,
            y: screenFrame.midY - height / 2,
            width: width,
            height: height
        )

        window = NSWindow(
            contentRect: rect,
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        window.title = "LanDrop"
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.isMovableByWindowBackground = true
        window.minSize = NSSize(width: 760, height: 520)
        window.delegate = self
        window.center()

        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.mediaTypesRequiringUserActionForPlayback = []
        let shellScript = WKUserScript(
            source: "document.documentElement.dataset.shell = 'macos';",
            injectionTime: .atDocumentStart,
            forMainFrameOnly: true
        )
        config.userContentController.addUserScript(shellScript)
        config.userContentController.add(self, name: "landropWindow")

        webView = WKWebView(frame: window.contentView!.bounds, configuration: config)
        webView.autoresizingMask = [.width, .height]
        webView.uiDelegate = self
        webView.navigationDelegate = self
        webView.setValue(false, forKey: "drawsBackground")

        window.contentView?.addSubview(webView)
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)

        // Leave time for a first-run Keychain authorization prompt.
        loadWhenReady(attemptsLeft: 300)
    }

    func setupMainMenu() {
        let mainMenu = NSMenu()

        // App menu
        let appMenuItem = NSMenuItem()
        mainMenu.addItem(appMenuItem)
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "关于 LanDrop", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(withTitle: "隐藏 LanDrop", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(withTitle: "退出 LanDrop", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appMenuItem.submenu = appMenu

        // Edit menu (enables Cmd+C/V/X/A/Z in WebView inputs)
        let editMenuItem = NSMenuItem()
        mainMenu.addItem(editMenuItem)
        let editMenu = NSMenu(title: "编辑")
        editMenu.addItem(withTitle: "撤销", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: "重做", action: Selector(("redo:")), keyEquivalent: "Z")
        editMenu.addItem(NSMenuItem.separator())
        editMenu.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "拷贝", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu

        // View menu
        let viewMenuItem = NSMenuItem()
        mainMenu.addItem(viewMenuItem)
        let viewMenu = NSMenu(title: "视图")
        viewMenu.addItem(withTitle: "重新加载", action: #selector(reloadPage), keyEquivalent: "r")
        viewMenuItem.submenu = viewMenu

        NSApp.mainMenu = mainMenu
    }

    @objc func reloadPage() {
        webView?.reload()
    }

    func startupError(_ message: String) {
        let alert = NSAlert()
        alert.messageText = "LanDrop 本机服务未能启动"
        alert.informativeText = message
        alert.addButton(withTitle: "退出")
        alert.runModal()
        NSApp.terminate(nil)
    }

    func findPython() -> String? {
        let home = FileManager.default.homeDirectoryForCurrentUser
        let candidates = [
            home.appendingPathComponent(".landrop-venv/bin/python3").path,
            "/Library/Frameworks/Python.framework/Versions/Current/bin/python3",
            "/opt/homebrew/bin/python3",
            "/usr/local/bin/python3",
            // Avoid /usr/bin/python3: it may only be an Xcode installer stub.
            "/Library/Developer/CommandLineTools/usr/bin/python3",
        ]
        let check = """
        import sys, ssl, cryptography
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec
        sys.exit(0 if sys.version_info >= (3, 10) and ssl.HAS_TLSv1_3 and int(cryptography.__version__.split('.')[0]) >= 43 else 1)
        """
        for path in candidates {
            guard FileManager.default.isExecutableFile(atPath: path) else { continue }
            let probe = Process()
            probe.executableURL = URL(fileURLWithPath: path)
            probe.currentDirectoryURL = URL(fileURLWithPath: "/")
            probe.arguments = ["-EB", "-c", check]
            probe.standardOutput = FileHandle.nullDevice
            probe.standardError = FileHandle.nullDevice
            do { try probe.run() } catch { continue }
            probe.waitUntilExit()
            if probe.terminationStatus == 0 { return path }
        }
        return nil
    }

    func startBackend() -> Bool {
        guard let scriptURL = Bundle.main.resourceURL?.appendingPathComponent("backend/landrop.py"),
              FileManager.default.fileExists(atPath: scriptURL.path) else {
            startupError("未找到后端资源，请检查应用是否完整。")
            return false
        }
        guard let python = findPython() else {
            startupError("""
            需要支持 TLS 1.3 的 Python 3.10 或更高版本及 cryptography 43 或更高版本。请先通过 python.org 安装可信的 Python 3，再在终端确认 python3 --version。若尚无专用环境，可执行：

            python3 -m venv "$HOME/.landrop-venv"
            "$HOME/.landrop-venv/bin/python3" -m pip install 'cryptography>=43'

            已有可信的专用环境时仅需第二条。无需 sudo，不要修改系统 Python。完成后重新打开 LanDrop。
            """)
            return false
        }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: python)
        proc.arguments = ["-EB", scriptURL.path, "--port", "\(port)", "--no-browser"]
        proc.currentDirectoryURL = scriptURL.deletingLastPathComponent()
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.standardError

        do {
            try proc.run()
            backendProcess = proc
            return true
        } catch {
            startupError("无法运行 Python，请检查安装及执行权限。")
            return false
        }
    }

    func loadWhenReady(attemptsLeft: Int) {
        let healthURL = URL(string: "http://127.0.0.1:\(port)/api/info")!
        var request = URLRequest(url: healthURL, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 1)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let expectedVersion = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "3.0.2-beta3"
        let task = URLSession.shared.dataTask(with: request) { [weak self] data, response, _ in
            guard let self = self else { return }
            if let http = response as? HTTPURLResponse, http.statusCode == 200,
               let data = data, let info = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               http.url == healthURL, info["version"] as? String == expectedVersion, info["device_id"] != nil,
               info["http_port"] as? Int == self.port, self.backendProcess?.isRunning == true,
               info["pid"] as? Int32 == self.backendProcess?.processIdentifier {
                DispatchQueue.main.async {
                    let url = URL(string: "http://127.0.0.1:\(self.port)/v3/")!
                    self.webView.load(URLRequest(url: url))
                }
            } else if attemptsLeft > 0, self.backendProcess?.isRunning == true {
                DispatchQueue.global().asyncAfter(deadline: .now() + 0.2) {
                    self.loadWhenReady(attemptsLeft: attemptsLeft - 1)
                }
            } else {
                DispatchQueue.main.async {
                    self.startupError("请检查端口 8765 是否被占用、登录钥匙串是否已解锁，以及 ~/.landrop 的配置和权限。请勿删除身份文件或钥匙串项目。")
                }
            }
        }
        task.resume()
    }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = action.request.url, url.scheme == "http", url.host == "127.0.0.1",
              url.port == port, url.user == nil, url.password == nil else {
            decisionHandler(.cancel)
            return
        }
        decisionHandler(.allow)
    }

    // Support <input type="file"> and <input webkitdirectory> inside WKWebView
    func webView(
        _ webView: WKWebView,
        runOpenPanelWith parameters: WKOpenPanelParameters,
        initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping ([URL]?) -> Void
    ) {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = parameters.allowsDirectories
        panel.allowsMultipleSelection = parameters.allowsMultipleSelection
        panel.beginSheetModal(for: window) { result in
            if result == .OK {
                completionHandler(panel.urls)
            } else {
                completionHandler(nil)
            }
        }
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.name == "landropWindow", let action = message.body as? String else { return }
        DispatchQueue.main.async {
            if action == "drag", let event = NSApp.currentEvent {
                self.window.performDrag(with: event)
            } else if action == "zoom" {
                self.window.performZoom(nil)
            }
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        if let proc = backendProcess, proc.isRunning {
            proc.terminate()
        }
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.regular)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
