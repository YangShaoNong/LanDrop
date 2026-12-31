import Cocoa
import WebKit

// browser_records.py supplies the same async test body to both browser engines.
let test = String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self)
let app = NSApplication.shared
app.setActivationPolicy(.prohibited)
let config = WKWebViewConfiguration()
config.websiteDataStore = .nonPersistent()
let view = WKWebView(frame: NSRect(x: 0, y: 0, width: 900, height: 600), configuration: config)

class Check: NSObject, WKNavigationDelegate {
    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        webView.callAsyncJavaScript(test, arguments: [:], in: nil, in: .page) { result in
            if case .success(let value) = result, value as? String == "passed" { exit(0) }
            print(result)
            exit(1)
        }
    }
}

let delegate = Check()
view.navigationDelegate = delegate
view.load(URLRequest(url: URL(string: "http://127.0.0.1:\(Int(CommandLine.arguments[1])!)/")!))
DispatchQueue.main.asyncAfter(deadline: .now() + 25) { exit(2) }
app.run()
