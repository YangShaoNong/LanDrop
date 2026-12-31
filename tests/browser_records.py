"""Exercise the real browser UI and TLS relay on loopback; use --webkit for WKWebView."""
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.config import AppConfig
from app.discovery import PeerDiscovery
from app.identity import Identity
from app.server import LanDropHTTPServer, LanDropRequestHandler, TransferState
from app.transport import inspect_endpoint


# Accept only the test peer's out-of-band fingerprint. Exercise the same-origin
# POSTs, XHR upload, and local record writes rather than manufacturing records.
TEST = r'''
const wait = () => new Promise(resolve => setTimeout(resolve, 50));
for (let i = 0; i < 100 && !window.__landropReady; ++i) await wait();
if (!window.__landropReady) throw Error('UI not ready');
if (!(await localFetch('/api/discover', {method:'POST'})).ok) throw Error('discover failed');
if (state.peers.length !== 1) throw Error('expected one test peer');
selectPeer(state.peers[0].device_id);
const beforePair = getSelectedPeer();
if (trustedKey(beforePair)) throw Error('unexpected existing trust');
await pairDevice();
const displayed = document.getElementById('peerFingerprint').textContent.replace(/\s/g, '').toLowerCase();
if (displayed !== expected) throw Error('pairing fingerprint mismatch');
await acceptPeer();
if (currentTarget(beforePair)) throw Error('stale selection survived trust change');
const peer = getSelectedPeer();
if (trustedKey(peer) !== expected) throw Error('trust not recorded');
const headers = relayHeaders(peer, expected);
const text = document.getElementById('clipText');
text.value = 'demo';
await sendClipboard();
if (text.value !== '') throw Error('message relay failed');
const file = new File(['demo'], 'demo.txt');
await sendFileItems([{file, relPath:file.name}], peer);
for (let i = 0; i < 200 && (running || uploadQueue.length); ++i) await wait();
if (running || uploadQueue.length || state.activeUploads.length)
    throw Error(state.activeUploads[0]?.meta || 'upload timed out');
await apiJSON('/api/revoke', {device_id:peer.device_id});
const revoked = await localFetch('/api/relay/auth-check', {headers});
if (revoked.ok) throw Error('stale relay headers authorized after revocation');
return 'passed';
'''


@contextmanager
def device(folder):
    folder.mkdir()
    cfg = AppConfig(device_name=folder.name, download_dir=str(folder), shared_dir=str(folder))
    state = TransferState(cfg, PeerDiscovery(cfg), identity=Identity.ephemeral())
    with LanDropHTTPServer(('127.0.0.1', 0), LanDropRequestHandler, state) as server:
        cfg.http_port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield state
        finally:
            server.shutdown()
            thread.join()


def chromium(profile, port, script):
    from websockets.sync.client import connect
    chrome = os.getenv('CHROME') or next((Path.home() / 'Library/Caches/ms-playwright').glob(
        'chromium_headless_shell-*/*/chrome-headless-shell'))
    url = f'http://127.0.0.1:{port}/'
    with subprocess.Popen([chrome, '--headless', '--disable-gpu', '--disable-background-networking',
                           '--remote-debugging-port=0', f'--user-data-dir={profile}', 'about:blank'],
                          stderr=subprocess.DEVNULL) as proc:
        try:
            portfile = profile / 'DevToolsActivePort'
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            for _ in range(100):
                if portfile.exists() and portfile.stat().st_size:
                    debug = portfile.read_text().splitlines()[0]
                    with opener.open(f'http://127.0.0.1:{debug}/json/list', timeout=3) as resp:
                        target = next((t for t in json.load(resp) if t['type'] == 'page'), None)
                    if target:
                        break
                time.sleep(.1)
            else:
                raise RuntimeError('Chromium page unavailable')
            with connect(target['webSocketDebuggerUrl'], proxy=None) as ws:
                def read_until(key, value):
                    while True:
                        message = json.loads(ws.recv(timeout=25))
                        assert 'error' not in message, message
                        if message.get(key) == value:
                            return message

                ws.send(json.dumps({'id': 1, 'method': 'Page.enable'}))
                read_until('id', 1)
                ws.send(json.dumps({'id': 2, 'method': 'Page.navigate', 'params': {'url': url}}))
                read_until('id', 2)
                read_until('method', 'Page.loadEventFired')
                ws.send(json.dumps({'id': 3, 'method': 'Runtime.evaluate', 'params': {
                    'expression': '(async()=>{' + script + '})()', 'awaitPromise': True, 'returnByValue': True,
                }}))
                result = read_until('id', 3)['result']
                assert result['result'].get('value') == 'passed', result
        finally:
            proc.terminate()
            proc.wait(timeout=10)


def main():
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        with (patch('app.identity._stored_key', side_effect=AssertionError('persistent key access')),
              patch('app.config.CONFIG_DIR', root / 'config'),
              patch('app.config.CONFIG_FILE', root / 'config/config.json'),
              device(root / 'sender') as sender, device(root / 'receiver') as receiver):
            info = inspect_endpoint('127.0.0.1', receiver.config.http_port)
            sender.discovery._record_peer(info, '127.0.0.1', source='manual')
            remote = inspect_endpoint('127.0.0.1', sender.config.http_port)
            assert remote['fingerprint'] == sender.trust.identity.fingerprint
            receiver.trust.update(sender.config.device_id, remote)
            script = 'const expected = ' + json.dumps(receiver.trust.identity.fingerprint) + ';\n' + TEST
            if '--webkit' in sys.argv:
                subprocess.run(['swift', str(Path(__file__).with_name('records.swift')), str(sender.config.http_port)],
                               input=script, text=True, check=True, timeout=60)
            else:
                chromium(root / 'browser', sender.config.http_port, script)
            assert not sender.trust.get(receiver.config.device_id)
            for state, direction in [(sender, 'sent'), (receiver, 'received')]:
                assert len(state.history) == len(state.messages) == 1
                assert state.messages[0]['direction'] == state.history[0]['direction'] == direction
                assert state.messages[0]['text'] == 'demo'
                assert state.history[0]['filename'] == 'demo.txt'
            digest = sha256(b'demo').hexdigest()
            assert sender.history[0]['sha256'] == digest
            assert receiver.history[0]['verified'] and receiver.history[0]['sha256'] == digest[:16]
            assert (root / 'receiver/demo.txt').read_bytes() == b'demo'
            print('Pair, TLS relay, both record directions, SHA-256 and revocation: OK')


if __name__ == '__main__':
    main()
