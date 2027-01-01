"""Automated end-to-end tests for LanDrop (simulating Mac <-> Windows peers)."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import sys
import tempfile
import threading
import time
import ssl
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import config as config_module  # noqa: E402
from app.config import AppConfig  # noqa: E402
from app.discovery import PeerDiscovery  # noqa: E402
from app.identity import Identity  # noqa: E402
from app import transport  # noqa: E402
from app.server import LanDropHTTPServer, LanDropRequestHandler, TransferState  # noqa: E402


def start_instance(name: str, tmp: Path):
    dl = tmp / f"{name}_dl"
    sh = tmp / f"{name}_shared"
    dl.mkdir(parents=True, exist_ok=True)
    sh.mkdir(parents=True, exist_ok=True)

    cfg = AppConfig(
        device_id="id-" + name.split()[0],
        device_name=name,
        download_dir=str(dl),
        shared_dir=str(sh),
    )
    disc = PeerDiscovery(cfg)
    state = TransferState(cfg, disc, identity=Identity.ephemeral())
    srv = LanDropHTTPServer(("127.0.0.1", 0), LanDropRequestHandler, state)
    cfg.http_port = srv.server_port
    t = threading.Thread(target=srv.serve_forever, args=(0.03,), daemon=True)
    t.start()
    # Network discovery has its own isolated tests. Do not broadcast test devices.
    return cfg, disc, state, srv


def http_json(url: str, method: str = "GET", body: dict | None = None, headers: dict | None = None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Content-Type": "application/json"} if body is not None else {}
    hdrs['X-LanDrop-Local'] = '1'
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


class TestLanDropEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Never let tests write to the user's real ~/.landrop/config.json.
        cls._orig_config_dir = config_module.CONFIG_DIR
        cls._orig_config_file = config_module.CONFIG_FILE

    def setUp(self):
        persistent = patch.object(Identity, '__init__', side_effect=AssertionError('persistent identity in test'))
        persistent.start()
        self.addCleanup(persistent.stop)
        tmp = tempfile.TemporaryDirectory(prefix='landrop_test_')
        self.addCleanup(tmp.cleanup)
        self.tmpdir = Path(tmp.name)
        config_module.CONFIG_DIR = self.tmpdir / "config"
        config_module.CONFIG_FILE = config_module.CONFIG_DIR / "config.json"
        self.mac_cfg, self.mac_disc, self.mac_state, self.mac_srv = start_instance(
            "MacBook (Mac)", self.tmpdir
        )
        self.win_cfg, self.win_disc, self.win_state, self.win_srv = start_instance(
            "Workstation (Windows)", self.tmpdir
        )
        self.mac_url = f"http://127.0.0.1:{self.mac_cfg.http_port}"
        self.win_url = f"http://127.0.0.1:{self.win_cfg.http_port}"

    def tearDown(self):
        self.mac_disc.stop()
        self.win_disc.stop()
        self.mac_srv.shutdown()
        self.win_srv.shutdown()
        self.mac_srv.server_close()
        self.win_srv.server_close()

    @classmethod
    def tearDownClass(cls):
        config_module.CONFIG_DIR = cls._orig_config_dir
        config_module.CONFIG_FILE = cls._orig_config_file

    def test_01_ui_and_info(self):
        with urllib.request.urlopen(f"{self.mac_url}/", timeout=3.0) as resp:
            html = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 200)
            self.assertIn("LanDrop", html)
        status, info = http_json(f"{self.win_url}/api/info")
        self.assertEqual(status, 200)
        self.assertEqual(info["device_name"], "Workstation (Windows)")

    def test_02_manual_peer_add(self):
        status, data = http_json(
            f"{self.mac_url}/api/peers/manual",
            method="POST",
            body={"address": urllib.parse.urlsplit(self.win_url).netloc},
        )
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertEqual(data["peer"]["device_name"], "Workstation (Windows)")

    def test_03_streaming_upload_and_conflict_rename(self):
        payload = b"hello mac-to-windows transfer!" * 50000  # ~1.5 MB
        expected_sha = hashlib.sha256(payload).hexdigest()[:16]

        for _ in range(2):
            req = urllib.request.Request(
                f"{self.win_url}/api/upload",
                data=payload,
                method="POST",
                headers={
                    "X-LanDrop-Local": "1",
                    "Content-Length": str(len(payload)),
                    "X-Filename": urllib.parse.quote("demo_视频.bin"),
                    "X-Relative-Path": urllib.parse.quote("demo_视频.bin"),
                    "X-Sender": urllib.parse.quote("MacBook (Mac)"),
                },
            )
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                self.assertEqual(resp.status, 200)
                res = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(res["ok"])
                self.assertEqual(res["entry"]["sha256"], expected_sha)

        dl_dir = Path(self.win_cfg.download_dir)
        self.assertTrue((dl_dir / "demo_视频.bin").exists())
        self.assertTrue((dl_dir / "demo_视频 (1).bin").exists())
        self.assertEqual((dl_dir / "demo_视频.bin").read_bytes(), payload)

    def test_04_folder_relative_path_and_traversal_safe(self):
        data = b"nested file content"
        req = urllib.request.Request(
            f"{self.mac_url}/api/upload",
            data=data,
            method="POST",
            headers={
                "X-LanDrop-Local": "1",
                "Content-Length": str(len(data)),
                "X-Filename": "hello.txt",
                "X-Relative-Path": "projectA/src/hello.txt",
                "X-Sender": "Windows",
            },
        )
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            self.assertEqual(resp.status, 200)
        self.assertEqual(
            (Path(self.mac_cfg.download_dir) / "projectA" / "src" / "hello.txt").read_bytes(),
            data,
        )

        # Path traversal attempt must stay inside download_dir
        req2 = urllib.request.Request(
            f"{self.mac_url}/api/upload",
            data=b"safe",
            method="POST",
            headers={
                "X-LanDrop-Local": "1",
                "Content-Length": "4",
                "X-Filename": "evil.txt",
                "X-Relative-Path": "../../etc/evil.txt",
            },
        )
        with urllib.request.urlopen(req2, timeout=5.0) as resp:
            self.assertEqual(resp.status, 200)
            res = json.loads(resp.read().decode("utf-8"))
            saved = Path(res["entry"]["saved_to"]).resolve()
            self.assertTrue(str(saved).startswith(str(Path(self.mac_cfg.download_dir).resolve())))

    def test_05_clipboard_message(self):
        status, res = http_json(
            f"{self.mac_url}/api/clipboard",
            method="POST",
            body={"text": "ssh user@192.168.1.10", "sender": "Workstation (Windows)"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(res["ok"])
        _, hist = http_json(f"{self.mac_url}/api/history")
        self.assertEqual(hist["messages"][0]["text"], "ssh user@192.168.1.10")

    def _trust(self, local_url, discovery, remote_url, remote_state):
        peer = discovery.add_manual_peer(urllib.parse.urlsplit(remote_url).netloc)
        self.assertIsNotNone(peer)
        body = {key: peer[key] for key in ('device_id', 'url', 'fingerprint')}
        self.assertEqual(body['fingerprint'], remote_state.trust.identity.fingerprint)
        http_json(local_url + '/api/inspect', 'POST', body)
        self.assertEqual(http_json(local_url + '/api/local-config')[1]['trusted'], [])
        http_json(local_url + '/api/trust', 'POST', body)
        trusted = http_json(local_url + '/api/local-config')[1]['trusted']
        self.assertEqual([row['fingerprint'] for row in trusted], [body['fingerprint']])
        return {'X-LD-Target': body['device_id'], 'X-LD-Expected': body['fingerprint'],
                'X-LD-Url': body['url']}

    def _pair(self):
        headers = self._trust(self.mac_url, self.mac_disc, self.win_url, self.win_state)
        self._trust(self.win_url, self.win_disc, self.mac_url, self.mac_state)
        return headers

    def _tls(self, path, method='GET', headers=None, body=None):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection('127.0.0.1', self.win_cfg.http_port, context=context, timeout=5)
        try:
            conn.connect()
            self.assertEqual(conn.sock.version(), 'TLSv1.3')
            leaf = conn.sock.getpeercert(binary_form=True)
            self.assertEqual(hashlib.sha256(leaf).hexdigest(), self.win_state.trust.identity.fingerprint)
            conn.request(method, path, headers=headers or {}, body=body)
            with conn.getresponse() as response:
                raw = response.read()
                return response.status, json.loads(raw) if raw else None
        finally:
            conn.close()

    def _proof(self, path, method='GET', identity=None):
        identity = identity or self.mac_state.trust.identity
        nonce = self._tls('/api/challenge')[1]['nonce']
        challenge = transport.proof(self.win_state.trust.identity.fingerprint,
                                    self.mac_cfg.device_id, nonce, method, path)
        return {'X-LD-Id': self.mac_cfg.device_id, 'X-LD-Nonce': nonce,
                'X-LD-Cert': identity.certificate, 'X-LD-Signature': identity.sign(challenge)}

    def test_06_shared_box_list_and_pull(self):
        headers = self._pair()
        shared_file = Path(self.win_cfg.shared_dir) / 'assets' / 'logo.txt'
        shared_file.parent.mkdir(parents=True, exist_ok=True)
        shared_file.write_text('shared asset 123', encoding='utf-8')
        status, res = http_json(self.mac_url + '/api/relay/shared', headers=headers)
        self.assertEqual(status, 200)
        self.assertEqual(res['files'][0]['rel_path'], 'assets/logo.txt')
        status, pull = http_json(self.mac_url + '/api/relay/pull-shared', 'POST',
                                 {'rel_path': 'assets/logo.txt'}, headers)
        self.assertEqual(status, 200)
        self.assertTrue(pull['ok'])
        pulled = Path(pull['entry']['saved_to'])
        self.assertEqual(pulled.read_text(encoding='utf-8'), 'shared asset 123')

    def test_07_mutual_pairing_and_revocation(self):
        headers = self._trust(self.mac_url, self.mac_disc, self.win_url, self.win_state)
        check = self.mac_url + '/api/relay/auth-check'
        with self.assertRaises(urllib.error.HTTPError) as denied:
            http_json(check, headers=headers)
        self.assertEqual(denied.exception.code, 403)
        denied.exception.close()
        self._trust(self.win_url, self.win_disc, self.mac_url, self.mac_state)
        self.assertTrue(http_json(check, headers=headers)[1]['ok'])
        http_json(self.mac_url + '/api/relay/clipboard', 'POST', {'text': 'paired'}, headers)
        self.assertEqual(http_json(self.win_url + '/api/history')[1]['messages'][0]['text'], 'paired')
        http_json(self.win_url + '/api/revoke', 'POST', {'device_id': self.mac_cfg.device_id})
        self.assertEqual(http_json(self.win_url + '/api/local-config')[1]['trusted'], [])
        with self.assertRaises(urllib.error.HTTPError) as denied:
            http_json(check, headers=headers)
        self.assertEqual(denied.exception.code, 403)
        denied.exception.close()
        self.assertEqual(self._tls('/api/auth-check', headers=self._proof('/api/auth-check'))[0], 401)

    def test_reverse_hotspot_hint_and_new_ip(self):
        from ipaddress import IPv4Interface
        nic = config_module.LanInterface(IPv4Interface('192.168.137.1/24'))
        disc = self.win_disc
        disc._interfaces = (nic,)
        key = self.mac_cfg.device_id
        with patch.object(disc, 'hint_client', wraps=disc.hint_client) as hint:
            transport.inspect_endpoint('127.0.0.1', self.win_cfg.http_port, advertise=key)
            hint.assert_called_once_with('127.0.0.1', key)
        self.assertTrue(disc._jobs.empty())   # no reflection outside the subnet
        for _ in range(20):
            disc.hint_client('192.168.137.130', key)
        self.assertEqual(disc._jobs.qsize(), 1)
        self.assertIsNone(disc.get_peer(key))
        info = dict(device_id=key, device_name='Mac', secure=True, http_port=8765,
                    fingerprint=self.mac_state.trust.identity.fingerprint)
        with patch('app.discovery.lan_interfaces', return_value=(nic,)), \
             patch('app.discovery.inspect_endpoint', return_value=info) as check, \
             patch.object(disc._jobs, 'task_done', side_effect=disc._stop_event.set):
            disc._probe_loop()
            check.assert_called_once_with('192.168.137.130', 8765, timeout=5.0, advertise=None)
        self.assertEqual(disc.get_peer(key)['ip'], '192.168.137.130')
        self.assertEqual(self.win_state.trust.get(key), {})
        disc._record_peer(info, '192.168.137.132', 'beacon')
        disc._record_peer(info, '192.168.137.130', 'udp')
        self.assertEqual(disc.get_peer(key)['ip'], '192.168.137.132')
        stale = {'device_id': key, 'url':'http://192.168.137.130:8765'}
        with self.assertRaises(urllib.error.HTTPError) as err:
            http_json(self.win_url+'/api/inspect', 'POST', stale)
        self.assertEqual(err.exception.code, 403)
        err.exception.close()

    def test_shared_visibility_and_regular_download(self):
        folder = Path(self.win_cfg.shared_dir)
        (folder/'ok.txt').write_bytes(b'hello')
        (folder/'.hidden').write_bytes(b'private')
        try:
            (folder/'alias').symlink_to(folder/'ok.txt')
        except OSError:
            pass  # Windows can require developer mode for links.
        listed = http_json(self.win_url+'/api/shared')[1]['files']
        self.assertEqual([x['name'] for x in listed], ['ok.txt'])
        url = self.win_url+'/api/shared/download?path='
        with urllib.request.urlopen(url+'ok.txt') as resp:
            self.assertEqual(resp.read(), b'hello')
            self.assertEqual(resp.headers['Cache-Control'], 'no-store')
        for name in ('.hidden', 'alias'):
            with self.assertRaises(urllib.error.HTTPError) as denied:
                urllib.request.urlopen(url+name)
            with denied.exception as response:
                self.assertEqual(response.code, 404)

    def test_history_budget_and_json_types(self):
        with patch('app.server.MAX_MESSAGE_MEMORY', 150):
            for i in range(4):
                self.win_state.add_message(str(i)*90, 'Mac')
            self.assertEqual([m['text'] for m in self.win_state.snapshot()['messages']], ['3'*90])
        for data in ([], {'text': 123}):
            with self.assertRaises(urllib.error.HTTPError) as denied:
                http_json(self.win_url+'/api/clipboard', 'POST', data)
            with denied.exception as response:
                self.assertEqual(response.code, 400)

    def test_worker_release(self):
        server = self.win_srv
        request = unittest.mock.Mock()
        with patch('http.server.ThreadingHTTPServer.process_request', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                server.process_request(request, ('192.168.137.2', 8765))
        with self.assertRaises(ValueError):
            server._pools[False].release()

    def test_reload_trust(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            owner = self.mac_state.trust.identity
            record = transport.inspect_endpoint('127.0.0.1', self.win_cfg.http_port)
            key = record['device_id']
            transport.Trust(owner, directory).update(key, record)
            loaded = transport.Trust(owner, directory)
            self.assertEqual(loaded.get(key)['fingerprint'], record['fingerprint'])
            with self.assertRaises(ValueError):
                transport.Trust(Identity.ephemeral(), directory)
            loaded.update(key)
            self.assertFalse(transport.Trust(owner, directory).get(key))

    def test_08_tls_is_never_local(self):
        status, info = self._tls('/api/info')
        self.assertEqual(status, 200)
        self.assertTrue(info['secure'])
        self.assertNotIn('trusted', info)
        self.assertNotIn('local_pin', info)
        local = http_json(self.win_url + '/api/local-config')[1]
        self.assertEqual(local['fingerprint'], info['fingerprint'])
        spoof = {'X-LanDrop-Local': '1', 'X-Pin': '246810'}
        for path in ('/api/local-config', '/api/history', '/api/peers'):
            self.assertEqual(self._tls(path, headers=spoof)[0], 403)
        for path in ('/api/settings', '/api/trust', '/api/revoke', '/api/relay/clipboard'):
            self.assertEqual(self._tls(path, 'POST', spoof, b'{}')[0], 403)
        self.assertEqual(self._tls('/api/auth-check?pin=246810', headers=spoof)[0], 401)
        self.assertEqual(self._tls('/api/clipboard', 'POST', spoof, b'{"text":"no"}')[0], 401)

    def test_proof_replay_wrong_certificate_and_digest_required(self):
        self._pair()
        path = '/api/auth-check'
        valid = self._proof(path)
        self.assertEqual(self._tls(path, headers=valid)[0], 200)
        self.assertEqual(self._tls(path, headers=valid)[0], 401)
        wrong = self._proof(path, identity=Identity.ephemeral())
        self.assertEqual(self._tls(path, headers=wrong)[0], 401)
        self.assertEqual(self._tls(path, headers=self._proof('/api/shared'))[0], 401)
        headers = self._proof('/api/upload', 'POST')
        headers['X-Relative-Path'] = 'missing-digest.txt'
        # Even an empty file requires an authenticated digest.
        self.assertEqual(self._tls('/api/upload', 'POST', headers, b'')[0], 400)
        self.assertEqual(self._tls('/api/upload', 'POST', self._proof('/api/upload', 'POST'), b'no digest')[0], 400)
        self.assertFalse(list(Path(self.win_cfg.download_dir).iterdir()))

    def test_relay_upload_and_wrong_tls_leaf(self):
        headers = self._pair()
        data = b'paired upload' * 100000
        sha = hashlib.sha256(data).hexdigest()
        headers.update({'X-LanDrop-Local': '1', 'X-Relative-Path': 'project/.env',
                        'X-Content-SHA256': sha})
        request = urllib.request.Request(self.mac_url + '/api/relay/upload', data=data, headers=headers)
        with urllib.request.urlopen(request, timeout=10) as response:
            self.assertEqual(json.load(response)['sha256'], sha)
        self.assertEqual((Path(self.win_cfg.download_dir) / 'project/.env').read_bytes(), data)
        # A stale route now responds with a different leaf under the trusted ID.
        peer = self.mac_disc.get_peer(self.win_cfg.device_id)
        peer['port'] = self.mac_cfg.http_port
        with self.assertRaises(transport.PairError):
            with transport.request(self.mac_state, peer, headers['X-LD-Expected'], 'GET', '/api/auth-check'):
                self.fail('wrong server certificate accepted')

    def test_09_parallel_hidden_files(self):
        def send(i):
            data = bytes([i]) * 65536
            sha = hashlib.sha256(data).hexdigest()
            req = urllib.request.Request(self.win_url+'/api/upload', data=data, headers={
                'X-LanDrop-Local': '1', 'X-Relative-Path': 'project/.github/.env', 'X-Content-SHA256': sha})
            with urllib.request.urlopen(req, timeout=5) as res:
                receipt = json.load(res)
            self.assertEqual(receipt['sha256'], sha)
            dest = Path(receipt['entry']['saved_to'])
            self.assertEqual(dest.read_bytes(),data)
            return dest
        with ThreadPoolExecutor(6) as pool:
            files = set(pool.map(send, range(18)))
        self.assertEqual(len(files), 18)
        self.assertIn(Path(self.win_cfg.download_dir).resolve()/'project/.github/.env',files)

    def test_10_digest_rejection_and_short_read(self):
        from app.storage import receive
        from io import BytesIO
        root = Path(self.win_cfg.download_dir)
        req = urllib.request.Request(self.win_url+'/api/upload',data=b'change',headers={'X-LanDrop-Local':'1','X-Content-SHA256':'0'*64})
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req,timeout=5)
        self.assertEqual(ctx.exception.code,400)
        ctx.exception.close()
        with self.assertRaises(ValueError):
            receive(BytesIO(b'part'),root,Path('sample'),100)
        self.assertFalse(list(root.iterdir()))
        self.assertFalse(self.win_state.history)

    def test_11_config_recovery(self):
        block = self.tmpdir/'file'
        block.touch()
        self.win_cfg.device_name='original'
        self.win_cfg.download_dir=str(block/'offline')
        self.win_cfg.save()
        config_module.CONFIG_FILE.write_text('{',encoding='utf8')
        cfg=AppConfig.load()
        self.assertEqual(cfg.to_dict(),self.win_cfg.to_dict())
        with patch.object(self.win_cfg,'save',side_effect=OSError('disk')):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                http_json(self.win_url+'/api/settings','POST',{'device_name':'changed'})
            ctx.exception.close()
        self.assertEqual(self.win_cfg.device_name,'original')

    def test_12_refresh_and_local_control(self):
        with patch.object(self.win_disc,'refresh') as refresh:
            http_json(self.win_url+'/api/discover','POST',{})
            refresh.assert_called_once()
        with urllib.request.urlopen(self.win_url + '/') as page:
            self.assertEqual(page.headers.get('Referrer-Policy'), 'same-origin')
        for path in ('/api/upload', '/api/clipboard'):
            with self.assertRaises(urllib.error.HTTPError) as missing:
                urllib.request.urlopen(self.win_url + path, data=b'{}', timeout=5)
            self.assertEqual(missing.exception.code, 403)
            missing.exception.close()
        for hdrs in ({'X-LanDrop-Local':'0'}, {'Origin':'https://example.org'}, {'Origin':'null'}):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                http_json(self.win_url+'/api/settings','POST',{'device_name':'changed'},hdrs)
            self.assertEqual(ctx.exception.code,403)
            ctx.exception.close()

    def test_13_reveal_windows(self):
        folder = Path(self.win_cfg.download_dir).resolve() / '中文, project'
        folder.mkdir()
        file = folder/'test (1).txt'
        file.touch()
        def reveal(rel):
            return http_json(self.win_url+'/api/open-folder','POST',{'rel_path':rel})[1]
        rel = folder.name+'/'+file.name
        with patch('app.config.platform.system',return_value='Windows'), patch('app.config._reveal_windows_file',return_value=True) as show, patch('subprocess.Popen') as child:
            self.assertTrue(reveal(rel)['ok'])
            show.assert_called_once_with(file)
            show.return_value=False
            data=reveal(rel)
            self.assertFalse(data['ok'])
            self.assertEqual(data['folder'],str(folder))
            self.assertFalse(reveal(rel+'-missing')['ok'])
            self.assertFalse((folder/(file.name+'-missing')).exists())
            with self.assertRaises(urllib.error.HTTPError) as err:
                reveal('../outside')
            self.assertEqual(err.exception.code,400)
            err.exception.close()
            self.assertEqual(show.call_count,2)
            child.assert_not_called()

    def test_14_resumable_chunked_resume_and_retry(self):
        # Pair Mac <-> Win and verify /api/info advertises 2.3.0 resumable_upload
        _, info = http_json(f"{self.win_url}/api/info")
        from app import __version__
        self.assertEqual(info["version"], __version__)
        self.assertTrue(info["resumable_upload"])
        from app.storage import DEFAULT_RESUMABLE_CHUNK
        self.assertEqual(info["chunk_size"], DEFAULT_RESUMABLE_CHUNK)

        relay_hdr = self._pair()

        chunk_size = 64 * 1024
        payload = (b"LanDrop-2.3-Resumable-Block-" * 5000)[:chunk_size * 2 + 12345]
        full_sha = hashlib.sha256(payload).hexdigest()

        # 1. Init session
        status, init1 = http_json(
            f"{self.mac_url}/api/relay/upload-init", "POST",
            {"rel_path": "videos/clip.bin", "filename": "clip.bin", "size": len(payload),
             "sha256": full_sha, "chunk_size": chunk_size, "conflict": "rename"},
            relay_hdr,
        )
        self.assertEqual(status, 200)
        self.assertEqual(init1["total_chunks"], 3)
        self.assertEqual(init1["received_chunks"], [])
        uid = init1["upload_id"]

        # 2. Send chunk 0
        c0 = payload[:chunk_size]
        req0 = urllib.request.Request(
            f"{self.mac_url}/api/relay/upload-chunk", data=c0, method="POST",
            headers={"X-LanDrop-Local": "1", **relay_hdr,
                     "X-Upload-Id": uid, "X-Chunk-Index": "0",
                     "X-Chunk-SHA256": hashlib.sha256(c0).hexdigest()},
        )
        with urllib.request.urlopen(req0, timeout=5) as resp:
            r0 = json.loads(resp.read())
        self.assertEqual(r0["received_count"], 1)

        # 3. Send chunk 1 with corrupted SHA-256 -> must reject with 400
        c1 = payload[chunk_size:chunk_size * 2]
        req_bad = urllib.request.Request(
            f"{self.mac_url}/api/relay/upload-chunk", data=c1, method="POST",
            headers={"X-LanDrop-Local": "1", **relay_hdr,
                     "X-Upload-Id": uid, "X-Chunk-Index": "1",
                     "X-Chunk-SHA256": "0" * 64},
        )
        with self.assertRaises(urllib.error.HTTPError) as bad_ctx:
            urllib.request.urlopen(req_bad, timeout=5)
        self.assertEqual(bad_ctx.exception.code, 400)
        bad_ctx.exception.close()

        # 4. Simulate pause/disconnect -> re-init must resume with chunk 0 already received
        status, init2 = http_json(
            f"{self.mac_url}/api/relay/upload-init", "POST",
            {"rel_path": "videos/clip.bin", "filename": "clip.bin", "size": len(payload),
             "sha256": full_sha, "chunk_size": chunk_size, "conflict": "rename"},
            relay_hdr,
        )
        self.assertEqual(status, 200)
        self.assertEqual(init2["upload_id"], uid)
        self.assertEqual(init2["received_chunks"], [0])
        self.assertEqual(init2["received_bytes"], len(c0))

        # 5. Upload remaining chunks 1 & 2
        for idx, block in ((1, c1), (2, payload[chunk_size * 2:])):
            req = urllib.request.Request(
                f"{self.mac_url}/api/relay/upload-chunk", data=block, method="POST",
                headers={"X-LanDrop-Local": "1", **relay_hdr,
                         "X-Upload-Id": uid, "X-Chunk-Index": str(idx),
                         "X-Chunk-SHA256": hashlib.sha256(block).hexdigest()},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)

        # 6. Complete and verify disk output
        status, done = http_json(
            f"{self.mac_url}/api/relay/upload-complete", "POST", {"upload_id": uid}, relay_hdr
        )
        self.assertEqual(status, 200)
        self.assertEqual(done["sha256"], full_sha)
        saved = Path(self.win_cfg.download_dir) / "videos" / "clip.bin"
        self.assertEqual(saved.read_bytes(), payload)

    def test_15_resumable_conflict_policies_and_cancel(self):
        relay_hdr = self._pair()
        target = Path(self.win_cfg.download_dir) / "doc.txt"
        target.write_bytes(b"original-v1")

        # 1. conflict=skip -> skips immediately with zero chunks
        new_data = b"updated-v2"
        new_sha = hashlib.sha256(new_data).hexdigest()
        _, skipped = http_json(
            f"{self.mac_url}/api/relay/upload-init", "POST",
            {"rel_path": "doc.txt", "filename": "doc.txt", "size": len(new_data),
             "sha256": new_sha, "chunk_size": 65536, "conflict": "skip"},
            relay_hdr,
        )
        self.assertTrue(skipped["skipped"])
        self.assertEqual(target.read_bytes(), b"original-v1")

        # 2. conflict=overwrite -> replaces existing file
        _, init_ow = http_json(
            f"{self.mac_url}/api/relay/upload-init", "POST",
            {"rel_path": "doc.txt", "filename": "doc.txt", "size": len(new_data),
             "sha256": new_sha, "chunk_size": 65536, "conflict": "overwrite"},
            relay_hdr,
        )
        uid = init_ow["upload_id"]
        req = urllib.request.Request(
            f"{self.mac_url}/api/relay/upload-chunk", data=new_data, method="POST",
            headers={"X-LanDrop-Local": "1", **relay_hdr,
                     "X-Upload-Id": uid, "X-Chunk-Index": "0", "X-Chunk-SHA256": new_sha},
        )
        urllib.request.urlopen(req, timeout=5).close()
        http_json(f"{self.mac_url}/api/relay/upload-complete", "POST", {"upload_id": uid}, relay_hdr)
        self.assertEqual(target.read_bytes(), new_data)

        # 3. cancel cleans up .part and .meta.json
        cancel_data = b"to-cancel"
        _, init_c = http_json(
            f"{self.mac_url}/api/relay/upload-init", "POST",
            {"rel_path": "temp.bin", "filename": "temp.bin", "size": len(cancel_data),
             "sha256": hashlib.sha256(cancel_data).hexdigest(), "chunk_size": 65536, "conflict": "rename"},
            relay_hdr,
        )
        cid = init_c["upload_id"]
        partial_dir = Path(self.win_cfg.download_dir) / ".landrop-partial"
        self.assertTrue((partial_dir / f"{cid}.part").exists())
        http_json(f"{self.mac_url}/api/relay/upload-cancel", "POST", {"upload_id": cid}, relay_hdr)
        self.assertFalse((partial_dir / f"{cid}.part").exists())
        self.assertFalse((partial_dir / f"{cid}.meta.json").exists())

    def test_16_resumable_disk_space_and_config_dir_switch(self):
        relay_hdr = self._pair()
        fake_usage = type("Usage", (), {"total": 1024, "used": 1024, "free": 1024})()
        with patch("app.storage.shutil.disk_usage", return_value=fake_usage):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                http_json(
                    f"{self.mac_url}/api/relay/upload-init", "POST",
                    {"rel_path": "huge.bin", "filename": "huge.bin", "size": 50 * 1024 * 1024,
                     "sha256": "a" * 64, "chunk_size": 65536, "conflict": "rename"},
                    relay_hdr,
                )
            self.assertEqual(ctx.exception.code, 507)
            ctx.exception.close()

        # Verify set_config_dir dynamically redirects TransferState trust/identity storage
        old_dir = config_module.CONFIG_DIR
        alt_dir = self.tmpdir / "fallback_profile" / ".landrop"
        try:
            config_module.set_config_dir(alt_dir)
            self.assertEqual(config_module.CONFIG_DIR, alt_dir.resolve())
            self.assertEqual(config_module.CONFIG_FILE, alt_dir.resolve() / "config.json")
        finally:
            config_module.set_config_dir(old_dir)

    def test_17_diagnostics_and_v3_frontend_hosting(self):
        status, diag = http_json(f"{self.win_url}/api/diagnostics")
        self.assertEqual(status, 200)
        self.assertTrue(diag["ok"])
        self.assertIn(diag["overall"], ("ok", "warn", "error"))
        ids = {c["id"] for c in diag["checks"]}
        self.assertTrue({"backend", "config_dir", "storage", "tls", "lan", "wan"}.issubset(ids))
        self.assertTrue(isinstance(diag["logs"], list))

        with urllib.request.urlopen(f"{self.win_url}/v3/", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn(b"LanDrop", resp.read())
        with urllib.request.urlopen(f"{self.win_url}/v3/mobile.html", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(f"{self.win_url}/v3/../../landrop.py", timeout=5)
        self.assertIn(ctx.exception.code, (400, 404))
        ctx.exception.close()

    def test_18_custom_shared_roots_and_finder_tree(self):
        extra = self.tmpdir / "custom_project"
        (extra / "docs").mkdir(parents=True)
        (extra / "docs" / "spec.md").write_text("# Spec", encoding="utf-8")
        (extra / "demo.png").write_bytes(b"\x89PNG\r\n\x1a\n")

        status, added = http_json(
            f"{self.win_url}/api/shared-roots", "POST",
            {"name": "项目资料", "path": str(extra)},
        )
        self.assertEqual(status, 200)
        custom = [r for r in added["roots"] if r["name"] == "项目资料"]
        self.assertEqual(len(custom), 1)
        rid = custom[0]["id"]

        _, root_tree = http_json(f"{self.win_url}/api/shared/tree?root_id={rid}")
        names = [i["name"] for i in root_tree["items"]]
        self.assertEqual(names, ["docs", "demo.png"])
        self.assertEqual(root_tree["items"][0]["kind"], "folder")
        self.assertEqual(root_tree["items"][1]["kind"], "image")

        _, sub_tree = http_json(f"{self.win_url}/api/shared/tree?root_id={rid}&path=docs")
        self.assertEqual([i["name"] for i in sub_tree["items"]], ["spec.md"])

        status, removed = http_json(f"{self.win_url}/api/shared-roots", "DELETE", {"id": rid})
        self.assertEqual(status, 200)
        self.assertFalse(any(r["id"] == rid for r in removed["roots"]))

    def test_19_wan_zero_knowledge_e2e_relay(self):
        from relay_server.relay_server import create_relay_server

        relay_srv = create_relay_server("127.0.0.1", 0)
        relay_port = relay_srv.server_port
        relay_thread = threading.Thread(target=relay_srv.serve_forever, daemon=True)
        relay_thread.start()
        relay_url = f"http://127.0.0.1:{relay_port}"
        try:
            # Configure both peers to point at the local zero-knowledge relay
            _, st_mac = http_json(f"{self.mac_url}/api/wan/relay", "POST", {"relay_url": relay_url})
            _, st_win = http_json(f"{self.win_url}/api/wan/relay", "POST", {"relay_url": relay_url})
            self.assertTrue(st_mac["relay_ok"])
            self.assertTrue(st_win["relay_ok"])

            code = st_win["code"]
            status, joined = http_json(f"{self.mac_url}/api/wan/connect", "POST", {"code": code})
            self.assertEqual(status, 200)
            self.assertTrue(joined["ok"])

            # Send E2E encrypted payload from Mac -> Win through zero-knowledge relay
            secret_msg = {"type": "text", "body": "绝密跨公网测试内容-2026"}
            self.mac_state.wan.send_encrypted(code, secret_msg)

            # Verify relay server hub holds ONLY ciphertext (never plaintext!)
            raw_hub = json.dumps(
                {k: list(v["msgs"]) for k, v in relay_srv.hub._rooms.items()}, ensure_ascii=False
            )
            self.assertNotIn("绝密跨公网测试内容", raw_hub)

            # Win polls & decrypts exact original message
            msgs = self.win_state.wan.poll_encrypted(code)
            self.assertTrue(any(m.get("body") == "绝密跨公网测试内容-2026" for m in msgs))
        finally:
            relay_srv.shutdown()
            relay_srv.server_close()

    def test_20_peer_pin_and_conversation_peer_id(self):
        headers = self._pair()
        mac_id = self.mac_cfg.device_id
        win_id = self.win_cfg.device_id

        # 1. Invalid pin requests must return 400
        for bad in (
            {"device_id": "bad id!", "pinned": False},
            {"device_id": win_id, "pinned": "no"},
            {"device_id": "", "pinned": True},
        ):
            with self.assertRaises(urllib.error.HTTPError) as err:
                http_json(f"{self.mac_url}/api/peers/pin", "POST", bad)
            self.assertEqual(err.exception.code, 400)
            err.exception.close()

        # 2. Unpin persists across AppConfig.load() and appears in /api/local-config
        status, res = http_json(f"{self.mac_url}/api/peers/pin", "POST", {"device_id": win_id, "pinned": False})
        self.assertEqual(status, 200)
        self.assertFalse(res["pinned"])
        self.assertIn(win_id, res["unpinned_peers"])
        self.assertIn(win_id, http_json(f"{self.mac_url}/api/local-config")[1]["unpinned_peers"])
        self.assertIn(win_id, AppConfig.load().unpinned_peers)

        # 3. Re-pin removes from unpinned_peers
        status, res = http_json(f"{self.mac_url}/api/peers/pin", "POST", {"device_id": win_id, "pinned": True})
        self.assertEqual(status, 200)
        self.assertTrue(res["pinned"])
        self.assertNotIn(win_id, res["unpinned_peers"])

        # 4. Revoking a peer cleans up its unpinned_peers record
        http_json(f"{self.mac_url}/api/peers/pin", "POST", {"device_id": win_id, "pinned": False})
        http_json(f"{self.mac_url}/api/revoke", "POST", {"device_id": win_id})
        self.assertNotIn(win_id, http_json(f"{self.mac_url}/api/local-config")[1]["unpinned_peers"])

        # Re-pair for peer_id checks across clipboard, legacy upload, resumable upload, shared pull, local record
        http_json(f"{self.win_url}/api/revoke", "POST", {"device_id": mac_id})
        headers = self._pair()

        # Received clipboard via relay carries sender peer_id
        http_json(f"{self.mac_url}/api/relay/clipboard", "POST", {"text": "hello-from-mac"}, headers)
        win_msgs = http_json(f"{self.win_url}/api/history")[1]["messages"]
        self.assertEqual(win_msgs[0]["peer_id"], mac_id)

        # Local sent clipboard carries target peer_id
        http_json(
            f"{self.mac_url}/api/clipboard",
            "POST",
            {"text": "local-sent", "sender": self.mac_cfg.device_name, "direction": "sent", "peer_id": win_id, "peer": self.win_cfg.device_name},
        )
        mac_msgs = http_json(f"{self.mac_url}/api/history")[1]["messages"]
        self.assertEqual(mac_msgs[0]["peer_id"], win_id)

        # Legacy upload carries sender peer_id on receiver
        payload = b"legacy-peer-id"
        sha = hashlib.sha256(payload).hexdigest()
        up_hdrs = {**headers, "X-LanDrop-Local": "1", "X-Relative-Path": "legacy.txt", "X-Content-SHA256": sha}
        req = urllib.request.Request(f"{self.mac_url}/api/relay/upload", data=payload, headers=up_hdrs)
        with urllib.request.urlopen(req, timeout=10) as resp:
            self.assertEqual(json.load(resp)["entry"]["peer_id"], mac_id)

        # Resumable upload complete & skipped carry sender peer_id on receiver
        r_data = b"resumable-peer-id"
        r_sha = hashlib.sha256(r_data).hexdigest()
        _, init_res = http_json(
            f"{self.mac_url}/api/relay/upload-init",
            "POST",
            {"rel_path": "resum.bin", "size": len(r_data), "sha256": r_sha, "chunk_size": 65536, "conflict": "rename"},
            headers,
        )
        chunk_hdrs = {
            **headers,
            "X-LanDrop-Local": "1",
            "X-Upload-Id": init_res["upload_id"],
            "X-Chunk-Index": "0",
            "X-Chunk-SHA256": r_sha,
            "Content-Type": "application/octet-stream",
        }
        req = urllib.request.Request(f"{self.mac_url}/api/relay/upload-chunk", data=r_data, headers=chunk_hdrs)
        with urllib.request.urlopen(req, timeout=10) as resp:
            self.assertTrue(json.load(resp)["ok"])
        _, done_res = http_json(
            f"{self.mac_url}/api/relay/upload-complete",
            "POST",
            {"upload_id": init_res["upload_id"]},
            headers,
        )
        self.assertEqual(done_res["entry"]["peer_id"], mac_id)

        _, skip_res = http_json(
            f"{self.mac_url}/api/relay/upload-init",
            "POST",
            {"rel_path": "resum.bin", "size": len(r_data), "sha256": r_sha, "chunk_size": 65536, "conflict": "skip"},
            headers,
        )
        self.assertTrue(skip_res["skipped"])
        self.assertEqual(skip_res["entry"]["peer_id"], mac_id)

        # Shared pull carries remote peer_id
        sf = Path(self.win_cfg.shared_dir) / "peer-id-shared.txt"
        sf.write_text("shared-peer-id", encoding="utf-8")
        _, pull_res = http_json(f"{self.mac_url}/api/relay/pull-shared", "POST", {"rel_path": "peer-id-shared.txt"}, headers)
        self.assertEqual(pull_res["entry"]["peer_id"], win_id)

        # Local /api/history/record carries peer_id (and drops invalid peer_id)
        _, rec_ok = http_json(
            f"{self.mac_url}/api/history/record",
            "POST",
            {"direction": "sent", "filename": "a.bin", "size": 10, "peer": self.win_cfg.device_name, "peer_id": win_id},
        )
        self.assertEqual(rec_ok["entry"]["peer_id"], win_id)
        _, rec_bad = http_json(
            f"{self.mac_url}/api/history/record",
            "POST",
            {"direction": "sent", "filename": "b.bin", "size": 10, "peer": "bad", "peer_id": "bad id!"},
        )
        self.assertEqual(rec_bad["entry"]["peer_id"], "")

    def test_21_wan_p2p_zero_server_chat_and_file(self):
        mac_id = self.mac_cfg.device_id
        win_id = self.win_cfg.device_id
        mac_fp = self.mac_state.trust.identity.fingerprint
        win_fp = self.win_state.trust.identity.fingerprint
        # Reset trust to test 403 enforcement
        http_json(f"{self.mac_url}/api/revoke", "POST", {"device_id": win_id})
        http_json(f"{self.win_url}/api/revoke", "POST", {"device_id": mac_id})
        try:
            # 1. Zero-server invite / reply ticket exchange over loopback UDP
            inv = self.mac_state.wan.create_p2p_invite(run_stun=False)
            self.assertTrue(inv["ticket"].startswith("LDP2P-"))
            mac_port4 = self.mac_state.wan._udp.port4

            rep = self.win_state.wan.connect_p2p_ticket(
                inv["ticket"], run_stun=False, extra_endpoints=[f"127.0.0.1:{mac_port4}"]
            )
            self.assertEqual(rep["stage"], "reply")
            self.assertTrue(rep["reply_ticket"].startswith("LDP2P-"))
            win_port4 = self.win_state.wan._udp.port4

            fin = self.mac_state.wan.connect_p2p_ticket(
                rep["reply_ticket"], run_stun=False, extra_endpoints=[f"127.0.0.1:{win_port4}"]
            )
            self.assertEqual(fin["stage"], "connecting")

            deadline = time.monotonic() + 5.0
            mac_peer = win_peer = None
            while time.monotonic() < deadline:
                mac_peer = self.mac_state.wan.get_peer(win_id)
                win_peer = self.win_state.wan.get_peer(mac_id)
                if mac_peer and win_peer:
                    break
                time.sleep(0.05)
            self.assertIsNotNone(mac_peer)
            self.assertIsNotNone(win_peer)
            self.assertEqual(mac_peer["wan_transport"], "p2p")
            self.assertEqual(win_peer["wan_transport"], "p2p")

            # 2. Untrusted peer must be rejected with 403
            wan_hdrs = {
                "X-LD-Target": win_id,
                "X-LD-Url": f"wan://{win_id}",
                "X-LD-Expected": win_fp,
            }
            with self.assertRaises(urllib.error.HTTPError) as err:
                http_json(f"{self.mac_url}/api/relay/clipboard", "POST", {"text": "blocked"}, wan_hdrs)
            self.assertEqual(err.exception.code, 403)
            err.exception.close()

            # 3. Trust ONLY Mac -> Win first: remote WAN peer must still reject with 403
            _, mac_tr = http_json(
                f"{self.mac_url}/api/trust", "POST",
                {"device_id": win_id, "url": f"wan://{win_id}", "fingerprint": win_fp},
            )
            self.assertTrue(mac_tr["trusted"])
            with self.assertRaises(urllib.error.HTTPError) as err:
                http_json(f"{self.mac_url}/api/relay/clipboard", "POST", {"text": "one-way-blocked"}, wan_hdrs)
            self.assertEqual(err.exception.code, 403)
            err.exception.close()

            # Now trust Win -> Mac as well and verify mutual auth-check returns 200
            _, win_tr = http_json(
                f"{self.win_url}/api/trust", "POST",
                {"device_id": mac_id, "url": f"wan://{mac_id}", "fingerprint": mac_fp},
            )
            self.assertTrue(win_tr["trusted"])
            ac_status, ac_res = http_json(f"{self.mac_url}/api/relay/auth-check", "GET", None, wan_hdrs)
            self.assertEqual(ac_status, 200)
            self.assertTrue(ac_res["ok"])

            # 4. E2E encrypted P2P chat message
            status, sent = http_json(
                f"{self.mac_url}/api/relay/clipboard", "POST",
                {"text": "wan-p2p-direct-hello-2026"}, wan_hdrs,
            )
            self.assertEqual(status, 200)
            self.assertTrue(sent["ok"])
            win_msgs = http_json(f"{self.win_url}/api/history")[1]["messages"]
            self.assertTrue(any(m.get("text") == "wan-p2p-direct-hello-2026" and m.get("peer_id") == mac_id for m in win_msgs))

            # 5. 150 KiB binary file transfer over reliable UDP P2P
            payload = os.urandom(150 * 1024)
            sha = hashlib.sha256(payload).hexdigest()
            _, init_res = http_json(
                f"{self.mac_url}/api/relay/upload-init", "POST",
                {"rel_path": "p2p_150k.bin", "size": len(payload), "sha256": sha, "chunk_size": 256 * 1024, "conflict": "overwrite"},
                wan_hdrs,
            )
            self.assertTrue(init_res["ok"])
            up_hdrs = {
                **wan_hdrs,
                "X-LanDrop-Local": "1",
                "X-Upload-Id": init_res["upload_id"],
                "X-Chunk-Index": "0",
                "X-Chunk-SHA256": sha,
                "Content-Type": "application/octet-stream",
            }
            req = urllib.request.Request(f"{self.mac_url}/api/relay/upload-chunk", data=payload, headers=up_hdrs)
            with urllib.request.urlopen(req, timeout=15) as resp:
                self.assertTrue(json.load(resp)["ok"])
            _, done_res = http_json(
                f"{self.mac_url}/api/relay/upload-complete", "POST",
                {"upload_id": init_res["upload_id"]}, wan_hdrs,
            )
            self.assertTrue(done_res["ok"])
            self.assertEqual(done_res["sha256"], sha)
            saved = Path(self.win_cfg.download_dir) / "p2p_150k.bin"
            self.assertEqual(saved.read_bytes(), payload)
        finally:
            self.mac_state.wan.disconnect(win_id, notify=False)
            self.win_state.wan.disconnect(mac_id, notify=False)

    def test_22_wan_relay_auto_fallback_and_resume(self):
        from relay_server.relay_server import create_relay_server

        mac_id = self.mac_cfg.device_id
        win_id = self.win_cfg.device_id
        mac_fp = self.mac_state.trust.identity.fingerprint
        win_fp = self.win_state.trust.identity.fingerprint
        http_json(f"{self.mac_url}/api/revoke", "POST", {"device_id": win_id})
        http_json(f"{self.win_url}/api/revoke", "POST", {"device_id": mac_id})

        relay_srv = create_relay_server("127.0.0.1", 0, token="secret-tok")
        relay_url = f"http://127.0.0.1:{relay_srv.server_port}"
        threading.Thread(target=relay_srv.serve_forever, daemon=True).start()
        try:
            # 1. Token enforcement on /room/* while /health remains open
            _, health = http_json(f"{relay_url}/health")
            self.assertTrue(health["ok"])
            self.assertTrue(health["auth_required"])
            self.assertTrue(health["frames"])
            with self.assertRaises(urllib.error.HTTPError) as err:
                http_json(f"{relay_url}/room/{'a' * 32}/poll?receiver=x")
            self.assertEqual(err.exception.code, 401)
            err.exception.close()

            # 2. Configure both peers with relay + token
            _, st_mac = http_json(f"{self.mac_url}/api/wan/relay", "POST", {"relay_url": relay_url, "relay_token": "secret-tok"})
            _, st_win = http_json(f"{self.win_url}/api/wan/relay", "POST", {"relay_url": relay_url, "relay_token": "secret-tok"})
            self.assertTrue(st_mac["relay_ok"])
            self.assertTrue(st_win["relay_ok"])
            self.assertTrue(st_mac["relay_token_set"])

            # 3. Connect via short code with P2P disabled -> automatic fallback to encrypted relay
            code = st_win["code"]
            self.mac_state.wan.connect_code(code, p2p_timeout=0.5, disable_p2p=True)

            deadline = time.monotonic() + 8.0
            mac_peer = win_peer = None
            while time.monotonic() < deadline:
                mac_peer = self.mac_state.wan.get_peer(win_id)
                win_peer = self.win_state.wan.get_peer(mac_id)
                if mac_peer and win_peer:
                    break
                time.sleep(0.1)
            self.assertIsNotNone(mac_peer)
            self.assertIsNotNone(win_peer)
            self.assertEqual(mac_peer["wan_transport"], "relay")
            self.assertEqual(win_peer["wan_transport"], "relay")

            # 4. Untrusted rejection (403)
            wan_hdrs = {
                "X-LD-Target": win_id,
                "X-LD-Url": f"wan://{win_id}",
                "X-LD-Expected": win_fp,
            }
            with self.assertRaises(urllib.error.HTTPError) as err:
                http_json(f"{self.mac_url}/api/relay/clipboard", "POST", {"text": "blocked"}, wan_hdrs)
            self.assertEqual(err.exception.code, 403)
            err.exception.close()

            # 5. Trust ONLY Mac -> Win first: remote WAN peer must still reject with 403
            http_json(
                f"{self.mac_url}/api/trust", "POST",
                {"device_id": win_id, "url": f"wan://{win_id}", "fingerprint": win_fp},
            )
            with self.assertRaises(urllib.error.HTTPError) as err:
                http_json(f"{self.mac_url}/api/relay/clipboard", "POST", {"text": "one-way-blocked"}, wan_hdrs)
            self.assertEqual(err.exception.code, 403)
            err.exception.close()

            # Now trust Win -> Mac, check mutual auth-check 200, send secret chat + verify zero plaintext in relay hub
            http_json(
                f"{self.win_url}/api/trust", "POST",
                {"device_id": mac_id, "url": f"wan://{mac_id}", "fingerprint": mac_fp},
            )
            ac_status, ac_res = http_json(f"{self.mac_url}/api/relay/auth-check", "GET", None, wan_hdrs)
            self.assertEqual(ac_status, 200)
            self.assertTrue(ac_res["ok"])
            secret_text = "ZERO-KNOWLEDGE-RELAY-SECRET-98765"
            http_json(f"{self.mac_url}/api/relay/clipboard", "POST", {"text": secret_text}, wan_hdrs)
            raw_hub = repr(relay_srv.hub._rooms)
            self.assertNotIn("ZERO-KNOWLEDGE-RELAY-SECRET", raw_hub)
            win_msgs = http_json(f"{self.win_url}/api/history")[1]["messages"]
            self.assertTrue(any(m.get("text") == secret_text and m.get("peer_id") == mac_id for m in win_msgs))

            # 6. 600 KiB multi-chunk upload over encrypted binary relay frames
            chunk_size = 256 * 1024
            payload = os.urandom(600 * 1024)
            sha = hashlib.sha256(payload).hexdigest()
            _, init_res = http_json(
                f"{self.mac_url}/api/relay/upload-init", "POST",
                {"rel_path": "relay_600k.bin", "size": len(payload), "sha256": sha, "chunk_size": chunk_size, "conflict": "overwrite"},
                wan_hdrs,
            )
            total_chunks = (len(payload) + chunk_size - 1) // chunk_size
            for idx in range(total_chunks):
                part = payload[idx * chunk_size:(idx + 1) * chunk_size]
                part_sha = hashlib.sha256(part).hexdigest()
                up_hdrs = {
                    **wan_hdrs,
                    "X-LanDrop-Local": "1",
                    "X-Upload-Id": init_res["upload_id"],
                    "X-Chunk-Index": str(idx),
                    "X-Chunk-SHA256": part_sha,
                    "Content-Type": "application/octet-stream",
                }
                req = urllib.request.Request(f"{self.mac_url}/api/relay/upload-chunk", data=part, headers=up_hdrs)
                with urllib.request.urlopen(req, timeout=15) as resp:
                    self.assertTrue(json.load(resp)["ok"])
            _, done_res = http_json(
                f"{self.mac_url}/api/relay/upload-complete", "POST",
                {"upload_id": init_res["upload_id"]}, wan_hdrs,
            )
            self.assertEqual(done_res["sha256"], sha)
            saved = Path(self.win_cfg.download_dir) / "relay_600k.bin"
            self.assertEqual(saved.read_bytes(), payload)
        finally:
            self.mac_state.wan.disconnect(win_id, notify=False)
            self.win_state.wan.disconnect(mac_id, notify=False)
            http_json(f"{self.mac_url}/api/wan/relay", "POST", {"relay_url": "", "relay_token": ""})
            http_json(f"{self.win_url}/api/wan/relay", "POST", {"relay_url": "", "relay_token": ""})
            relay_srv.shutdown()
            relay_srv.server_close()

    def test_23_wan_p2p_crypto_and_stun_vectors(self):
        import ipaddress
        import socket
        import struct
        from app import wan_p2p as p2p

        # 1. STUN XOR-MAPPED-ADDRESS IPv4 & IPv6 vectors
        tx = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c"
        req = p2p.build_stun_request(tx)
        self.assertEqual(len(req), 20)
        self.assertEqual(req[8:20], tx)

        xport = 45678 ^ (p2p.STUN_MAGIC_COOKIE >> 16)
        v4_ip = int.from_bytes(socket.inet_aton("203.0.113.42"), "big") ^ p2p.STUN_MAGIC_COOKIE
        attr_v4 = struct.pack(">HHBBHI", 0x0020, 8, 0, 0x01, xport, v4_ip)
        resp_v4 = struct.pack(">HHI", 0x0101, len(attr_v4), p2p.STUN_MAGIC_COOKIE) + tx + attr_v4
        self.assertEqual(p2p.parse_stun_response(resp_v4, tx), ("203.0.113.42", 45678))

        raw_v6 = ipaddress.IPv6Address("2001:db8::42").packed
        mask_v6 = struct.pack(">I", p2p.STUN_MAGIC_COOKIE) + tx
        xor_v6 = bytes(a ^ b for a, b in zip(raw_v6, mask_v6))
        attr_v6 = struct.pack(">HHBBH", 0x0020, 20, 0, 0x02, xport) + xor_v6
        resp_v6 = struct.pack(">HHI", 0x0101, len(attr_v6), p2p.STUN_MAGIC_COOKIE) + tx + attr_v6
        self.assertEqual(p2p.parse_stun_response(resp_v6, tx), ("2001:db8::42", 45678))

        # 2. Ticket encode/decode round-trip
        payload = {
            "v": 2, "s": "0123456789abcdef", "id": "dev-a", "n": "MacBook",
            "o": "Darwin", "f": "a" * 64, "k": "pub-key", "e": ["203.0.113.1:5000", "[2001:db8::1]:6000"], "nat": "cone",
        }
        ticket = p2p.encode_ticket(payload)
        self.assertTrue(ticket.startswith("LDP2P-"))
        self.assertEqual(p2p.decode_ticket(ticket), payload)

        # 3. ENC_DATA / ENC_ACK binary codecs + tamper rejection
        key = os.urandom(32)
        sid = p2p.sid_to_bytes("0123456789abcdef")
        pkt = p2p.pack_enc_data(key, sid, 7, p2p.KIND_FILE_SLICE, b"hello-cipher")
        self.assertEqual(p2p.unpack_enc_data(key, pkt), (sid, 7, p2p.KIND_FILE_SLICE, b"hello-cipher"))
        tampered = pkt[:-1] + bytes([pkt[-1] ^ 0xFF])
        self.assertIsNone(p2p.unpack_enc_data(key, tampered))

        ack = p2p.pack_enc_ack(key, sid, 5, 0b1010)
        self.assertEqual(p2p.unpack_enc_ack(key, ack), (sid, 5, 0b1010))

        # 4. ReliableChannel out-of-order + packet loss SACK recovery
        delivered = []
        tx_pkts = []
        rx_ack = []
        drop_once = {1}

        def send_a(p):
            if p[2] == p2p.TYPE_ENC_DATA:
                parsed = p2p.unpack_enc_data(key, p)
                if parsed and parsed[1] in drop_once:
                    drop_once.remove(parsed[1])
                    return
                tx_pkts.append(p)

        def send_b(p):
            rx_ack.append(p)

        ch_a = p2p.ReliableChannel(key, sid, send_a, lambda k, b: None)
        ch_b = p2p.ReliableChannel(key, sid, send_b, lambda k, b: delivered.append(b))
        for i in range(4):
            ch_a.send(p2p.KIND_CTRL_JSON, f"m{i}".encode())
        # Deliver 0, 2, 3 (1 was dropped!)
        for p in tx_pkts:
            ch_b.on_data_packet(p)
        self.assertEqual(delivered, [b"m0"])
        # Feed SACK back to A, then advance clock / retransmit missing seq 1
        for a in rx_ack:
            ch_a.on_ack_packet(a)
        for s, entry in ch_a._inflight.items():
            entry[1] -= 1.0  # force RTO expiration
        tx_pkts.clear()
        ch_a.tick()
        self.assertEqual(len(tx_pkts), 1)  # only missing seq 1 retransmitted!
        ch_b.on_data_packet(tx_pkts[0])
        self.assertEqual(delivered, [b"m0", b"m1", b"m2", b"m3"])

    def test_24_inbound_clipboard_burst_and_diag_logging(self):
        mac_id = self.mac_cfg.device_id
        win_id = self.win_cfg.device_id
        http_json(f"{self.mac_url}/api/revoke", "POST", {"device_id": win_id})
        http_json(f"{self.win_url}/api/revoke", "POST", {"device_id": mac_id})
        self._pair()

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        mac_fp = self.mac_state.trust.identity.fingerprint
        win_ident = self.win_state.trust.identity

        def android_tls_req(method, path, body_bytes=None, signed=True):
            conn = http.client.HTTPSConnection("127.0.0.1", self.mac_cfg.http_port, context=ctx, timeout=5)
            try:
                hdrs = {"Connection": "close"}
                if signed:
                    # Fetch fresh challenge nonce on a separate TLS socket like Android's SecureLink
                    c_conn = http.client.HTTPSConnection("127.0.0.1", self.mac_cfg.http_port, context=ctx, timeout=5)
                    try:
                        c_conn.request("GET", "/api/challenge", headers={"Connection": "close"})
                        with c_conn.getresponse() as c_resp:
                            self.assertEqual(c_resp.status, 200)
                            nonce = json.loads(c_resp.read())["nonce"]
                    finally:
                        c_conn.close()
                    proof = transport.proof(mac_fp, win_id, nonce, method, path)
                    hdrs.update({
                        "X-LD-Id": win_id,
                        "X-LD-Cert": win_ident.certificate,
                        "X-LD-Nonce": nonce,
                        "X-LD-Signature": win_ident.sign(proof),
                    })
                if body_bytes is not None:
                    hdrs["Content-Type"] = "application/json; charset=utf-8"
                    hdrs["Content-Length"] = str(len(body_bytes))
                conn.request(method, path, body=body_bytes, headers=hdrs)
                with conn.getresponse() as resp:
                    raw = resp.read()
                    return resp.status, json.loads(raw) if raw else None
            finally:
                conn.close()

        # Simulate 40 rapid Android auth-check + clipboard bursts (exceeds 32-slot pool if sockets leaked)
        sent_texts = set()
        for i in range(40):
            ac_code, ac_body = android_tls_req("GET", "/api/auth-check")
            self.assertEqual(ac_code, 200)
            self.assertTrue(ac_body["ok"])
            txt = f"burst-msg-{i}"
            sent_texts.add(txt)
            payload = json.dumps({"text": txt, "sender": "Android", "direction": "received"}).encode("utf-8")
            code, res = android_tls_req("POST", "/api/clipboard", payload)
            self.assertEqual(code, 200)
            self.assertTrue(res["ok"])

        _, hist = http_json(f"{self.mac_url}/api/history")
        received_burst = {
            m["text"] for m in hist["messages"]
            if m.get("direction") == "received" and m.get("peer_id") == win_id and m.get("text", "").startswith("burst-msg-")
        }
        self.assertEqual(received_burst, sent_texts)

        # Unauthenticated inbound TLS POST must return 401 and record a peer diagnostic log entry
        unauth_payload = json.dumps({"text": "unauth"}).encode("utf-8")
        u_code, _ = android_tls_req("POST", "/api/clipboard", unauth_payload, signed=False)
        self.assertEqual(u_code, 401)
        _, diag = http_json(f"{self.mac_url}/api/diagnostics")
        logs = diag["logs"]
        self.assertTrue(any("401" in line and "/api/clipboard" in line for line in logs), f"Expected 401 diag log in {logs[:10]}")

    def test_25_wan_p2p_reply_after_connect_and_keepalive_timeout(self):
        from app import wan_p2p as p2p

        self.assertFalse(p2p._is_usable_local_ipv4("198.18.0.1"))
        self.assertTrue(p2p._is_usable_local_ipv4("192.168.137.130"))

        mac_id = self.mac_cfg.device_id
        win_id = self.win_cfg.device_id
        mac_fp = self.mac_state.trust.identity.fingerprint
        win_fp = self.win_state.trust.identity.fingerprint
        http_json(f"{self.mac_url}/api/revoke", "POST", {"device_id": win_id})
        http_json(f"{self.win_url}/api/revoke", "POST", {"device_id": mac_id})

        mac_port = self.mac_state.wan._ensure_udp().port4
        win_port = self.win_state.wan._ensure_udp().port4
        try:
            inv = self.mac_state.wan.create_p2p_invite(run_stun=False)
            self.assertTrue(inv["ok"])
            reply = self.win_state.wan.connect_p2p_ticket(
                inv["ticket"],
                run_stun=False,
                extra_endpoints=[f"127.0.0.1:{mac_port}"],
            )
            self.assertEqual(reply["stage"], "reply")
            self.assertTrue(reply["reply_ticket"].startswith("LDP2P-"))

            deadline = time.monotonic() + 6.0
            mac_peer = win_peer = None
            while time.monotonic() < deadline:
                mac_peer = self.mac_state.wan.get_peer(win_id)
                win_peer = self.win_state.wan.get_peer(mac_id)
                if mac_peer and win_peer and mac_peer["wan_transport"] == "p2p" and win_peer["wan_transport"] == "p2p":
                    break
                time.sleep(0.05)
            self.assertIsNotNone(mac_peer)
            self.assertIsNotNone(win_peer)
            self.assertEqual(mac_peer["wan_transport"], "p2p")
            self.assertEqual(win_peer["wan_transport"], "p2p")

            http_json(
                f"{self.mac_url}/api/trust", "POST",
                {"device_id": win_id, "url": f"wan://{win_id}", "fingerprint": win_fp},
            )
            http_json(
                f"{self.win_url}/api/trust", "POST",
                {"device_id": mac_id, "url": f"wan://{mac_id}", "fingerprint": mac_fp},
            )

            prev_reply = self.mac_state.wan.status()["last_reply_ticket"]
            dup = self.mac_state.wan.connect_p2p_ticket(
                reply["reply_ticket"],
                run_stun=False,
                extra_endpoints=[f"127.0.0.1:{win_port}"],
            )
            self.assertEqual(dup["stage"], "already_connected")
            self.assertEqual(dup["reply_ticket"], "")
            self.assertEqual(dup["status"]["last_reply_ticket"], prev_reply)

            wan_hdrs = {
                "X-LD-Target": win_id,
                "X-LD-Url": f"wan://{win_id}",
                "X-LD-Expected": win_fp,
            }
            code, res = http_json(f"{self.mac_url}/api/relay/clipboard", "POST", {"text": "p2p-after-late-reply"}, wan_hdrs)
            self.assertEqual(code, 200)
            self.assertTrue(res["ok"])
            win_msgs = http_json(f"{self.win_url}/api/history")[1]["messages"]
            self.assertTrue(any(m.get("text") == "p2p-after-late-reply" and m.get("peer_id") == mac_id for m in win_msgs))

            # Simulate dead link beyond keepalive timeout (30s)
            mac_sess = self.mac_state.wan._sessions_by_peer[win_id]
            mac_sess.last_rx_at -= 35.0
            self.mac_state.wan._tick_once(send_ping=True)
            self.assertIsNone(self.mac_state.wan.get_peer(win_id))
            self.assertTrue(mac_sess.closed.is_set())
            _, diag = http_json(f"{self.mac_url}/api/diagnostics")
            self.assertTrue(
                any("P2P keepalive timeout" in line for line in diag["logs"]),
                f"Expected keepalive timeout log in {diag['logs'][:10]}",
            )
        finally:
            self.mac_state.wan.disconnect(win_id, notify=False)
            self.win_state.wan.disconnect(mac_id, notify=False)

    def test_26_wan_p2p_roaming_and_punch_timeout_status(self):
        import socket
        from app import wan_p2p as p2p

        self.assertFalse(p2p._is_global_ipv6("::ffff:198.18.1.172"))
        self.assertTrue(p2p._is_fake_ip_v6("::ffff:198.18.1.172"))

        mac_id = self.mac_cfg.device_id
        win_id = self.win_cfg.device_id
        mac_fp = self.mac_state.trust.identity.fingerprint
        win_fp = self.win_state.trust.identity.fingerprint
        http_json(f"{self.mac_url}/api/revoke", "POST", {"device_id": win_id})
        http_json(f"{self.win_url}/api/revoke", "POST", {"device_id": mac_id})

        mac_port = self.mac_state.wan._ensure_udp().port4
        orig_proxy_tun = self.mac_state.wan._nat_info.get("proxy_tun", False)
        temp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        temp_sock.bind(("127.0.0.1", 0))
        roam_addr = temp_sock.getsockname()
        try:
            inv = self.mac_state.wan.create_p2p_invite(run_stun=False)
            self.win_state.wan.connect_p2p_ticket(
                inv["ticket"],
                run_stun=False,
                extra_endpoints=[f"127.0.0.1:{mac_port}"],
            )
            deadline = time.monotonic() + 6.0
            while time.monotonic() < deadline:
                mp = self.mac_state.wan.get_peer(win_id)
                wp = self.win_state.wan.get_peer(mac_id)
                if mp and wp and mp["wan_transport"] == "p2p" and wp["wan_transport"] == "p2p":
                    break
                time.sleep(0.05)
            mac_sess = self.mac_state.wan._sessions_by_peer[win_id]
            win_sess = self.win_state.wan._sessions_by_peer[mac_id]
            orig_win_addr = mac_sess.remote_addr

            http_json(
                f"{self.mac_url}/api/trust", "POST",
                {"device_id": win_id, "url": f"wan://{win_id}", "fingerprint": win_fp},
            )
            http_json(
                f"{self.win_url}/api/trust", "POST",
                {"device_id": mac_id, "url": f"wan://{mac_id}", "fingerprint": mac_fp},
            )

            # Simulate Win roaming to a brand new UDP port with an authenticated encrypted ping
            mac_sess.last_rx_at -= 10.0
            old_rx = mac_sess.last_rx_at
            with win_sess.channel._cond:
                seq = win_sess.channel._next_seq
                win_sess.channel._next_seq += 1
                win_sess.channel._send_base = max(win_sess.channel._send_base, seq + 1)
            pkt = p2p.pack_enc_data(mac_sess.key, mac_sess.sid_bytes, seq, p2p.KIND_CTRL_JSON, b'{"type":"ping"}')
            temp_sock.sendto(pkt, ("127.0.0.1", mac_port))

            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and mac_sess.remote_addr != roam_addr:
                time.sleep(0.03)
            self.assertEqual(mac_sess.remote_addr, roam_addr)
            self.assertGreater(mac_sess.last_rx_at, old_rx)

            # Win sends an encrypted ping from its real port so Mac switches back and delivers clipboard
            win_sess.send_ctrl({"type": "ping"})
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and mac_sess.remote_addr != orig_win_addr:
                time.sleep(0.03)
            self.assertEqual(mac_sess.remote_addr, orig_win_addr)

            wan_hdrs = {
                "X-LD-Target": win_id,
                "X-LD-Url": f"wan://{win_id}",
                "X-LD-Expected": win_fp,
            }
            code, res = http_json(f"{self.mac_url}/api/relay/clipboard", "POST", {"text": "p2p-after-roam"}, wan_hdrs)
            self.assertEqual(code, 200)
            self.assertTrue(res["ok"])
            win_msgs = http_json(f"{self.win_url}/api/history")[1]["messages"]
            self.assertTrue(any(m.get("text") == "p2p-after-roam" and m.get("peer_id") == mac_id for m in win_msgs))

            # Disconnect active session, test proxy_tun warning in diagnostics, then test Step 2 punch timeout visibility
            self.mac_state.wan.disconnect(win_id, notify=False)
            self.win_state.wan.disconnect(mac_id, notify=False)

            with self.mac_state.wan._lock:
                self.mac_state.wan._nat_info["proxy_tun"] = True
            _, diag_tun = http_json(f"{self.mac_url}/api/diagnostics")
            wan_check = next(c for c in diag_tun["checks"] if c["id"] == "wan")
            self.assertEqual(wan_check["status"], "warn")
            self.assertIn("TUN", wan_check["detail"])

            inv2 = self.mac_state.wan.create_p2p_invite(run_stun=False)
            hs2 = self.mac_state.wan._pending[inv2["session_id"]]
            hs2.manual_timeout = 0.35
            _, fake_pub = p2p.generate_ephemeral_keypair()
            fake_reply = p2p.encode_ticket({
                "v": 2,
                "s": inv2["session_id"],
                "id": win_id,
                "n": self.win_cfg.device_name,
                "o": "Android",
                "f": win_fp,
                "k": fake_pub,
                "e": ["127.0.0.1:1"],
                "nat": "unknown",
            })
            conn_res = self.mac_state.wan.connect_p2p_ticket(fake_reply, run_stun=False)
            self.assertEqual(conn_res["stage"], "connecting")
            self.assertTrue(conn_res["status"]["punching"])

            deadline = time.monotonic() + 2.5
            st = conn_res["status"]
            while time.monotonic() < deadline and st["punching"]:
                time.sleep(0.05)
                st = self.mac_state.wan.status()
            self.assertFalse(st["punching"])
            self.assertTrue(st["last_punch_error"])
            _, diag_after = http_json(f"{self.mac_url}/api/diagnostics")
            self.assertTrue(any("punching P2P reply" in line for line in diag_after["logs"]))
            self.assertTrue(any("P2P punch timed out" in line for line in diag_after["logs"]))
        finally:
            temp_sock.close()
            with self.mac_state.wan._lock:
                self.mac_state.wan._nat_info["proxy_tun"] = orig_proxy_tun
                self.mac_state.wan._last_punch_error = ""
            self.mac_state.wan.disconnect(win_id, notify=False)
            self.win_state.wan.disconnect(mac_id, notify=False)

    def test_27_virtual_lan_and_https_tunnel_bidirectional(self):
        from app import discovery
        from app.tunnel import TUNNEL_OUTBOX_DIR, parse_tunnel_link

        # 1. Scheme B: CGNAT virtual LAN range allowed; Clash Fake-IP blocked
        self.assertEqual(discovery._endpoint("100.85.12.34:8765", 8765), ("100.85.12.34", 8765))
        self.assertIsNone(discovery._endpoint("198.18.0.1:8765", 8765))

        mac_id = self.mac_cfg.device_id
        win_id = self.win_cfg.device_id
        mac_fp = self.mac_state.trust.identity.fingerprint
        win_fp = self.win_state.trust.identity.fingerprint

        # 2. Tunnel link parsing & cleartext rejection
        base, fp = parse_tunnel_link(
            f"landrop://connect?u={urllib.parse.quote('https://demo.trycloudflare.com', safe='')}&f={mac_fp}"
        )
        self.assertEqual((base, fp), ("https://demo.trycloudflare.com", mac_fp))
        base2, fp2 = parse_tunnel_link(f"https://demo.trycloudflare.com/#ld={mac_fp}")
        self.assertEqual((base2, fp2), ("https://demo.trycloudflare.com", mac_fp))
        base3, fp3 = parse_tunnel_link("https://demo.trycloudflare.com")
        self.assertEqual((base3, fp3), ("https://demo.trycloudflare.com", ""))
        with self.assertRaises(ValueError):
            parse_tunnel_link("http://evil.example.com")

        http_json(f"{self.mac_url}/api/revoke", "POST", {"device_id": win_id})
        http_json(f"{self.win_url}/api/revoke", "POST", {"device_id": mac_id})

        test_ctx = ssl.create_default_context()
        test_ctx.check_hostname = False
        test_ctx.verify_mode = ssl.CERT_NONE
        mac_port = self.mac_cfg.http_port
        self.win_state.tunnel._test_ssl_context = test_ctx

        try:
            # 3. Local control plane must NEVER be exposed over TLS / tunnel (even with X-LanDrop-Local)
            opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=test_ctx))
            for blocked_path in ("/api/local-config", "/v3/"):
                req = urllib.request.Request(
                    f"https://127.0.0.1:{mac_port}{blocked_path}",
                    headers={"X-LanDrop-Local": "1"},
                )
                with self.assertRaises(urllib.error.HTTPError) as err:
                    opener.open(req, timeout=5.0)
                self.assertEqual(err.exception.code, 403)
                err.exception.close()

            # 4. Connect Win -> Mac via Scheme D HTTPS tunnel deep link
            link = f"landrop://connect?u={urllib.parse.quote(f'https://127.0.0.1:{mac_port}', safe='')}&f={mac_fp}"
            conn_res = self.win_state.tunnel.connect_remote(link)
            self.assertTrue(conn_res["ok"])

            _, win_peers = http_json(f"{self.win_url}/api/peers")
            _, mac_peers = http_json(f"{self.mac_url}/api/peers")
            win_seen_mac = next((p for p in win_peers["peers"] if p["device_id"] == mac_id), None)
            mac_seen_win = next((p for p in mac_peers["peers"] if p["device_id"] == win_id), None)
            self.assertIsNotNone(win_seen_mac)
            self.assertIsNotNone(mac_seen_win)
            self.assertEqual(win_seen_mac["url"], f"tunnel://{mac_id}")
            self.assertEqual(mac_seen_win["url"], f"tunnel://{win_id}")

            win_to_mac_hdrs = {
                "X-LD-Target": mac_id,
                "X-LD-Url": f"tunnel://{mac_id}",
                "X-LD-Expected": mac_fp,
            }
            mac_to_win_hdrs = {
                "X-LD-Target": win_id,
                "X-LD-Url": f"tunnel://{win_id}",
                "X-LD-Expected": win_fp,
            }

            # 5. Untrusted peer must be rejected with 403
            with self.assertRaises(urllib.error.HTTPError) as err:
                http_json(f"{self.win_url}/api/relay/clipboard", "POST", {"text": "blocked"}, win_to_mac_hdrs)
            self.assertEqual(err.exception.code, 403)
            err.exception.close()

            # 6. Mutually trust both peers over tunnel://
            _, wt = http_json(
                f"{self.win_url}/api/trust", "POST",
                {"device_id": mac_id, "url": f"tunnel://{mac_id}", "fingerprint": mac_fp},
            )
            _, mt = http_json(
                f"{self.mac_url}/api/trust", "POST",
                {"device_id": win_id, "url": f"tunnel://{win_id}", "fingerprint": win_fp},
            )
            self.assertTrue(wt["trusted"])
            self.assertTrue(mt["trusted"])

            # 7. Client (Win) -> Host (Mac): auth-check, chat, 600 KiB multi-chunk upload, shared pull
            ac_code, ac_res = http_json(f"{self.win_url}/api/relay/auth-check", "GET", None, win_to_mac_hdrs)
            self.assertEqual(ac_code, 200)
            self.assertTrue(ac_res["ok"])

            code, sent = http_json(
                f"{self.win_url}/api/relay/clipboard", "POST",
                {"text": "tunnel-client-to-host"}, win_to_mac_hdrs,
            )
            self.assertEqual(code, 200)
            self.assertTrue(sent["ok"])
            mac_msgs = http_json(f"{self.mac_url}/api/history")[1]["messages"]
            self.assertTrue(any(m.get("text") == "tunnel-client-to-host" and m.get("peer_id") == win_id for m in mac_msgs))

            chunk_size = 256 * 1024
            payload_up = os.urandom(600 * 1024)
            sha_up = hashlib.sha256(payload_up).hexdigest()
            _, init_up = http_json(
                f"{self.win_url}/api/relay/upload-init", "POST",
                {"rel_path": "tun_up.bin", "size": len(payload_up), "sha256": sha_up, "chunk_size": chunk_size, "conflict": "overwrite"},
                win_to_mac_hdrs,
            )
            self.assertTrue(init_up["ok"])
            for idx, off in enumerate(range(0, len(payload_up), chunk_size)):
                part = payload_up[off:off + chunk_size]
                up_hdrs = {
                    **win_to_mac_hdrs,
                    "X-LanDrop-Local": "1",
                    "X-Upload-Id": init_up["upload_id"],
                    "X-Chunk-Index": str(idx),
                    "X-Chunk-SHA256": hashlib.sha256(part).hexdigest(),
                    "Content-Type": "application/octet-stream",
                }
                req = urllib.request.Request(f"{self.win_url}/api/relay/upload-chunk", data=part, headers=up_hdrs)
                with urllib.request.urlopen(req, timeout=15) as resp:
                    self.assertTrue(json.load(resp)["ok"])
            _, done_up = http_json(
                f"{self.win_url}/api/relay/upload-complete", "POST",
                {"upload_id": init_up["upload_id"]}, win_to_mac_hdrs,
            )
            self.assertTrue(done_up["ok"])
            self.assertEqual(done_up["sha256"], sha_up)
            self.assertEqual((Path(self.mac_cfg.download_dir) / "tun_up.bin").read_bytes(), payload_up)

            shared_data = b"tunnel-shared-box-content-2026"
            shared_file = Path(self.mac_cfg.shared_dir) / "tun_shared.txt"
            shared_file.write_bytes(shared_data)
            _, shared_list = http_json(f"{self.win_url}/api/relay/shared", "GET", None, win_to_mac_hdrs)
            self.assertTrue(any(item.get("rel_path") == "tun_shared.txt" for item in shared_list.get("files", [])))
            _, pulled = http_json(
                f"{self.win_url}/api/relay/pull-shared", "POST",
                {"rel_path": "tun_shared.txt"}, win_to_mac_hdrs,
            )
            self.assertTrue(pulled["ok"])
            self.assertEqual((Path(self.win_cfg.download_dir) / "tun_shared.txt").read_bytes(), shared_data)

            # 8. Host (Mac) -> Client (Win): chat via poll/ACK + 600 KiB multi-chunk file offer/pull
            code, sent2 = http_json(
                f"{self.mac_url}/api/relay/clipboard", "POST",
                {"text": "tunnel-host-to-client"}, mac_to_win_hdrs,
            )
            self.assertEqual(code, 200)
            self.assertTrue(sent2["ok"])
            win_msgs = http_json(f"{self.win_url}/api/history")[1]["messages"]
            self.assertTrue(any(m.get("text") == "tunnel-host-to-client" and m.get("peer_id") == mac_id for m in win_msgs))

            payload_dn = os.urandom(600 * 1024)
            sha_dn = hashlib.sha256(payload_dn).hexdigest()
            _, init_dn = http_json(
                f"{self.mac_url}/api/relay/upload-init", "POST",
                {"rel_path": "tun_dn.bin", "size": len(payload_dn), "sha256": sha_dn, "chunk_size": chunk_size, "conflict": "overwrite"},
                mac_to_win_hdrs,
            )
            self.assertTrue(init_dn["ok"])
            for idx, off in enumerate(range(0, len(payload_dn), chunk_size)):
                part = payload_dn[off:off + chunk_size]
                up_hdrs = {
                    **mac_to_win_hdrs,
                    "X-LanDrop-Local": "1",
                    "X-Upload-Id": init_dn["upload_id"],
                    "X-Chunk-Index": str(idx),
                    "X-Chunk-SHA256": hashlib.sha256(part).hexdigest(),
                    "Content-Type": "application/octet-stream",
                }
                req = urllib.request.Request(f"{self.mac_url}/api/relay/upload-chunk", data=part, headers=up_hdrs)
                with urllib.request.urlopen(req, timeout=15) as resp:
                    self.assertTrue(json.load(resp)["ok"])
            _, done_dn = http_json(
                f"{self.mac_url}/api/relay/upload-complete", "POST",
                {"upload_id": init_dn["upload_id"]}, mac_to_win_hdrs,
            )
            self.assertTrue(done_dn["ok"])
            self.assertEqual(done_dn["sha256"], sha_dn)
            self.assertEqual((Path(self.win_cfg.download_dir) / "tun_dn.bin").read_bytes(), payload_dn)
            outbox_dir = Path(self.mac_cfg.download_dir) / TUNNEL_OUTBOX_DIR
            self.assertFalse(any(outbox_dir.iterdir()) if outbox_dir.is_dir() else False)

            # 9. Verify 1-RTT fast hello, challenge_nonce piggybacking, replay/skew checks, and X-LD-Next-Nonce
            from app.transport import HEX, tunnel_fast_hello_transcript, tunnel_info_transcript
            from app.identity import Identity
            import secrets

            c_nonce_info = secrets.token_hex(16)
            req_info = urllib.request.Request(f"https://127.0.0.1:{mac_port}/api/info?nonce={c_nonce_info}")
            with opener.open(req_info, timeout=5.0) as resp:
                info_json = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(HEX.fullmatch(info_json.get("challenge_nonce", "")))

            c_nonce_fast = secrets.token_hex(16)
            ts_now = int(time.time())
            win_ident = self.win_state.trust.identity
            fast_body = json.dumps({
                "mode": "fast",
                "c_nonce": c_nonce_fast,
                "ts": ts_now,
                "device_id": win_id,
                "device_name": self.win_cfg.device_name,
                "os": "Windows",
                "fingerprint": win_fp,
                "certificate": win_ident.certificate,
                "signature": win_ident.sign(tunnel_fast_hello_transcript(c_nonce_fast, ts_now, mac_fp, win_id)),
            }).encode("utf-8")
            req_fast = urllib.request.Request(
                f"https://127.0.0.1:{mac_port}/api/tunnel/hello",
                data=fast_body,
                headers={"Content-Type": "application/json", "Content-Length": str(len(fast_body))},
                method="POST",
            )
            with opener.open(req_fast, timeout=5.0) as resp:
                fast_res = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(fast_res["ok"])
            self.assertTrue(fast_res["trusted_by_host"])
            self.assertTrue(HEX.fullmatch(fast_res["next_nonce"]))
            self.assertTrue(Identity.verify(
                fast_res["certificate"],
                mac_fp,
                tunnel_info_transcript(c_nonce_fast, mac_id, mac_fp),
                fast_res["server_sig"],
            ))

            # Replay of identical (device_id, c_nonce) must be rejected with 401
            req_replay = urllib.request.Request(
                f"https://127.0.0.1:{mac_port}/api/tunnel/hello",
                data=fast_body,
                headers={"Content-Type": "application/json", "Content-Length": str(len(fast_body))},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as err:
                opener.open(req_replay, timeout=5.0)
            self.assertEqual(err.exception.code, 401)
            err.exception.close()

            # Clock skew > 300s must return 409 with fallback challenge nonce
            c_nonce_skew = secrets.token_hex(16)
            ts_old = ts_now - 600
            skew_body = json.dumps({
                "mode": "fast",
                "c_nonce": c_nonce_skew,
                "ts": ts_old,
                "device_id": win_id,
                "device_name": self.win_cfg.device_name,
                "os": "Windows",
                "fingerprint": win_fp,
                "certificate": win_ident.certificate,
                "signature": win_ident.sign(tunnel_fast_hello_transcript(c_nonce_skew, ts_old, mac_fp, win_id)),
            }).encode("utf-8")
            req_skew = urllib.request.Request(
                f"https://127.0.0.1:{mac_port}/api/tunnel/hello",
                data=skew_body,
                headers={"Content-Type": "application/json", "Content-Length": str(len(skew_body))},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as err:
                opener.open(req_skew, timeout=5.0)
            self.assertEqual(err.exception.code, 409)
            skew_json = json.loads(err.exception.read().decode("utf-8"))
            err.exception.close()
            self.assertTrue(HEX.fullmatch(skew_json.get("nonce", "")))

            # Authenticated TLS request using piggybacked next_nonce must return X-LD-Next-Nonce header
            sig_ac = win_ident.sign(transport.proof(mac_fp, win_id, fast_res["next_nonce"], "GET", "/api/auth-check"))
            req_ac = urllib.request.Request(
                f"https://127.0.0.1:{mac_port}/api/auth-check",
                headers={
                    "X-LD-Id": win_id,
                    "X-LD-Cert": win_ident.certificate,
                    "X-LD-Nonce": fast_res["next_nonce"],
                    "X-LD-Signature": sig_ac,
                },
            )
            with opener.open(req_ac, timeout=5.0) as resp:
                self.assertEqual(resp.status, 200)
                piggy_nonce = resp.headers.get("X-LD-Next-Nonce", "")
                resp.read()
            self.assertTrue(HEX.fullmatch(piggy_nonce))

            # 10. Regression assertions for the 4 live-log tunnel bugs (beta10)
            from app.tunnel import _extract_trycloudflare_url
            self.assertEqual(_extract_trycloudflare_url("requesting https://api.trycloudflare.com/tunnel"), "")
            self.assertEqual(_extract_trycloudflare_url("docs at https://www.trycloudflare.com"), "")
            self.assertEqual(
                _extract_trycloudflare_url("Your quick Tunnel is https://musical-serve-poultry-pixel.trycloudflare.com"),
                "https://musical-serve-poultry-pixel.trycloudflare.com",
            )

            # Evict Win from inbound map and verify trusted GET /api/tunnel/poll auto-re-registers it
            with self.mac_state.tunnel._lock:
                self.mac_state.tunnel._inbound.pop(win_id, None)
            self.assertIsNone(self.mac_state.tunnel.get_peer(win_id))
            sig_poll = win_ident.sign(transport.proof(mac_fp, win_id, piggy_nonce, "GET", "/api/tunnel/poll"))
            req_poll = urllib.request.Request(
                f"https://127.0.0.1:{mac_port}/api/tunnel/poll?wait=0.1",
                headers={
                    "X-LD-Id": win_id,
                    "X-LD-Cert": win_ident.certificate,
                    "X-LD-Nonce": piggy_nonce,
                    "X-LD-Signature": sig_poll,
                },
            )
            with opener.open(req_poll, timeout=5.0) as resp:
                self.assertEqual(resp.status, 200)
                poll_json = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(HEX.fullmatch(resp.headers.get("X-LD-Next-Nonce", "")))
            self.assertTrue(poll_json["ok"])
            self.assertNotIn("next_nonce", poll_json)
            self.assertIsNotNone(self.mac_state.tunnel.get_peer(win_id))

            # Bodyless GET with Transfer-Encoding: chunked succeeds; POST with Transfer-Encoding still rejected (400)
            req_te_get = urllib.request.Request(
                f"https://127.0.0.1:{mac_port}/api/info",
                headers={"Transfer-Encoding": "chunked"},
            )
            with opener.open(req_te_get, timeout=5.0) as resp:
                self.assertEqual(resp.status, 200)
                resp.read()
            req_te_post = urllib.request.Request(
                f"https://127.0.0.1:{mac_port}/api/tunnel/hello",
                data=b"0\r\n\r\n",
                headers={"Transfer-Encoding": "chunked", "Content-Type": "application/json"},
                method="POST",
            )
            with self.assertRaises(urllib.error.HTTPError) as err:
                opener.open(req_te_post, timeout=5.0)
            self.assertEqual(err.exception.code, 400)
            err.exception.close()
        finally:
            self.win_state.tunnel.disconnect(mac_id)
            self.mac_state.tunnel.handle_bye(win_id)
            self.win_state.tunnel._test_ssl_context = None

    def test_28_preview_peer_clear_and_incremental_skip(self):
        # 1. Prepare received image & non-image files under Mac download_dir
        dl_dir = Path(self.mac_cfg.download_dir)
        dl_dir.mkdir(parents=True, exist_ok=True)
        png_bytes = bytes.fromhex(
            "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
            "0000000a49444154789c63000100000500010d0a2db40000000049454e44ae426082"
        )
        img_path = dl_dir / "tiny.png"
        img_path.write_bytes(png_bytes)
        txt_path = dl_dir / "note.txt"
        txt_path.write_text("hello", encoding="utf-8")

        self.mac_state.clear()
        img_entry = self.mac_state.add_history({
            "direction": "received", "filename": "tiny.png", "rel_path": "tiny.png",
            "size": len(png_bytes), "peer": "PeerA", "peer_id": "peer-a",
        })
        txt_entry = self.mac_state.add_history({
            "direction": "received", "filename": "note.txt", "rel_path": "note.txt",
            "size": 5, "peer": "PeerA", "peer_id": "peer-a",
        })
        sent_entry = self.mac_state.add_history({
            "direction": "sent", "filename": "tiny.png", "rel_path": "tiny.png",
            "size": len(png_bytes), "peer": "PeerB", "peer_id": "peer-b",
        })
        self.mac_state.add_message("hi A", "PeerA", "received", peer_id="peer-a", peer_name="PeerA")
        self.mac_state.add_message("hi B", "PeerB", "received", peer_id="peer-b", peer_name="PeerB")

        mac_port = self.mac_cfg.http_port
        def local_req(method, path, extra=None):
            c = http.client.HTTPConnection("127.0.0.1", mac_port, timeout=5)
            try:
                hdrs = {"Host": f"127.0.0.1:{mac_port}"}
                if extra:
                    hdrs.update(extra)
                c.request(method, path, headers=hdrs)
                r = c.getresponse()
                return r.status, r.getheader("Content-Type"), r.read()
            finally:
                c.close()

        # 2. Loopback preview: valid image -> 200, non-image -> 415, sent -> 404, missing -> 404
        st, ct, body = local_req("GET", f"/api/preview?id={img_entry['id']}")
        self.assertEqual(st, 200)
        self.assertEqual(ct, "image/png")
        self.assertEqual(body, png_bytes)

        st, _, _ = local_req("GET", f"/api/preview?id={txt_entry['id']}")
        self.assertEqual(st, 415)

        st, _, _ = local_req("GET", f"/api/preview?id={sent_entry['id']}")
        self.assertEqual(st, 404)

        st, _, _ = local_req("GET", "/api/preview?id=999999")
        self.assertEqual(st, 404)

        # 3. Per-peer DELETE /api/history?peer_id=peer-a leaves peer-b untouched
        st, _, body = local_req("DELETE", "/api/history?peer_id=peer-a", {"X-LanDrop-Local": "1"})
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(body.decode("utf-8"))["ok"])

        snap = self.mac_state.snapshot()
        self.assertEqual([h["peer_id"] for h in snap["history"]], ["peer-b"])
        self.assertEqual([m["peer_id"] for m in snap["messages"]], ["peer-b"])

        # 4. TLS peer request to /api/preview must be denied with 403
        tls_ctx = ssl.create_default_context()
        tls_ctx.check_hostname = False
        tls_ctx.verify_mode = ssl.CERT_NONE
        tconn = http.client.HTTPSConnection("127.0.0.1", mac_port, context=tls_ctx, timeout=5)
        try:
            tconn.request("GET", f"/api/preview?id={img_entry['id']}")
            tresp = tconn.getresponse()
            tresp.read()
            self.assertEqual(tresp.status, 403)
        finally:
            tconn.close()

        # 5. Incremental identical-file skip under conflict='overwrite'
        same_sha = hashlib.sha256(png_bytes).hexdigest()
        res_same = self.mac_state.resumable.init_session(
            sender_id="win-test", sender_name="Win", rel_path_raw="tiny.png",
            size=len(png_bytes), sha256=same_sha, conflict="overwrite",
        )
        self.assertTrue(res_same["ok"])
        self.assertTrue(res_same["skipped"])
        self.assertTrue(res_same.get("identical"))
        self.assertEqual(res_same["upload_id"], "")

        diff_bytes = b"changed-content"
        res_diff = self.mac_state.resumable.init_session(
            sender_id="win-test", sender_name="Win", rel_path_raw="tiny.png",
            size=len(diff_bytes), sha256=hashlib.sha256(diff_bytes).hexdigest(), conflict="overwrite",
        )
        self.assertTrue(res_diff["ok"])
        self.assertFalse(res_diff["skipped"])
        self.assertTrue(res_diff["upload_id"])

if __name__ == "__main__":
    unittest.main(verbosity=2)
