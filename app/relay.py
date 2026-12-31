"""Local-only WebView bridge to mutually authenticated peers."""
import json
import ssl
from urllib.parse import quote, unquote
from .transport import HEX, PairError, inspect_endpoint, read_json, request


class RelayStatusError(ValueError):
    def __init__(self, message: str, status: int, code: str = '') -> None:
        super().__init__(message)
        self.status = status
        self.code = code


def _read_peer_response(resp, limit=4 * 1024 * 1024):
    if resp.status in (401, 403):
        raise PairError('对方还未信任本机，请在对方设备上核对并信任本机指纹')
    if resp.status != 200:
        err_msg = f'对方未接受请求（{resp.status}）'
        err_code = ''
        try:
            raw = resp.read(16384)
            parsed = json.loads(raw.decode('utf-8'))
            if isinstance(parsed, dict):
                if isinstance(parsed.get('error'), str) and parsed['error'].strip():
                    err_msg = parsed['error'].strip()
                if isinstance(parsed.get('code'), str):
                    err_code = parsed['code']
        except Exception:
            pass
        raise RelayStatusError(err_msg, resp.status, err_code)
    return read_json(resp, limit)


class LimitedBody:
    # Never stream past the declared length into a subsequent localhost request.
    def __init__(self, stream, length):
        self.stream, self.remaining = stream, length

    def read(self, size):
        if not self.remaining:
            return b''
        block = self.stream.read(min(size, self.remaining))
        if not block:
            raise ValueError('文件读取中断')
        self.remaining -= len(block)
        return block


def resolve(state, key, url):
    if url == f'tunnel://{key}' and getattr(state, 'tunnel', None) is not None:
        tp = state.tunnel.get_peer(key)
        if tp and tp.get('online', True):
            return tp
    if url == f'wan://{key}' and getattr(state, 'wan', None) is not None:
        wp = state.wan.get_peer(key)
        if wp and wp.get('online', True):
            return wp
    for p in state.discovery.list_peers():
        if p['device_id'] == key and p['url'] == url and p.get('online', True):
            return p
    state.discovery.refresh()
    raise PairError('设备已离线或地址变化，请刷新并重新选择同一台设备')


def pair(handler, action):
    data = handler._read_json()
    state = handler.state
    key = data['device_id']
    if action == 'revoke':
        state.trust.update(key)
        with state.settings_lock:
            cfg = state.config
            if key in cfg.unpinned_peers:
                before = list(cfg.unpinned_peers)
                cfg.unpinned_peers = [p for p in before if p != key]
                try:
                    cfg.save()
                except Exception:
                    cfg.unpinned_peers = before
        return {'ok': True}
    peer = resolve(state, key, data['url'])
    if peer.get('mode') == 'wan' or peer.get('source') == 'tunnel':
        info = {
            'device_id': peer['device_id'],
            'device_name': peer['device_name'],
            'fingerprint': peer['fingerprint'],
        }
    else:
        info = inspect_endpoint(peer['ip'], peer['port'])
        if info['device_id'] != key or info.get('http_port') != peer['port']:
            state.discovery.refresh()
            raise PairError('此地址的设备已变化，已停止配对，请刷新后重新核对')
    fp = info['fingerprint']
    if action == 'trust':
        if data['fingerprint'] != fp:
            raise PairError('核对期间对方证书已更换，请停止配对')
        state.trust.update(key, info)
    saved = state.trust.get(key).get('fingerprint')
    return dict(ok=True, device_id=key, fingerprint=fp, trusted=saved == fp, changed=bool(saved and saved != fp))


def relay(h, action):
    state, hdr = h.state, h.headers
    key = unquote(hdr.get('X-LD-Target', ''))
    peer = resolve(state, key, hdr.get('X-LD-Url'))
    expected = hdr.get('X-LD-Expected')
    if peer.get('source') == 'tunnel':
        saved = state.trust.get(key)
        if not saved or saved.get('fingerprint') != expected or peer.get('fingerprint') != expected:
            raise PairError('设备指纹未信任或已变更，请重新核对指纹')
        if peer.get('tunnel_role') == 'remote_host':
            return state.tunnel.relay_to_remote_host(h, key, action, expected)
        if action in ('shared', 'pull-shared'):
            raise RelayStatusError('暂不支持通过桌面端浏览手机共享箱，请由手机直接发送文件', 400)
        if action == 'auth-check':
            return state.tunnel.host_auth_check(key)
        if action == 'clipboard':
            text = h._read_json()['text']
            return state.tunnel.host_send_text(key, text)
        if action == 'upload-init':
            return state.tunnel.host_upload_init(key, h._read_json())
        if action == 'upload-chunk':
            chunk_sha = hdr.get('X-Chunk-SHA256', '')
            size = int(hdr['Content-Length'])
            upload_id = str(hdr.get('X-Upload-Id') or '')
            chunk_index = int(hdr.get('X-Chunk-Index') or '-1')
            if not HEX.fullmatch(chunk_sha) or size < 0 or size > 8 * 1024 * 1024:
                raise ValueError('无效的分块长度或 SHA-256')
            raw = LimitedBody(h.rfile, size).read(size)
            return state.tunnel.host_upload_chunk(key, upload_id, chunk_index, raw, chunk_sha)
        if action == 'upload-complete':
            return state.tunnel.host_upload_complete(key, str(h._read_json().get('upload_id') or ''))
        if action == 'upload-cancel':
            return state.tunnel.host_upload_cancel(key, str(h._read_json().get('upload_id') or ''))
        raise RelayStatusError('HTTPS 隧道模式暂不支持此操作', 400)
    if peer.get('mode') == 'wan':
        saved = state.trust.get(key)
        if not saved or saved.get('fingerprint') != expected or peer.get('fingerprint') != expected:
            raise PairError('设备指纹未信任或已变更，请重新核对指纹')
        if action in ('shared', 'pull-shared'):
            raise RelayStatusError('跨公网模式暂不支持浏览对方共享箱，请直接发送文件', 400)
        if action == 'auth-check':
            return state.wan.auth_check(key)
        if action == 'clipboard':
            text = h._read_json()['text']
            return state.wan.send_text(key, text)
        if action == 'upload-init':
            return state.wan.upload_init(key, h._read_json())
        if action == 'upload-chunk':
            chunk_sha = hdr.get('X-Chunk-SHA256', '')
            size = int(hdr['Content-Length'])
            upload_id = str(hdr.get('X-Upload-Id') or '')
            chunk_index = int(hdr.get('X-Chunk-Index') or '-1')
            if not HEX.fullmatch(chunk_sha) or size < 0 or size > 8 * 1024 * 1024:
                raise ValueError('无效的分块长度或 SHA-256')
            raw = LimitedBody(h.rfile, size).read(size)
            return state.wan.upload_chunk(key, upload_id, chunk_index, raw, chunk_sha)
        if action == 'upload-complete':
            return state.wan.upload_complete(key, str(h._read_json().get('upload_id') or ''))
        if action == 'upload-cancel':
            return state.wan.upload_cancel(key, str(h._read_json().get('upload_id') or ''))
        raise RelayStatusError('跨公网模式暂不支持此操作', 400)
    if action == 'pull-shared':
        rel = h._read_json()['rel_path']
        path = '/api/shared/download?path=' + quote(rel)
        with request(state, peer, expected, 'GET', path) as resp:
            if resp.status != 200:
                read_json(resp)
                raise ValueError('下载失败')
            digest = resp.getheader('X-Content-SHA256', '')
            if not HEX.fullmatch(digest):
                raise ValueError('对方未提供文件校验值')
            length = resp.getheader('Content-Length', '')
            if (resp.getheader('Transfer-Encoding') is not None or not length.isascii()
                    or not length.isdecimal() or len(length) > 19 or int(length) > 2**63-1):
                raise ValueError('对方未提供有效的文件长度')
            h._receive(resp, rel, state.trust.get(key)['device_name'], int(length), digest, peer_id=key)
        return None
    headers, body = {}, None
    remote_path = '/api/' + action
    if action == 'upload':
        digest = hdr.get('X-Content-SHA256', '')
        size = int(hdr['Content-Length'])
        if not HEX.fullmatch(digest) or size < 0:
            raise ValueError('无效的文件长度或 SHA-256')
        headers = {k: hdr[k] for k in ('X-Filename','X-Relative-Path','X-Content-SHA256') if k in hdr}
        headers.update({'Content-Length': str(size), 'Content-Type': 'application/octet-stream',
                        'X-Sender': quote(state.config.device_name)})
        body = LimitedBody(h.rfile, size)
    elif action == 'upload-init':
        remote_path = '/api/upload/init'
        payload = h._read_json()
        body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
        headers['Content-Type'] = 'application/json; charset=utf-8'
        headers['Content-Length'] = str(len(body))
    elif action == 'upload-chunk':
        remote_path = '/api/upload/chunk'
        chunk_sha = hdr.get('X-Chunk-SHA256', '')
        size = int(hdr['Content-Length'])
        if not HEX.fullmatch(chunk_sha) or size < 0 or size > 8 * 1024 * 1024:
            raise ValueError('无效的分块长度或 SHA-256')
        headers = {k: hdr[k] for k in ('X-Upload-Id', 'X-Chunk-Index', 'X-Chunk-SHA256') if k in hdr}
        headers.update({'Content-Length': str(size), 'Content-Type': 'application/octet-stream'})
        body = LimitedBody(h.rfile, size)
    elif action == 'upload-complete':
        remote_path = '/api/upload/complete'
        payload = h._read_json()
        body = json.dumps({'upload_id': str(payload.get('upload_id') or '')}, ensure_ascii=False).encode('utf-8')
        headers['Content-Type'] = 'application/json; charset=utf-8'
        headers['Content-Length'] = str(len(body))
    elif action == 'upload-cancel':
        remote_path = '/api/upload/cancel'
        payload = h._read_json()
        body = json.dumps({'upload_id': str(payload.get('upload_id') or '')}, ensure_ascii=False).encode('utf-8')
        headers['Content-Type'] = 'application/json; charset=utf-8'
        headers['Content-Length'] = str(len(body))
    elif action == 'clipboard':
        body = json.dumps({'text': h._read_json()['text'], 'sender': state.config.device_name}, ensure_ascii=False).encode()
        headers['Content-Type'] = 'application/json; charset=utf-8'
    with request(state, peer, expected, h.command, remote_path, headers, body) as resp:
        result = _read_peer_response(resp)
    if action == 'upload' and (result.get('sha256') != digest or body.remaining):
        raise ValueError('对方未确认文件完整性，请核对接收记录')
    if action == 'upload-chunk' and body.remaining:
        raise ValueError('分块数据未完全发送')
    if action != 'shared' and result.get('ok') is not True:
        raise ValueError('对方没有确认操作')
    return result


def dispatch(handler, path):
    action = path.rsplit('/', 1)[-1]
    try:
        result = pair(handler, action) if action in ('inspect','trust','revoke') else relay(handler, action)
    except PairError as exc:
        handler._send_json({'error': str(exc)}, 403)
    except RelayStatusError as exc:
        payload = {'error': str(exc)}
        if exc.code:
            payload['code'] = exc.code
        handler._send_json(payload, exc.status)
    except ssl.SSLError:
        handler._send_json({'error': '加密握手失败，请确保双方已升级至 2.2+，且系统支持 TLS 1.3'}, 502)
    except (KeyError, TypeError, ValueError) as exc:
        status = getattr(exc, 'status', None)
        handler._send_json({'error': str(exc)}, status if isinstance(status, int) else 400)
    except Exception as exc:
        handler.state.discovery.refresh()
        handler._send_json({'error': f'连接中断，请检查热点或对方地址：{exc}'}, 502)
    else:
        if result is not None:
            handler._send_json(result)
