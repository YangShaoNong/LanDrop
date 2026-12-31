# LanDrop 零知识密文中继服务（可选）

LanDrop 跨公网互传**默认优先使用零服务器 UDP P2P 直连**（无需任何服务器或中继）。

当你位于双侧对称型 NAT、校园网/企业网防火墙等无法直接 UDP 打洞的网络环境下，可以自建本轻量中继服务作为**自动回退通道**。中继仅在内存中转发端到端加密（AES-256-GCM）信封与二进制分块帧，**无法查看或解密任何消息与文件**，且**零第三方依赖**。

## 1. 直接用 Python 运行（最简单）

```bash
python3 relay_server.py --host 0.0.0.0 --port 9765
```

如需访问口令保护（推荐对公网开放时设置）：

```bash
LANDROP_RELAY_TOKEN="your-secret-token" python3 relay_server.py --host 0.0.0.0 --port 9765
```

## 2. 使用 Docker 运行

```bash
docker build -t landrop-relay .
docker run -d --name landrop-relay --restart unless-stopped \
  -p 9765:9765 \
  -e LANDROP_RELAY_TOKEN="your-secret-token" \
  landrop-relay
```

## 3. 使用 Caddy 配置自动 HTTPS（Android 端必需）

Android 默认禁止明文 HTTP（`usesCleartextTraffic=false`），给手机端使用时请务必为中继配置 HTTPS。用 Caddy 只需 3 行 `Caddyfile`：

```caddyfile
relay.example.com {
    reverse_proxy 127.0.0.1:9765
}
```

启动 Caddy 后，在三端 LanDrop 的「跨公网互传 → 信令与中继节点」填入：
- 地址：`https://relay.example.com`
- 访问令牌（若设置了 `LANDROP_RELAY_TOKEN`）：`your-secret-token`

## 接口说明

- `GET /health`：健康检查（免鉴权，返回 `ok` / `frames` / `auth_required`）
- `POST /room/<32-hex>/send` & `GET /room/<32-hex>/poll?receiver=<id>&wait=<0..25>`：信令与兼容 JSON 信封长轮询
- `POST /room/<32-hex>/frame?sender=<id>` & `GET /room/<32-hex>/frame?receiver=<id>&wait=<0..25>`：二进制加密帧转发（单帧 ≤ 512 KiB，单房间内存缓冲上限 8 MiB，超限返回 `429` 背压）
