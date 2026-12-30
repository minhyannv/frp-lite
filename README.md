# frp-lite

极简内网穿透工具，纯 Go 标准库实现，零第三方依赖。

## 特性

- **frp 风格配置**：映射由 client 声明（`tcp` / `udp` / `http` / `https`），server 只管 `tunnel_addr`、`http_addr`、`https_addr` 与 client 的 token/策略。
- **TCP 端口映射**：公网 TCP 端口转发到内网 `host:port`（SSH、RDP、MySQL、Redis 等）。
- **UDP 端口映射**：公网 UDP 端口转发到内网 UDP 服务；按公网源地址维护会话，数据报以 2 字节长度前缀封装在 TCP 隧道上。
- **HTTP 反向代理**：按请求 `Host` 路由到内网 HTTP(S) 服务，支持 keep-alive、流式响应与 WebSocket 升级。
- **HTTPS SNI 透传（frp 风格）**：server 解析 TLS ClientHello 的 SNI，按域名将原始 TLS 连接透传到内网 HTTPS 服务；server 不持有证书、不终止 TLS。
- **多 client**：多个内网机器各跑一个 client，用不同 token 接入同一个 server，连接池与路由互相隔离。
- **策略校验**：server 可按 client 限制 `allow_tcp_ports`、`allow_udp_ports`（支持单端口与端口段）以及 `allow_hosts`（支持精确域名与 `*.example.com` 泛域名），并全局检查端口/域名冲突。
- **反向连接池**：client 主动出站建立数据隧道连接，server 按需消费；控制连接通过心跳保活，断线自动回收路由。
- **配置仅启动时加载**：不做文件监听，也不做热加载；修改配置后重启对应进程生效。

## 架构

```
公网用户 ──TCP/UDP/HTTP/HTTPS──> server（公网 IP）
                                  ├─ tunnel_addr：client 主动连入（控制连接 + 数据连接池）
                                  ├─ tcp/udp listen：按 client 注册动态创建
                                  ├─ http_addr：按 Host 反向代理
                                  └─ https_addr：按 TLS SNI 透传（不终止 TLS）
                                           │
                                    反向隧道（明文 TCP，token 鉴权）
                                           │
内网机器 ──> client ──> 本地服务 127.0.0.1:22 / 127.0.0.1:53 / 127.0.0.1:3000 / 127.0.0.1:8443 等
```

client 先建立一条控制连接向 server 注册路由，再建立 `pool_size` 条空闲数据连接放入 server 连接池。公网请求到来时 server 取一条空闲连接，发送 `CONNECT tcp <target>` 或 `CONNECT udp <target>`；client 拨号 target 后转发数据并立即补建新的空闲连接。

## 目录结构

```
frp-lite/
├── cmd/server/        # 公网 server 入口
├── cmd/client/        # 内网 client 入口
├── internal/config/   # 配置解析与校验、策略校验
├── internal/proto/    # 行协议与 UDP 数据报帧
├── internal/tunnel/   # 连接池、TCP/UDP/HTTP/HTTPS 代理、Server/Client
├── certs/             # 可选：按证书场景在 server 侧生成 tls_ca_file（不要提交私钥）
├── server.example.json
├── client.example.json
└── docs/superpowers/  # 设计文档与实现计划
```

## 快速开始

### 1. 启动 server（公网机器）

```bash
go run ./cmd/server -config server.example.json
```

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-config` | `server.json` | server 配置文件路径 |

### 2. 启动 client（内网机器）

修改 `client.example.json` 中的 `server` 为公网 server 的 `tunnel_addr` 地址，`token` 与 server 配置中某个 client 一致，并按需修改映射路由：

```bash
go run ./cmd/client -config client.example.json
```

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-config` | `client.json` | client 配置文件路径 |

### 3. 访问

```bash
# TCP：访问公网 10022 即转到内网 127.0.0.1:22
ssh -p 10022 user@<server>

# UDP：访问公网 10053 即转到内网 127.0.0.1:53
dig @<server> -p 10053 example.com

# HTTP：用 Host 命中路由（普通 HTTP 后端 / 自定义 CA 的 HTTPS 后端）
curl -H "Host: app.example.com" http://<server>:8080/
curl -H "Host: secure.svc.example.com" http://<server>:8080/

# HTTPS：SNI 透传，用 --resolve 直连 server 的 https_addr，证书由内网 HTTPS 服务提供
curl --cacert certs/tls.example.com.crt \
  --resolve tls.example.com:8443:<server> https://tls.example.com:8443/
```

## 证书场景（demo）

证书配置分三类，示例配置与下面的命令对应：

### 1. `https` 路由：SNI 透传（证书在内网 target 上）

server/client 都不配置证书。证书部署在内网 HTTPS 服务（示例为 nginx）上，且 SAN 必须包含 `https[].host`：

```bash
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout certs/tls.example.com.key \
  -out certs/tls.example.com.crt \
  -days 365 -subj "/CN=tls.example.com" \
  -addext "subjectAltName=DNS:tls.example.com"
```

内网 nginx 示例（监听 `127.0.0.1:8443`，对应 `client.example.json` 的 `https` target）：

```nginx
server {
    listen 127.0.0.1:8443 ssl;
    server_name tls.example.com;
    ssl_certificate     /path/to/certs/tls.example.com.crt;
    ssl_certificate_key /path/to/certs/tls.example.com.key;
    location / { proxy_pass http://127.0.0.1:3000; }
}
```

公网客户端信任该证书后访问：

```bash
curl --cacert certs/tls.example.com.crt \
  --resolve tls.example.com:8443:<server> https://tls.example.com:8443/
```

### 2. `http` 路由指向 `https://` 后端：自定义 CA + `tls_server_name`

HTTP 反向代理由 server 发起对后端的 TLS 握手，所以 `tls_ca_file` 是 **server 进程所在机器上的文件路径**（示例 `certs/secure.svc.example.com.crt`）。

```bash
# 在 server 机器上生成自签证书；证书同时作为后端证书与受信任根证书
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout certs/secure.svc.example.com.key \
  -out certs/secure.svc.example.com.crt \
  -days 365 -subj "/CN=secure.svc.example.com" \
  -addext "subjectAltName=DNS:secure.svc.example.com"

# 在内网机器上启动使用该证书的 HTTPS 服务（示例端口 127.0.0.1:3443）
openssl s_server -accept 127.0.0.1:3443 \
  -cert certs/secure.svc.example.com.crt \
  -key certs/secure.svc.example.com.key -www
```

client 配置（与 `client.example.json` 一致）：

```json
{
  "host": "secure.svc.example.com",
  "target": "https://127.0.0.1:3443",
  "tls_ca_file": "certs/secure.svc.example.com.crt",
  "tls_server_name": "secure.svc.example.com"
}
```

- `tls_server_name`：target 写的是 `127.0.0.1:3443`，但证书签发给 `secure.svc.example.com`，需用该字段指定校验用的主机名。
- 如果后端证书由公网/公司 CA 签发且系统根证书已信任，可省略 `tls_ca_file` 与 `tls_server_name`。
- 访问：`curl -H "Host: secure.svc.example.com" http://<server>:8080/`

### 3. `http` 路由指向 `https://` 后端：跳过校验（仅测试）

示例中的 `selfsigned.svc.example.com` 指向 `https://127.0.0.1:3444` 并设置 `"tls_insecure_skip_verify": true`，适合内网自签且不便部署 CA 的演示；生产环境应使用 `tls_ca_file` 或受信任证书。

> 说明：`https_addr` 只做 SNI 透传，server 没有证书配置项；如需让 `http` 路由本身通过 HTTPS 暴露，需要额外的 server 侧 TLS 终止能力，当前不支持。

## server 配置

```json
{
  "tunnel_addr": ":7000",
  "http_addr": ":8080",
  "https_addr": ":8443",
  "max_connections": 1024,
  "clients": [
    {
      "id": "home",
      "token": "change-me-to-a-long-random-token",
      "allow_tcp_ports": ["10022", "20000-20010"],
      "allow_udp_ports": ["10053", "30000-30010"],
      "allow_hosts": ["app.example.com", "tls.example.com", "*.svc.example.com"]
    }
  ]
}
```

| 字段 | 说明 |
| --- | --- |
| `tunnel_addr` | 隧道监听地址（client 主动连入，控制连接与数据连接共用），必填 |
| `http_addr` | 可选，HTTP 反向代理监听地址；有 client 注册 HTTP 路由时须配置，否则注册被拒绝 |
| `https_addr` | 可选，HTTPS SNI 透传监听地址；有 client 注册 HTTPS 路由时须配置，否则注册被拒绝 |
| `max_connections` | 可选，同时服务的公网连接/请求数上限（TCP/UDP 会话/HTTP 请求/HTTPS 连接），默认 `1024`，超出直接拒绝，防止慢速客户端耗尽隧道资源 |
| `clients[].id` | client 标识，非空且唯一；仅用于 server 端会话/连接池/日志归属，不参与鉴权，不会把 token 打进日志 |
| `clients[].token` | 鉴权 token，非空且唯一，不能含空白，长度至少 16 字符；只用于鉴权，不会出现在日志中 |
| `clients[].allow_tcp_ports` | 可选，允许的 TCP 公网监听端口列表；元素可为整数 `10022`、字符串 `"10022"` 或端口段 `"20000-20010"`（闭区间）；为空表示不限制 |
| `clients[].allow_udp_ports` | 可选，允许的 UDP 公网监听端口列表；语法同上；为空表示不限制 |
| `clients[].allow_hosts` | 可选，允许注册的 HTTP/HTTPS 域名列表（忽略大小写）；支持精确域名和 `*.example.com` 泛域名；为空表示不限制 |

## client 配置

```json
{
  "server": "1.2.3.4:7000",
  "token": "change-me-to-a-long-random-token",
  "pool_size": 8,
  "tcp": [
    { "listen": ":10022", "target": "127.0.0.1:22" }
  ],
  "udp": [
    { "listen": ":10053", "target": "127.0.0.1:53" }
  ],
  "http": [
    { "host": "app.example.com", "target": "http://127.0.0.1:3000" },
    {
      "host": "secure.svc.example.com",
      "target": "https://127.0.0.1:3443",
      "tls_ca_file": "certs/secure.svc.example.com.crt",
      "tls_server_name": "secure.svc.example.com"
    },
    {
      "host": "selfsigned.svc.example.com",
      "target": "https://127.0.0.1:3444",
      "tls_insecure_skip_verify": true
    }
  ],
  "https": [
    { "host": "tls.example.com", "target": "127.0.0.1:8443" }
  ]
}
```

| 字段 | 说明 |
| --- | --- |
| `server` | server 的 `tunnel_addr` 地址，必填 |
| `token` | 鉴权 token，必填 |
| `pool_size` | 空闲数据连接池大小，默认 `8`，不能为负 |
| `tcp[].listen` | 公网 TCP 监听地址，如 `:10022` 或 `127.0.0.1:10022` |
| `tcp[].target` | 内网 TCP 目标 `host:port` |
| `udp[].listen` | 公网 UDP 监听地址 |
| `udp[].target` | 内网 UDP 目标 `host:port` |
| `http[].host` | 匹配域名（不含端口/路径），忽略大小写 |
| `http[].target` | 内网目标：裸 `host:port`（默认 http）、`http://host:port` 或 `https://host:port`，禁止路径/查询串/用户信息 |
| `http[].tls_insecure_skip_verify` | 可选，`https://` 后端是否跳过证书校验，默认 `false`；仅建议测试使用 |
| `http[].tls_ca_file` | 可选，仅 `https://` 后端可用；自定义 CA 的 PEM 文件路径，由 **server 进程**读取（server 机器上的路径或绝对路径） |
| `http[].tls_server_name` | 可选，仅 `https://` 后端可用；证书校验使用的主机名（target 为 IP 或与证书 SAN 不一致时使用），忽略大小写 |
| `https[].host` | TLS SNI 匹配域名，忽略大小写；路由 host 不支持通配符，需写具体域名 |
| `https[].target` | 内网 HTTPS 服务地址 `host:port`；按原始 TLS 透传，证书在该内网服务上 |

校验规则：

- 同一个 client 内：TCP/UDP 的 `listen` 分别不能重复；HTTP 的 `host` 不能重复；HTTPS 的 `host` 不能重复；HTTP 与 HTTPS 使用不同监听，同一域名可以各注册一次。
- 不同 client 之间：TCP `listen` 全局唯一、UDP `listen` 全局唯一、HTTP `host` 全局唯一、HTTPS `host` 全局唯一；冲突时后注册的 client 会收到 `ERR`。
- server 的 `allow_*` 策略在注册时校验：TCP/UDP 校验监听端口是否落在允许端口/端口段内；HTTP/HTTPS 校验规范化域名的精确匹配或泛域名匹配。
- server 用 `clients[].id` 标识 client（要求非空且唯一）：日志中的 `client=<id>`、会话/连接池/路由归属都使用它，token 只用于鉴权且不会出现在日志中。client 配置不需要 `id`，只需 `server` 和相同的 `token`。
- server 端 token 长度至少 16 字符（`MinTokenLength`）；同一来源连续认证失败 5 次封禁 5 分钟。
- 端口段 `"20000-20010"` 为闭区间（包含 20000 与 20010）；泛域名 `*.svc.example.com` 匹配任意层级的子域名（如 `a.svc.example.com`、`a.b.svc.example.com`），**不匹配**裸域 `svc.example.com`，也不匹配 `evilsvc.example.com`。
- 路由（`http[].host` / `https[].host`）必须是具体域名，不支持通配符；通配符只用于 `allow_hosts` 策略。
- `tls_ca_file` 与 `tls_server_name` 只能用于 `https://` 的 HTTP target；`tls_ca_file` 在 client 注册该路由时由 server 读取，文件不存在或不是有效 PEM 会返回 `ERR`。

## 运行机制与协议

所有 client-server 通信都通过 `tunnel_addr` 的 TCP 连接，使用明文行协议（控制行以 `\n` 结尾）：

### 控制连接（注册路由 + 保活）

1. client 发送 `CONTROL <token>\n`，server 校验通过回复 `OK\n`（失败为 `ERR unauthorized\n`）。
2. client 发送 `REGISTER <路由 JSON>\n`，server 校验 token、路由语法、策略与全局冲突，动态创建 TCP/UDP 监听、HTTP/HTTPS 路由，然后回复 `OK\n` 或 `ERR <reason>\n`。
3. 注册成功后，client 每 20 秒发送 `PING\n`，server 回复 `OK\n`；server 读超时 90 秒。
4. 控制连接关闭（client 退出、断线或新会话替换旧会话）时，server 自动关闭该 client 的 TCP/UDP 监听、移除 HTTP/HTTPS 路由并清空/回收连接池。

### 数据连接（连接池 + 转发）

1. 每条数据连接由 client 发送 `TOKEN <token>\n`，server 校验通过回复 `OK\n` 并放入该 client 的空闲池。
2. TCP / HTTP 转发时，server 从池中取一条连接并发送 `CONNECT tcp <target>\n`，之后原始字节双向透传。写入 `CONNECT` 失败（如对端已断的死连接）会自动换池内下一条重试，最多 3 次。
3. UDP 转发时，server 发送 `CONNECT udp <target>\n`，之后双向使用 2 字节大端长度前缀的数据报帧（单帧最大 65535 字节）；每个公网源 `IP:port` 对应一个 UDP 会话，空闲 60 秒回收，发送队列满时丢弃新数据报。
4. 每条数据连接只消费一次，client worker 会立即补建新连接。

## 配置更新

当前不支持配置监听或热加载：

- 修改 `server.json`、`client.json` 后需要重启对应进程。
- client 重启后会重新注册路由；server 侧旧会话的路由自动回收，再按新配置创建。

## 测试与验证

```bash
go vet ./...
go test ./...
go build ./...
```

测试覆盖配置/策略校验（含端口段与泛域名、token 长度、`max_connections`）、行协议与数据报帧、连接池、TCP/UDP/HTTP 转发（含大流量传输）、HTTPS SNI 透传、HTTP HTTPS 后端（跳过校验/自定义 CA + `tls_server_name`）、多 client 隔离、连接补充、注册冲突与策略拒绝、控制连接断开回收路由、断线重连、注册失败保持旧路由、UDP 暂时性错误恢复、死连接自动跳过、认证失败限速、并发上限、关闭与取消等。

## 安全警告与已知限制

- **明文隧道**：server-client 之间的 token 与隧道数据不加密，仅适合可信网络或演示；公网部署请叠加 VPN 等保护。HTTPS SNI 透传时隧道承载的是端到端加密的 TLS 字节，但 token 仍为明文。
- **暴力破解防护**：服务端强制 token 长度至少 16 字符；同一来源连续认证失败 5 次将被封禁 5 分钟（期间直接拒绝连接），封禁按来源 IP 计。
- **资源上限**：公网侧连接/请求数受 `max_connections` 限制（默认 1024），超出直接拒绝；UDP 会话计入同一上限。未限制单连接带宽。
- **HTTPS SNI 透传**：server 不终止 TLS，无法对 HTTPS 做按路径路由或证书管理；证书部署在内网 HTTPS target 上，SAN 必须匹配 SNI 域名。HTTP 反向代理到 `https://` 后端时默认校验证书，可使用 `tls_ca_file`/`tls_server_name` 适配内网 CA，自签演示可设置 `tls_insecure_skip_verify: true`（不安全，仅测试）。
- **UDP 语义**：UDP 数据报封装在 TCP 隧道上传输，不保证公网端到端丢包/乱序语义与原生 UDP 完全一致；会话 60 秒空闲回收；单个数据报超过 65535 字节不支持。
- **数据连接无应用层心跳**：控制连接有心跳；空闲数据连接依赖 TCP keepalive，若被中间 NAT 断开，取出的死连接在写 `CONNECT` 失败时会自动换下一条重试；若死连接写入仍"成功"（如半开连接），首个请求可能失败，后续请求由补建连接恢复。
- **无热加载/管理接口**：不支持动态端口、管理面板、流量统计；变更配置需重启，重启会断开现有连接。
- **单控制会话**：同一 client `id` 对应的 client 新注册会替换并关闭旧控制会话及其路由；替换过程中旧路由在新路由全部创建成功前不会被销毁，注册失败时旧路由保持可用。
- **HTTP/1.1**：HTTP 反向代理为 HTTP/1.1（含 WebSocket 升级）；未启用 HTTP/2。
