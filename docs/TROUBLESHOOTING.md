# 症状索引排错手册（Troubleshooting Playbook）

> 按**故障症状**快速定位根因，每节均提供可直接复制的诊断命令与精确修复步骤。若需把日志发给 AI 辅助排查，请先阅读文末[脱敏诊断采集规范](#7-一键采集脱敏诊断信息用于向-ai-或社区求助)。

## 快速定位索引

| 你遇到的症状 | 直达章节 | 第一条排错命令 |
| :--- | :--- | :--- |
| 浏览器打不开 `http://127.0.0.1:2095/app/` | [1. 面板无法访问](#1-面板无法访问1270012095-打不开) | `docker ps -a --filter name=s-ui` |
| 容器重启后节点、用户或面板密码全部丢失 | [2. 容器重启后配置/数据库丢失](#2-容器重启后配置或数据库丢失) | `docker inspect -f '{{json .Mounts}}' s-ui` |
| 客户端导入成功但测速超时 / Reality 握手失败 | [3. Reality 握手失败 / 节点超时](#3-reality-握手失败--节点连接超时) | `python3 scripts/build_clash_profile.py --validate-only <yaml>` |
| Clash Verge Rev 导入 YAML 报错或 `short-id` 异常 | [4. Clash YAML 解析报错 / `short-id` 陷阱](#4-clash-yaml-解析报错或-short-id-被误解析) | `python3 scripts/build_clash_profile.py --validate-only <yaml>` |
| 节点能连但延迟异常高，或国旗/地区显示不对 | [5. 高延迟 / GeoIP 国旗漂移](#5-高延迟与-geoip-国旗漂移异常) | `curl -x http://127.0.0.1:7890 -sI https://www.gstatic.com/generate_204` |
| 启动脚本报错 443 被 Nginx / Caddy 占用 | [6. 443 端口与 Nginx/Caddy 冲突](#6-443-端口与-nginx--caddy-冲突) | `sudo ss -tulnp \| grep :443` |

---

## 1. 面板无法访问（`127.0.0.1:2095` 打不开）

### 常见症状
- 浏览器提示 `ERR_CONNECTION_REFUSED`、`Empty reply from server` 或一直转圈；
- SSH 隧道报错 `channel 2: open failed: connect failed: Connection refused` 或 `bind: Address already in use`。

### 诊断命令

**第一步：在 GCP VM 上检查容器状态与回环监听**

```bash
docker ps -a --filter "name=^/s-ui$"
sudo ss -tulnp | grep 2095
curl -sI --max-time 3 http://127.0.0.1:2095/app/ | head -n 5
docker logs --tail 40 s-ui
```

**第二步：在本地电脑检查 SSH 隧道与本地端口冲突**

```bash
# 确认本地端口 2095 未被其他进程占用（Linux / macOS）
lsof -iTCP:2095 -sTCP:LISTEN -P -n

# Windows PowerShell 检查本地 2095 端口占用
netstat -ano | findstr :2095
```

### 根因与精确修复

1. **URL 路径漏了 `/app/` 或用成了 `https://`**：
   - S-UI 默认回环地址是 **`http://127.0.0.1:2095/app/`**（注意是 `http://` 而非 `https://`，且优先使用 `127.0.0.1` 避免某些系统把 `localhost` 解析为 IPv6 `[::1]`）。
2. **本地 2095 端口已被占用（例如上一个 SSH 隧道未关闭）**：
   - 关掉旧终端窗口，或改用本地其他端口映射（不影响远端容器）：
     ```bash
     ssh -N -L 12095:127.0.0.1:2095 <user>@203.0.113.10
     ```
     然后本地访问 `http://127.0.0.1:12095/app/`。
3. **容器未启动或不断重启**：
   - 查看 `docker logs --tail 40 s-ui` 定位具体报错；若是目录权限或 Compose 配置损坏，直接重新执行 [scripts/deploy_sui.sh](../scripts/deploy_sui.sh) 校验并拉起。
4. **SSH 隧道窗口已被关闭**：
   - `ssh -N -L ...` 必须保持运行状态；关闭终端窗口后端口转发立即停止。

---

## 2. 容器重启后配置或数据库丢失

### 常见症状
- 执行 `docker restart s-ui` 或宿主机重启后，登录面板密码变回默认 `admin/admin`，之前建的 Inbound / User 全部消失。

### 根因
- **`alireza7/s-ui:1.7.0` 数据库挂载路径踩坑**：该镜像的 SQLite 数据库与证书位于容器内的 **`/app/db`** 与 **`/app/cert`**。若套用了旧教程写成 `/etc/s-ui` 或 `/root/db`，数据库其实写进了容器可写层，重建容器即清零。
- **漏点右上角 `Save` 按钮**：S-UI 页面上改完配置后未点右上角 `Save`，修改根本没有落盘。

### 诊断命令（在 GCP VM 上执行）

```bash
# 1. 检查容器真实挂载路径（必须看到 /app/db 与 /app/cert）
docker inspect -f '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{"\n"}}{{end}}' s-ui

# 2. 检查宿主机 /opt/s-ui/db 下是否存在数据库文件
ls -la /opt/s-ui/db
```

### 精确修复

1. 停止旧容器并改用本仓库标准部署脚本重建（自动确保 `./db:/app/db` 与 `./cert:/app/cert`）：
   ```bash
   docker rm -f s-ui
   sudo bash scripts/deploy_sui.sh --port 443 --deploy-dir /opt/s-ui
   ```
   （Nginx 共存模式请替换为 `--port 8443`。）
2. 登录面板重新配置后，**务必点击右上角 `Save`**，随后在宿主机执行 `ls -la /opt/s-ui/db` 确认 `.db` 文件时间戳已更新。

---

## 3. Reality 握手失败 / 节点连接超时

### 常见症状
- Clash Verge Rev 测速显示 `Timeout` 或红色不可用；
- 客户端日志出现 `TLS handshake timeout`、`EOF`、`connection reset by peer`、`i/o timeout` 或 `invalid reality short id`。

### 逐层诊断命令

**第一层：测 TCP 端口是否被 GCP 防火墙拦截（本地电脑执行）**

```bash
# Linux / macOS
nc -zv -w 5 203.0.113.10 443

# Windows PowerShell（如用 8443 模式请把 443 改为 8443）
Test-NetConnection -ComputerName 203.0.113.10 -Port 443
```

**第二层：核对服务端监听、时间同步与 S-UI 日志（GCP VM 执行）**

```bash
# 1. 确认端口正在监听（443 或 8443）
sudo ss -tulnp | grep -E ':(443|8443)\b'

# 2. 检查服务器系统时钟是否漂移（Reality / TLS 对时间误差敏感，通常超过 30~60 秒会握手失败）
timedatectl status

# 3. 查看 S-UI 与内置内核最近日志
docker logs --tail 50 s-ui
```

**第三层：用内置强校验工具查客户端配置（本地电脑执行）**

```bash
python3 scripts/build_clash_profile.py --validate-only ./generated_clash.yaml
```

### 根因对照与精确修复

| 排查命中点 | 具体原因 | 修复步骤 |
| :--- | :--- | :--- |
| `nc` / `Test-NetConnection` 直接超时 | GCP VPC 防火墙未放行对应 TCP 端口，或 VM 没挂 `vless-reality` 标签 | 在 GCP Console 核对 VM 的 Network Tags 与防火墙规则是否匹配 `tcp:443`（或 `tcp:8443`） |
| 端口通但客户端报 `EOF` / `handshake failed` | 1. 改完入站后**忘了点右上角 `Save`**；2. 客户端把 `private-key` 错填成 `public-key`；3. `short-id` 或 `servername` 与服务端不一致；4. `flow` 未填 `xtls-rprx-vision` | 登录面板确认 **Save** 已点亮落盘；核对 43 位 **Public Key**、纯域名 **SNI**（如 `www.microsoft.com`）、**Short ID** 与 `xtls-rprx-vision`，然后用 [scripts/build_clash_profile.py](../scripts/build_clash_profile.py) 重新生成配置 |
| `timedatectl` 显示 `System clock synchronized: no` | 服务器或本机系统时间偏差过大 | 服务端执行 `sudo timedatectl set-ntp true`，本地开启系统自动同步时间 |
| `servername` 填了 `https://www.microsoft.com` | SNI 只能是纯域名，不能带协议头或路径 | 改为纯域名 `www.microsoft.com` 并重新执行 `--validate-only` 验证 |
| 伪装目标域名在本机网络或目标机房不可达 | 某些冷门 SNI 目标在特定机房支持不佳或不支持 TLS 1.3 / H2 | 改用稳定支持 TLS 1.3 的常见大型站点域名（如 `www.microsoft.com` / `www.apple.com`），确保服务端 Handshake Target 为 `<域名>:443` |

---

## 4. Clash YAML 解析报错或 `short-id` 被误解析

### 常见症状
- Clash Verge Rev 导入或切换配置时弹出 YAML 解析错误，或内核启动失败；
- 节点明明能通 TCP，但 Reality 永远握手失败，日志提示 `shortId` 不匹配。

### 根因
1. **YAML `short-id` 引号坑（最高频）**：
   - 未加双引号的 `short-id: 01234567` 会被 YAML 解析器当作整数/八进制，前导 `0` 丢失；
   - 未加双引号的 `short-id: 12e45678` 会被解析为科学计数法浮点数（`1.2e+45679`），直接破坏十六进制 Short ID。
2. **手动编辑引入 Tab 缩进**、缺少冒号后空格、或 `proxy-groups` / `rules` 引用了不存在的节点/策略组名称。
3. **`short-id` 为奇数位长度或含非十六进制字符**（Reality 仅允许 0–16 位偶数长度 `[0-9a-fA-F]`）。

### 诊断命令

```bash
python3 scripts/build_clash_profile.py --validate-only ./generated_clash.yaml
```

该命令会逐行输出精准中文诊断（例如明确指出“未加双引号且符合科学计数法格式”、“存在 Tab 缩进”、“策略组引用了未定义节点”等）。

### 精确修复

- **不要手改 YAML 里的 `short-id` 与缩进**，直接用 [scripts/build_clash_profile.py](../scripts/build_clash_profile.py) 重新生成（工具会自动强制用双引号序列化 `short-id`，如 `short-id: "01234567"`，并在写出前自检通过）；
- 若仅手工修正现有文件，确保所有 `short-id` 均为双引号包裹，且复跑 `--validate-only` 返回 `[OK] 校验通过`。

---

## 5. 高延迟与 GeoIP 国旗漂移异常

### 5.1 GeoIP 国旗漂移（如日本/台湾机房却显示美国）

- **为什么会发生**：GCP 持有大量全球统一广播的 IPv4 地址段，当某段 IP 从一个区域重分配到另一区域时，MaxMind GeoLite2、IPinfo、流媒体平台与客户端本地 `Country.mmdb` 的更新周期不同步，导致客户端国旗或部分网站识别地区与实际物理机房不一致。
- **如何判断是真的路由绕路还是单纯 GeoIP 漂移**：
  ```bash
  # 在本地开启代理后，实测 HTTPS 握手与总延迟
  curl -x http://127.0.0.1:7890 -o /dev/null -s -w "connect=%{time_connect}s tls=%{time_appconnect}s total=%{time_total}s http=%{http_code}\n" https://www.gstatic.com/generate_204
  ```
  如果 `total` 延迟符合近海亚太水平（例如 60–150ms），说明物理机房就在本地附近，仅仅是第三方 IP 库未更新；**无需重装 S-UI**。若特定服务强校验地区，可在 GCP 申请新静态 IP 替换或在 Clash 中使用双节点切换。

### 5.2 实际高延迟 / 晚高峰丢包排查

1. **检查策略组是否切错**：打开 Clash Verge Rev 的 **代理 / Proxies** 页面，确认 `PROXY` 选中的是 **`Fallback`**（走主节点）或 **`Auto`**，排查是否误选了跨洲备用节点。
2. **核对 GCP 网络层级与区域**：
   - `Standard Tier` 晚高峰经过普通国际出口可能出现波动；`Premium Tier` 走 Google 骨干网通常更稳，但出站单价更高（详见 [docs/COST_AND_SECURITY.md](COST_AND_SECURITY.md)）。
3. **核对本地 DNS 与 Fake-IP 缓存**：
   - 本仓库生成的配置默认启用 `dns.enhanced-mode: fake-ip` 与 `GEOIP,CN,DIRECT` 分流，确保未在 Clash Verge Rev 外部叠加冲突的系统 DNS 劫持工具；切换网络环境（如公司 Wi-Fi 切手机热点）后，可在客户端点击 **清除 Fake-IP 缓存 / 重载配置**。
4. **开启 TCP BBR（GCP VM 侧）**：
   ```bash
   sysctl net.ipv4.tcp_congestion_control
   ```
   若返回 `cubic` 而非 `bbr`，可按需启用内核 BBR 拥塞控制改善高丢包链路的吞吐与延迟。

---

## 6. 443 端口与 Nginx / Caddy 冲突

### 常见症状
- 运行 `scripts/deploy_sui.sh` 时预检报错：
  `[ERROR] Host port 443 is already occupied (...). Re-run with an alternative port such as --port 8443`
- 或 `docker compose up -d` 报错 `Bind for 0.0.0.0:443 failed: port is already allocated`。

### 诊断命令（在 GCP VM 上执行）

```bash
sudo ss -tulnp | grep -E ':443\b'
```

### 精确修复（保留现有 Nginx / Caddy，无缝切到 8443）

1. **用 8443 模式部署 S-UI**（先 `--dry-run` 预检再正式启动）：
   ```bash
   bash scripts/deploy_sui.sh --dry-run --port 8443
   sudo bash scripts/deploy_sui.sh --port 8443 --deploy-dir /opt/s-ui
   ```
   若使用 [templates/docker-compose.yml](../templates/docker-compose.yml) 手工启动，则执行：
   ```bash
   SUI_VLESS_PORT=8443 docker compose -f templates/docker-compose.yml up -d
   ```
2. **在 GCP VPC 防火墙放行 TCP 8443**：
   ```bash
   gcloud compute firewall-rules create allow-vless-reality-8443 \
     --direction=INGRESS \
     --priority=1000 \
     --network=default \
     --action=ALLOW \
     --rules=tcp:8443 \
     --source-ranges=0.0.0.0/0 \
     --target-tags=vless-reality
   ```
3. **同步修改 S-UI 入站端口与客户端配置**：
   - 登录 `http://127.0.0.1:2095/app/`，把 VLESS + Reality Inbound 的监听端口改为 **`8443`**，并**点击右上角 `Save`**；
   - 本地运行 [scripts/build_clash_profile.py](../scripts/build_clash_profile.py) 时传入 `--port 8443` 重新生成并导入客户端即可。

---

## 7. 一键采集脱敏诊断信息（用于向 AI 或社区求助）

> [!CAUTION]
> 向任何 AI 助手、GitHub Issue 或群聊发送诊断日志前，**严禁泄露真实公网 IP、UUID、Reality Private/Public Key、Short ID 或面板账号密码**！

在 GCP VM 上可运行以下只读命令采集安全摘要（不含数据库密码与私钥）：

```bash
echo "=== Container ==="
docker ps -a --filter "name=^/s-ui$" --format "{{.Names}} | {{.Image}} | {{.Status}} | {{.Ports}}"
echo "=== Mounts ==="
docker inspect -f '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{"\n"}}{{end}}' s-ui
echo "=== Listeners ==="
sudo ss -tulnp | grep -E ':(443|8443|2095)\b' || true
echo "=== Clock ==="
timedatectl status | grep -E 'Local time|Universal time|synchronized'
echo "=== Recent Logs (inspect & mask IPs before sharing) ==="
docker logs --tail 25 s-ui
```

将上述输出人工替换掉任何真实 IP 后，填入 [README.md 末尾的小白自助 AI 排错提示词卡片](../README.md#小白自助-ai-排错提示词卡片) 即可快速定位问题。
