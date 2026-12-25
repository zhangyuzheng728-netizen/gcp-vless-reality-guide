# GCP VLESS + Reality 零坑部署实战指南

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Docker Compose v2](https://img.shields.io/badge/Docker-Compose%20v2-2496ED?logo=docker&logoColor=white)](templates/docker-compose.yml)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B%20stdlib%20only-3776AB?logo=python&logoColor=white)](scripts/build_clash_profile.py)
[![Protocol: VLESS+Reality](https://img.shields.io/badge/Protocol-VLESS%20%2B%20Reality%20%2B%20XTLS--Vision-10B981)](#架构总览)

> 一套面向新手与自托管玩家的 **Google Cloud Platform (GCP) + S-UI (`alireza7/s-ui:1.7.0`) + VLESS-Reality-Vision** 生产级零坑实战方案：面板绝不公网裸奔、自带端口冲突预检、纯 Python 标准库生成并强校验 Clash Verge Rev / Shadowrocket / v2rayNG 配置，并附带完整的防反薅计费红线与排错手册。

**快速导航**：[30 秒核心亮点](#30-秒核心亮点) · [架构总览](#架构总览) · [Step 0 费用真相与防反薅红线](#step-0-费用真相与防反薅红线) · [4 步零坑部署](#4-步零坑部署) · [策略组选择指南](#proxy--fallback--auto-策略组选择指南) · [进阶实战](#进阶实战亲友限流与双节点高可用) · [高频踩坑速查表](#高频踩坑速查表) · [AI 自助排错卡片](#小白自助-ai-排错提示词卡片)

**深度专题文档**：
- [费用边界与安全加固深潜指南 (`docs/COST_AND_SECURITY.md`)](docs/COST_AND_SECURITY.md)
- [症状索引排错手册 (`docs/TROUBLESHOOTING.md`)](docs/TROUBLESHOOTING.md)

---

## 30 秒核心亮点

- **零面板公网暴露**：S-UI 管理面板强制仅绑定 `127.0.0.1:2095:2095`，彻底杜绝公网爆破与 0-day 扫描，全程通过 SSH 本地端口转发访问。
- **开箱即防持久化与端口坑**：[scripts/deploy_sui.sh](scripts/deploy_sui.sh) 锁定 `alireza7/s-ui:1.7.0`，强制挂载 `./db:/app/db` 与 `./cert:/app/cert`，部署前自动探测宿主机端口冲突，一键支持默认 **443** 与 Nginx/Caddy 共存 **8443**。
- **纯 Python 3.12 零依赖配置生成与强校验**：[scripts/build_clash_profile.py](scripts/build_clash_profile.py) 无需 `pip install`，一键生成单节点/双节点 Clash Verge Rev (Mihomo) YAML 与手机端 `vless://` 链接，强制双引号包裹 `short-id` 避开 YAML 科学计数法/前导零坑，且内置安全护栏防止覆盖宿主机客户端运行目录。
- **内置安全自检与零泄露红线**：所有脚本、模板与文档均经 [tests/test_secret_leak_scan.py](tests/test_secret_leak_scan.py) 扫描验证，仓库内零真实公网 IP、零真实 UUID、零真实 X25519 密钥、零本机隐私路径。

---

## 架构总览

```mermaid
flowchart LR
    subgraph Local["本地设备 (Windows / macOS / iOS / Android)"]
        Client["代理客户端 (Clash Verge Rev / Shadowrocket / v2rayNG)"]
        AdminBrowser["管理员浏览器 (http://127.0.0.1:2095/app/)"]
    end

    subgraph GCP["GCP VM (Ubuntu / Debian)"]
        FW["GCP VPC 防火墙 (仅放行 TCP 443 或 8443, 严禁放行 2095)"]
        SSHD["OpenSSH Daemon (Port 22 密钥登录)"]
        subgraph Docker["Docker Container: s-ui (alireza7/s-ui:1.7.0)"]
            Reality["VLESS + Reality + XTLS-Vision 入站 (443 或 8443)"]
            Panel["S-UI 管理面板 (仅监听 127.0.0.1:2095)"]
        end
        Storage["宿主机持久化目录 (./db -> /app/db, ./cert -> /app/cert)"]
    end

    Internet["目标网站 / Internet"]

    Client -->|"VLESS + Reality TLS 1.3 (TCP 443 / 8443)"| FW
    FW --> Reality
    Reality --> Internet
    AdminBrowser -->|"SSH 本地转发: ssh -N -L 2095:127.0.0.1:2095"| SSHD
    SSHD -->|"仅回环转发 127.0.0.1:2095"| Panel
    Docker --- Storage
```

---

## Step 0 费用真相与防反薅红线

> [!CAUTION]
> **开机器之前先读完这一节！** GCP 真正的“账单刺客”几乎从来不是虚拟机本身，而是 **公网出站流量（Network Egress）** 以及对 **抵扣金 vs 永久免费层** 边界的误判。

### 1. 划清两条计费口径：Cloud 抵扣金 ≠ GCP Always Free

| 维度 | Google AI Pro / Developer Program Cloud Credits（抵扣金） | GCP Always Free（永久免费层） |
| :--- | :--- | :--- |
| **本质** | 订阅或开发者计划附带的定向/周期性账单抵扣额度 | GCP 官方对特定低配资源提供的长期月度免费配额 |
| **区域限制** | 通常可用于多区域，但受具体活动条款、有效期与结算账号绑定限制 | 严格限定美国特定区域（如 `us-west1` / `us-central1` / `us-east1` 的 `e2-micro`） |
| **公网出站流量** | 按实际出站地区与网络层级消耗抵扣金，用完后直接计入信用卡 | 北美出站仅包含极低免费额度（如 1 GB/月 Standard Tier），**明确不含中国大陆与澳大利亚方向** |
| **超额后果** | 抵扣金耗尽或过期后，实例不会自动停机，直接按量向绑定信用卡扣费 | 选错区域、机型、磁盘类型或出站流向非免费目的地，首字节即产生费用 |

> [!WARNING]
> **高价出站流量红线**：在 GCP 计费体系中，**亚太/非北美机房** 以及 **流向中国大陆（China）、澳大利亚（Australia）** 的公网出站流量单价远高于北美普通出站（尤其是默认勾选的 **Premium Tier** 高级网络层级）。若用于大流量看 4K 视频、BT 下载，或把节点无限制分享给多人，可能几天内就刷穿抵扣金并产生高额账单。

### 2. 动手前必须落地的两道防线

1. **账单级早预警（GCP Budget Alert）**：打开 GCP Console → **Billing（结算）** → **Budgets & alerts（预算和提醒）**，为当前项目创建预算（例如按月度抵扣金或心理上限设值），勾选 **50% / 80% / 100%** 邮件告警。
   - 特别提醒：**GCP Budget Alert 默认只发邮件，不会自动关机！** 收到 80% 告警必须人工核查流量。
2. **账号级硬限流（S-UI Per-User Traffic Cap）**：在 S-UI 面板创建每个用户（尤其是亲友账号）时，务必在用户配置中填好 **总流量上限（Total Traffic, GB）** 与 **到期日期**，达到上限后内核会自动拒绝连接，从源头防止流量失控。

详细计费拆解、Standard vs Premium 网络层级对比与 SSH 加固策略，请阅读 [费用边界与安全加固深潜指南 (`docs/COST_AND_SECURITY.md`)](docs/COST_AND_SECURITY.md)。

---

## 4 步零坑部署

> [!NOTE]
> 以下所有示例命令均使用 RFC 5737 文档保留 IP（`203.0.113.10` / `198.51.100.20`）与占位凭据。实操时请替换为你自己的 GCP 外部 IP、SSH 用户名与 S-UI 生成的真实参数。

### Step 1：创建 GCP VM 并配置最小权限防火墙

1. 在 GCP Console 创建 Compute Engine 实例：
   - **系统镜像**：Ubuntu 24.04 LTS 或 Debian 12（建议勾选最小规格磁盘，如 10–30 GB 标准持久磁盘）。
   - **网络标签（Network tags）**：添加 `vless-reality`，确保防火墙规则精准生效。
   - **网络服务层级（Network Service Tier）**：自用控成本建议优先评估 `Standard Tier`，追求更优骨干网延迟再评估 `Premium Tier` 并严格控制流量上限。
2. 在 GCP VPC 防火墙中**仅放行所需入站 TCP 端口**（默认 `443`，若机子上已有 Nginx/Caddy 则放行 `8443`；**严禁放行 `2095`**）：

```bash
# 默认 443 模式：仅对带有 vless-reality 标签的 VM 放行 TCP 443
gcloud compute firewall-rules create allow-vless-reality-443 \
  --direction=INGRESS \
  --priority=1000 \
  --network=default \
  --action=ALLOW \
  --rules=tcp:443 \
  --source-ranges=0.0.0.0/0 \
  --target-tags=vless-reality

# 如果 443 已被 Nginx/Caddy 占用，改用 8443 模式放行 TCP 8443：
# gcloud compute firewall-rules create allow-vless-reality-8443 \
#   --direction=INGRESS --priority=1000 --network=default --action=ALLOW \
#   --rules=tcp:8443 --source-ranges=0.0.0.0/0 --target-tags=vless-reality
```

3. 登录 VM 并确认已安装 Docker Engine 与 Docker Compose v2（如未安装，可参考 Docker 官方文档安装 `docker-ce` 与 `docker-compose-plugin`）。

**单行验证命令与预期输出**：

```bash
gcloud compute firewall-rules list --filter="name~'allow-vless-reality'" --format="table(name,allowed,targetTags)"
```

预期输出示例：
```text
NAME                     ALLOWED   TARGET_TAGS
allow-vless-reality-443  tcp:443   ['vless-reality']
```

---

### Step 2：通过 `scripts/deploy_sui.sh` 一键部署 S-UI Docker

登录 GCP VM 后，拉取本仓库（或上传 [scripts/deploy_sui.sh](scripts/deploy_sui.sh)），先执行 `--dry-run` 做端口冲突预检，再正式部署：

```bash
# 1) 预检（不写文件、不启容器，仅校验参数与 443/2095 端口是否被占用）
bash scripts/deploy_sui.sh --dry-run

# 2) 默认 443 模式正式部署（写入 /opt/s-ui/docker-compose.yml 并拉起容器与健康检查）
sudo bash scripts/deploy_sui.sh --port 443 --deploy-dir /opt/s-ui
```

> [!TIP]
> **宿主机已有 Nginx / Caddy 占用 443 怎么办？**
> 无需卸载现有 Web 服务！直接切换到 8443 共存模式，脚本会自动放过 443 并检查 8443：
> ```bash
> sudo bash scripts/deploy_sui.sh --port 8443 --deploy-dir /opt/s-ui
> ```
> 若偏好手工维护 Compose 文件，也可直接复制 [templates/docker-compose.yml](templates/docker-compose.yml) 到 `/opt/s-ui/`，通过 `SUI_VLESS_PORT=8443 docker compose up -d` 启动。

脚本自动为你加固了三件事：
- 镜像锁定 `alireza7/s-ui:1.7.0`；
- 面板严格绑定 `"127.0.0.1:2095:2095"`，绝不暴露到 `0.0.0.0`；
- 持久化挂载 `"./db:/app/db"` 与 `"./cert:/app/cert"`，并等待本地回环健康检查通过。

**单行验证命令与预期输出**：

```bash
docker ps --filter "name=^/s-ui$" --format "{{.Names}} | {{.Status}} | {{.Ports}}"
```

预期输出示例（注意 `2095` 前必须是 `127.0.0.1:`）：
```text
s-ui | Up 25 seconds (healthy) | 127.0.0.1:2095->2095/tcp, 0.0.0.0:443->443/tcp
```

---

### Step 3：通过 SSH 隧道登录 `127.0.0.1:2095` 并配置 Reality 入站

1. 在**你自己的本地电脑终端**执行 SSH 本地端口转发（保持该窗口打开）：

```bash
ssh -N -L 2095:127.0.0.1:2095 <user>@203.0.113.10
```

2. 在本地浏览器打开 `http://127.0.0.1:2095/app/`（初始默认账号密码通常为 `admin` / `admin`，**登录后第一步立刻在 Panel Settings / Admins 中修改强密码**）。
3. 在 S-UI 面板中创建 **TLS / Reality 模板** 与 **VLESS 入站**：
   - **TLS 配置（Reality）**：
     - 启用 `Reality`，点击生成 **X25519 密钥对**，记下 **Public Key**（43 位 Base64URL 字符串，切勿把 Private Key 发给客户端）；
     - **Server Names (SNI)**：填写纯域名，例如 `www.microsoft.com`（**不要加 `https://` 或斜杠**）；
     - **Handshake Target**：`www.microsoft.com:443`；
     - **Short IDs**：填写 0–16 位偶数长度十六进制字符串，例如 `01234567`（客户端 YAML 中必须加双引号）。
   - **Inbound（入站）**：
     - 协议：`VLESS`，监听端口：`443`（或共存模式 `8443`），关联上述 Reality TLS 模板。
   - **Client / User（用户）**：
     - 创建个人专用用户，Flow 选择 **`xtls-rprx-vision`**，记下自动生成的 **UUID**，顺手设置月度流量上限（如 `50 GB`）。
4. **关键一步**：点击页面**右上角的 `Save` 按钮**保存并重载 sing-box 内核！

> [!IMPORTANT]
> S-UI 面板的修改默认只停留在草稿状态。每次新增/修改入站、TLS 或用户后，**必须点击右上角 `Save`**，否则重启容器或客户端连接时配置不会生效！

**单行验证命令与预期输出**（在本地已建好 SSH 隧道的前提下执行，验证面板回环与入站端口已就绪）：

```bash
ssh <user>@203.0.113.10 "sudo ss -tulnp | grep -E ':(443|8443|2095)\b'"
```

预期输出示例（同时看到 `127.0.0.1:2095` 与 `443` 或 `8443` 处于 `LISTEN` 状态）：
```text
tcp   LISTEN 0  4096  127.0.0.1:2095  0.0.0.0:*  users:(("docker-proxy",pid=1234,fd=4))
tcp   LISTEN 0  4096  0.0.0.0:443     0.0.0.0:*  users:(("docker-proxy",pid=1256,fd=4))
```

---

### Step 4：用 `scripts/build_clash_profile.py` 生成并导入客户端配置

在本地电脑（要求 Python 3.12+，无需安装任何第三方包）运行 [scripts/build_clash_profile.py](scripts/build_clash_profile.py)，一次性生成经过严格校验的 **Clash Verge Rev (Mihomo) YAML** 以及 **Shadowrocket / v2rayNG 手机端 `vless://` 链接**：

```bash
python3 scripts/build_clash_profile.py \
  --name "GCP-Primary-Reality" \
  --server 203.0.113.10 \
  --port 443 \
  --uuid 00000000-0000-4000-8000-000000000001 \
  --public-key REPLACE_WITH_YOUR_REALITY_PUBLIC_KEY_43CHAR \
  --short-id 01234567 \
  --servername www.microsoft.com \
  --out ./generated_clash.yaml \
  --vless-out ./vless.secret.txt
```

> [!TIP]
> `generated_*.yaml` 与 `*.secret.*` 均已写入 `.gitignore`，防止误提交真实节点信息。脚本还内置**安全护栏**：拒绝直接覆盖宿主机的 Clash Verge Rev / Mihomo 运行目录，确保你先在工作目录通过校验，再在客户端界面安全导入。

**客户端导入方式**：
- **Clash Verge Rev（Windows / macOS / Linux）**：打开左侧 `订阅 / Profiles` → 选择**导入本地文件** → 选中 `./generated_clash.yaml` → 激活配置并开启系统代理（或 TUN 模式）。可参考完整样例 [templates/clash-single.example.yaml](templates/clash-single.example.yaml)。
- **Shadowrocket（iOS） / v2rayNG（Android）**：复制 `./vless.secret.txt` 中的 `vless://...` 链接（或在命令中加 `--print-vless` 终端打印），在 App 中通过剪贴板导入即可。

**单行验证命令与预期输出**：

```bash
python3 scripts/build_clash_profile.py --validate-only templates/clash-single.example.yaml
```

预期输出：
```text
[OK] 校验通过: templates/clash-single.example.yaml (节点数: 1, 策略组数: 3)
```

导入 Clash Verge Rev 并开启代理后，可在本地终端验证连通性：

```bash
curl -x http://127.0.0.1:7890 -sI https://www.gstatic.com/generate_204 | head -n 1
```

预期输出：`HTTP/1.1 204 No Content`

---

## PROXY / Fallback / Auto 策略组选择指南

[scripts/build_clash_profile.py](scripts/build_clash_profile.py) 生成的配置内置了标准三层策略组（`PROXY` → `Fallback` / `Auto` / 手动节点 / `DIRECT`），日常建议按场景选择：

| 策略组 / 选项 | Mihomo 类型 | 检测参数 | 行为机制 | 推荐适用场景 |
| :--- | :--- | :--- | :--- | :--- |
| **`PROXY` → `Fallback`**（默认推荐） | `fallback` | `interval: 120s`, `timeout: 5000ms` | 优先固定走列表中第一个可用节点（主节点）；主节点连续失败时自动切到备用节点，恢复后自动切回 | **日常主力、AI 工具登录（ChatGPT / Claude / Gemini）、银行/开发账号**：出口 IP 稳定，避免频繁跳 IP 触发风控 |
| **`PROXY` → `Auto`** | `url-test` | `interval: 300s`, `tolerance: 50ms` | 定时测速并自动切换到延迟最低的节点（容差 50ms 内不抖动） | **双节点跨区域测速浏览**：不关心出口 IP 变化，只想自动挑当下最快线路 |
| **`PROXY` → 具体节点名** | 手动锁定 | 无自动切换 | 强制锁定某个单节点 | 临时测试单台机器连通性、固定流媒体/特定地区出口 |
| **`PROXY` → `DIRECT`** | 内置直连 | 无 | 全部流量直连，不经代理节点 | 排查本地网络问题或临时绕过代理 |

---

## 进阶实战：亲友限流与双节点高可用

### 1. 给亲友开通独立账号 + 流量配额硬上限

**铁律：永远不要把自己的主 UUID 发给亲友，也不要多人共用同一 UUID。**

1. 通过 SSH 隧道登录 S-UI 面板 → 进入 **Clients / Users** → 新建独立用户（例如命名 `friend-alice`），独立生成新 UUID，Flow 仍选 `xtls-rprx-vision`。
2. 勾选启用用户，并在流量配额中设置硬上限（例如 **Total Traffic = `20 GB`**，到期时间按需设置），点击右上角 **Save**。
3. 使用该独立 UUID 为亲友单独生成配置或手机 `vless://` 链接：

```bash
python3 scripts/build_clash_profile.py \
  --name "GCP-Friend-Node" \
  --server 203.0.113.10 \
  --port 443 \
  --uuid 00000000-0000-4000-8000-000000000003 \
  --public-key REPLACE_WITH_YOUR_REALITY_PUBLIC_KEY_43CHAR \
  --short-id 01234567 \
  --servername www.microsoft.com \
  --out ./generated_friend.yaml \
  --print-vless
```

这样万一亲友设备泄露或流量跑超，只需在 S-UI 里一键禁用/重置这一个用户，完全不影响你自己的主线路。

### 2. 双节点 Fallback 高可用（主节点 443 + 备用节点 8443）

当你有两台 GCP VM（例如主节点跑默认 `443`，备用节点跑 Nginx 共存 `8443`）时，可用一条命令合成双节点高可用配置（完整样例见 [templates/clash-dual-fallback.example.yaml](templates/clash-dual-fallback.example.yaml)）：

```bash
python3 scripts/build_clash_profile.py \
  --name "GCP-Primary-Reality" \
  --server 203.0.113.10 \
  --port 443 \
  --uuid 00000000-0000-4000-8000-000000000001 \
  --public-key REPLACE_WITH_YOUR_REALITY_PUBLIC_KEY_43CHAR \
  --short-id 0123456789abcdef \
  --servername www.microsoft.com \
  --backup-name "GCP-Backup-Reality" \
  --backup-server 198.51.100.20 \
  --backup-port 8443 \
  --backup-uuid 00000000-0000-4000-8000-000000000002 \
  --backup-public-key REPLACE_WITH_BACKUP_REALITY_PUBLIC_KEY_0002 \
  --backup-short-id fedcba9876543210 \
  --backup-servername www.apple.com \
  --out ./generated_dual_fallback.yaml \
  --vless-out ./dual_vless.secret.txt
```

在 Clash Verge Rev 中保持 `PROXY` 选中 **`Fallback`**，主节点异常时会自动切换至备用节点，主节点恢复后自动回切。

---

## 高频踩坑速查表

| 踩坑现象 | 真正根因 | 正确做法 / 避坑方案 |
| :--- | :--- | :--- |
| **容器一重启，S-UI 节点和账号全丢了** | `alireza7/s-ui:1.7.0` 镜像实际把 SQLite 数据库写在容器内 `/app/db`；旧版或错误教程挂的是 `/etc/s-ui` 或 `/root/db`，导致数据库落在容器临时层 | 严格使用 [scripts/deploy_sui.sh](scripts/deploy_sui.sh) 或 [templates/docker-compose.yml](templates/docker-compose.yml)，确保挂载 **`./db:/app/db`** 与 **`./cert:/app/cert`** |
| **面板里改完配置点确定了，但节点连不上或旧配置没变** | S-UI 的界面编辑只是修改内存草稿，没有点击页面**右上角的 `Save` 按钮**将配置持久化并重载 sing-box 内核 | 每次改完 Inbound / TLS / User 后，务必点击右上角 **`Save`**，再通过 `docker logs --tail 20 s-ui` 确认已重载 |
| **Clash 导入报错或 Reality 握手失败，但参数看着都对** | YAML **`short-id` 未加双引号**：纯数字（如 `01234567`）会被解析为整数/八进制丢掉前导零，含 `e` 的十六进制（如 `12e45678`）会被解析为科学计数法浮点数 | 强制双引号包裹（`short-id: "01234567"`），并运行 `python3 scripts/build_clash_profile.py --validate-only <yaml>` 做强校验 |
| **明明买了东京/台湾/新加坡 GCP，查 IP 或客户端国旗却显示美国** | **GeoIP 国旗漂移**：GCP 全球 IP 段广播与第三方 GeoIP 数据库（MaxMind / IPinfo / 客户端内置 GeoLite2）同步存在滞后，属常见现象而非部署错误 | 用延迟测试（RTT）和多个 IP 查询库交叉核对；若特定业务强依赖地区归属，可在 GCP 释放重申静态 IP 或切换可用区 |

更多症状（面板打不开、443 与 Nginx 冲突、Reality 握手超时等）与逐条诊断命令，见 [症状索引排错手册 (`docs/TROUBLESHOOTING.md`)](docs/TROUBLESHOOTING.md)。

---

## 小白自助 AI 排错提示词卡片

> [!TIP]
> 遇到报错看不懂时，**复制下面整张提示词卡片**，把方括号 `[...]` 里替换成你的**脱敏诊断输出**再发给任意 AI 助手即可高效定位。
> **安全红线：粘贴前务必把真实服务器 IP 改成 `203.0.113.10`，UUID 改成 `00000000-0000-4000-8000-000000000001`，Reality Public/Private Key 改成 `REDACTED_KEY`，绝对不要发送私钥或面板密码！**

```text
我正在按照 gcp-vless-reality-guide（alireza7/s-ui:1.7.0 + VLESS-Reality-Vision + Clash Verge Rev）部署 GCP 节点，当前遇到了问题，请你按“最可能根因 -> 验证命令 -> 最小修复步骤”帮我排查。

【1. 现象描述】
- 我正卡在哪一步：[例如 Step 2 部署 / Step 3 登录 127.0.0.1:2095 / Step 4 Clash 连接超时]
- 使用端口模式：[443 默认模式 / 8443 Nginx 共存模式]
- 客户端与系统：[例如 Windows 11 + Clash Verge Rev / iOS Shadowrocket]

【2. 服务端脱敏诊断输出】（已隐藏真实 IP/密钥）
- `docker ps -a --filter name=s-ui` 输出：
  [粘贴脱敏输出]
- `docker inspect -f '{{json .Mounts}}' s-ui` 输出：
  [粘贴输出]
- `sudo ss -tulnp | grep -E ':(443|8443|2095)\b'` 输出：
  [粘贴输出]
- `docker logs --tail 30 s-ui` 输出：
  [粘贴脱敏输出]

【3. 客户端校验输出】（已隐藏真实 IP/UUID/Public-Key）
- `python3 scripts/build_clash_profile.py --validate-only <你的配置文件>` 输出：
  [粘贴输出]
- 客户端日志中的关键报错行（如 TLS handshake / i/o timeout / EOF）：
  [粘贴脱敏报错]

请先判断这是防火墙、端口占用、持久化挂载、忘记点 Save、还是 Reality 参数/short-id 格式问题，并只给我 1-3 条可直接执行的验证与修复命令。
```

---

## 仓库结构与自动化校验

```text
.
├── README.md                                 # 主教程（本文件）
├── LICENSE                                   # MIT 许可证
├── docs/
│   ├── COST_AND_SECURITY.md                  # GCP 费用边界、Budget Alert 与安全加固深潜指南
│   └── TROUBLESHOOTING.md                    # 症状索引排错手册
├── scripts/
│   ├── deploy_sui.sh                         # S-UI 一键部署脚本（443/8443、端口预检、健康检查）
│   └── build_clash_profile.py                # 纯 Python 3.12 Clash YAML & vless:// 生成与强校验 CLI
├── templates/
│   ├── docker-compose.yml                    # S-UI 1.7.0 脱敏 Docker Compose 模板
│   ├── clash-single.example.yaml             # 单节点 Clash Verge Rev 示例配置
│   └── clash-dual-fallback.example.yaml      # 双节点主备 Fallback 示例配置
└── tests/
    ├── test_deploy_sui.py                    # 部署脚本语法、预检与端口回避测试
    ├── test_build_clash_profile.py           # CLI 生成、YAML 边界陷阱与安全护栏测试
    └── test_secret_leak_scan.py              # 全仓零泄露扫描与文档一致性测试
```

运行全套本地验证测试：

```bash
pytest -q --tb=short
```

## License

本项目采用 [MIT License](LICENSE) 开源。请严格遵守所在地区法律法规与云服务商使用条款，仅用于合法合规的网络学习、开发测试与科研访问。
