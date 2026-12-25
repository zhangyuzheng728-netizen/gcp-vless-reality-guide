# GCP 费用边界与安全加固深潜指南

> 本文是 [README.md](../README.md) 中 **Step 0「费用真相与防反薅红线」** 与生产安全基线的深度补充，覆盖 GCP 计费陷阱、Budget Alert 实操、S-UI 用户级流量硬上限、SSH 隧道加固与防火墙最小权限策略。

---

## 1. GCP 计费陷阱与抵扣金边界

### 1.1 Google AI Pro / Developer Cloud Credits 与 Always Free 的核心差异

很多新手把“账号里看到有免费额度 / 抵扣金”直接等同于“怎么跑都不花钱”，这是 GCP 最容易踩的账单坑。请务必区分以下三类额度：

| 额度类型 | 典型来源 | 适用范围与常见限制 | 过期 / 用尽后的默认行为 |
| :--- | :--- | :--- | :--- |
| **Cloud 抵扣金（Credits）** | Google AI Pro、Google Developer Program、促销活动或试用赠金 | 绑定到特定 Billing Account；有明确有效期与适用 SKU；按实际产生的算力、磁盘、公网出站流量实时抵扣 | **不会自动关机**；抵扣金清零或到期后，继续运行的 VM 与流量直接按量计入绑定信用卡 |
| **Always Free（永久免费层）** | 所有有效 GCP 结算账号共享的月度免费配额 | 严格限定特定规格与区域：美国 `us-west1` / `us-central1` / `us-east1` 的 1 台 `e2-micro` + 30 GB Standard Persistent Disk + 极低北美 Standard Tier 出站额度 | 只要选错区域（如选到日本/台湾/新加坡）、选错磁盘类型（Balanced/SSD）、或出站目的地不在免费范围内，**立刻全额计费** |
| **无免费额度的按量资源** | 静态外部 IP、快照、额外流量、高配网络 | 见下方“隐形扣费项清单” | 即使 VM 关机（Stopped），部分附属资源依然按小时计费 |

> [!WARNING]
> **切勿依赖过时攻略中的固定价格表！** 云厂商的抵扣金条款、Always Free 区域列表与区域出站单价可能随政策调整。开机器前务必以你当前 GCP Console → **Billing** 与官方最新 Pricing Calculator 页面为准。

### 1.2 四大高频“账单刺客”清单

1. **公网出站流量（Internet Egress）——头号风险**：
   - 入站流量（Ingress）在 GCP 通常免费，但**代理服务器每转发 1 GB 下行内容，都会产生 1 GB 的 VM 出站流量（Egress）**。
   - **目的地差异极大**：从任意区域发往 **中国大陆（China）** 和 **澳大利亚（Australia）** 的出站流量属于高价区间，且**明确不计入 Always Free 北美免费出站配额**。
   - **网络层级差异（Premium Tier vs Standard Tier）**：创建 VM 时 GCP 默认选中 **Premium Tier**（走 Google 全球私有骨干网，延迟更稳但单价更高）；若优先控制账单，建议在 VM 网卡配置中改为 **Standard Tier**（价格通常更低，延迟视本地运营商路由而定）。
2. **闲置静态外部 IPv4（Unused Static External IP）**：
   - 保留了静态外部 IP 但没有绑定到正在运行的 VM（例如 VM 关机了但静态 IP 没释放），GCP 会按小时收取闲置 IP 费。
3. **默认磁盘类型误选（Balanced / SSD Persistent Disk）**：
   - GCP 创建 VM 时默认常选 `Balanced persistent disk`（按量计费），而非 Always Free 覆盖的 `Standard persistent disk`；且磁盘越大月费越高，自建 S-UI 节点 `10–20 GB` 已绰绰有余。
4. **快照（Snapshots）与误开的 Cloud NAT / Load Balancer**：
   - 代理单机完全不需要 Load Balancer 或 Cloud NAT（两者都有固定小时费）；删除测试 VM 时记得一并清理关联的磁盘与静态 IP。

---

## 2. 配置 GCP Budget Alert（预算与扣费预警）

在部署任何代理容器前，先在 GCP 结算台把预算提醒配好：

1. 进入 GCP Console → **Billing（结算）** → 左侧菜单 **Budgets & alerts（预算和提醒）** → 点击 **CREATE BUDGET**。
2. **Scope（范围）**：选择你的结算账号和对应项目（或 All projects）。
   - 如果希望监控**抵扣金消耗进度**，在 **Credits** 选项中取消勾选把 Credits 从费用中扣除（即按“总消耗/折扣前”统计，否则在抵扣金用完前账单一直显示 `$0`，导致预警失效！）。
3. **Amount（预算金额）**：填入你的月度心理红线（例如按月度抵扣金的 80% 设一个预算，再额外设一个 `$5` 的净扣费兜底预算）。
4. **Actions（提醒阈值）**：设置 `50%`、`80%`、`95%`、`100%`（Actual + Forecasted），并勾选发送邮件给结算管理员。

> [!CAUTION]
> **Budget Alert 默认只发提醒，不会自动停机或断开网络！**
> 并且 GCP 账单数据上报通常存在数小时延迟。因此不能只靠 Budget Alert 兜底，必须配合下文 **S-UI 用户级流量硬上限** 做到实时截断。

---

## 3. S-UI 用户级流量配额硬限制（Traffic Quota Enforcement）

相比事后看账单，**在 S-UI 内核层面给每个用户设置硬流量上限**才是防止流量跑飞的真正开关：

### 3.1 账号隔离与限流铁律

- **一人一 UUID**：管理员自用账号、个人多设备、每位亲友必须使用独立 UUID，严禁共享同一个主 UUID。
- **必填 Total Traffic（GB）**：哪怕是自己用的主账号，也强烈建议设置一个合理的月度硬上限（例如 `50 GB` 或 `100 GB`），防止某台设备后台异常更新/同步一夜刷光额度。
- **亲友账号强制双保险**：同时设置 **Total Traffic（例如 `15–30 GB`）** 和 **Expiry Date（到期日）**，到期或跑满后 sing-box 自动拒绝该用户连接。

### 3.2 发现异常或凭据泄露时的 30 秒止损流程

1. 本地打开 SSH 隧道登录 `http://127.0.0.1:2095/app/`；
2. 进入 **Clients / Users**，找到异常流量账号，关闭 `Enable` 开关（或直接删除/重置其 UUID）；
3. **点击右上角 `Save` 按钮**立刻重载内核生效；
4. 查看其他用户是否正常，无需重建容器，也无需让其他亲友重新导入配置。

---

## 4. SSH 隧道加固与仅回环面板安全

### 4.1 为什么面板必须锁死在 `127.0.0.1:2095`？

[scripts/deploy_sui.sh](../scripts/deploy_sui.sh) 与 [templates/docker-compose.yml](../templates/docker-compose.yml) 都强制把面板端口写成：

```yaml
ports:
  - "127.0.0.1:2095:2095"
```

这样做的安全收益极大：
- **公网攻击面归零**：全网扫描器无法发现你在跑 S-UI，也不会遭遇面板弱口令爆破或 Web 框架 0-day；
- **省去面板 HTTPS 证书维护**：管理流量全程经由 SSH 加密隧道传输，本地访问 `http://127.0.0.1:2095/app/` 既安全又不暴露明文；
- **不受 Docker 绕过 UFW 影响**：即使宿主机 Docker 自动操作 `iptables`，绑定 `127.0.0.1` 的端口也只会在回环接口监听，绝不对外开放。

### 4.2 本地一键 SSH 隧道配置（推荐）

在本地 `~/.ssh/config`（Windows 为 `%USERPROFILE%\.ssh\config`）中添加快捷别名，避免每次手打一长串参数：

```sshconfig
Host gcp-sui-primary
    HostName 203.0.113.10
    User <your-ssh-user>
    IdentityFile ~/.ssh/id_ed25519
    LocalForward 127.0.0.1:2095 127.0.0.1:2095
    ServerAliveInterval 30
    ServerAliveCountMax 3
    ExitOnForwardFailure yes
```

日常管理只需运行一条命令（不执行远端 Shell，仅建立转发）：

```bash
ssh -N gcp-sui-primary
```

管理完毕后在终端按 `Ctrl + C` 关闭隧道，面板入口随即彻底消失。

### 4.3 GCP VM 侧 OpenSSH 加固建议

在 GCP VM 上检查 `/etc/ssh/sshd_config`（或 `/etc/ssh/sshd_config.d/`）：

```bash
sudo sshd -T | grep -E '^(passwordauthentication|permitrootlogin|pubkeyauthentication) '
```

推荐安全基线输出：
- `pubkeyauthentication yes`（仅用 SSH 密钥登录）
- `passwordauthentication no`（彻底禁用密码爆破）
- `permitrootlogin no` 或 `prohibit-password`（禁止 root 密码登录）

> [!IMPORTANT]
> **首次登录 S-UI 面板后，务必立刻修改默认管理员用户名与强密码！**
> 即使面板仅监听回环地址，也应遵循纵深防御原则，同时避免把 `/opt/s-ui/db` 下的 SQLite 数据库文件（`*.db`）同步到任何公开网盘或 Git 仓库。

### 4.4 数据库备份安全规范

需要迁移或备份配置时，先确认宿主机目录 `/opt/s-ui/db` 有真实数据库文件，再加密压缩下载到本地安全目录：

```bash
# 在 GCP VM 上打包备份持久化目录
sudo tar -czf /tmp/sui-backup-$(date +%Y%m%d).tar.gz -C /opt/s-ui db cert
```

下载完成后及时清理 `/tmp/` 下的临时包，且**切勿将备份文件放入本 Git 仓库目录**（仓库内 `.gitignore` 与 [tests/test_secret_leak_scan.py](../tests/test_secret_leak_scan.py) 会拦截 `*.db` / `*.key` / `*.pem`）。

---

## 5. 防火墙最小权限原则（Least Privilege）

### 5.1 GCP VPC 防火墙规则矩阵

| 端口 / 协议 | 方向 | 是否允许公网 `0.0.0.0/0` | 说明 |
| :--- | :--- | :--- | :--- |
| **TCP 443**（或共存模式 **TCP 8443**） | Ingress | 允许（仅限绑定目标标签 `vless-reality` 的 VM） | 唯一需要面向公网的 VLESS + Reality 入站端口 |
| **TCP 22** | Ingress | 仅按需开放（**强烈建议收敛到固定公网 IP 或使用 GCP IAP 隧道**） | SSH 运维与管理隧道入口；禁用密码登录后风险大幅降低 |
| **TCP 2095** | Ingress | **严禁放行！** | S-UI 管理面板端口，仅通过 SSH 隧道回环访问 |
| 其他高危/无关端口（如 8080/3306/6379/全端口） | Ingress | **严禁放行！** | 坚持默认拒绝（Default Deny），避免误暴露其他服务 |

### 5.2 上线前安全自检命令清单

在 GCP VM 上逐条运行，确认零暴露、持久化正常、权限收敛：

```bash
# 1. 确认 S-UI 面板仅监听 127.0.0.1:2095，而非 0.0.0.0:2095 或 [::]:2095
sudo ss -tulnp | grep 2095

# 2. 确认仅公开了预期的 Reality 端口（443 或 8443）
docker port s-ui

# 3. 确认容器挂载了 ./db:/app/db 与 ./cert:/app/cert（防止重启丢库）
docker inspect -f '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{"\n"}}{{end}}' s-ui

# 4. 确认本机仓库未意外混入任何真实 IP/UUID/密钥
# （在本地仓库目录执行）
pytest tests/test_secret_leak_scan.py -q --tb=short
```

---

## 相关链接

- 返回主教程：[README.md](../README.md)
- 遇到故障排查：[症状索引排错手册 (`docs/TROUBLESHOOTING.md`)](TROUBLESHOOTING.md)
- 部署脚本与模板：[scripts/deploy_sui.sh](../scripts/deploy_sui.sh) · [templates/docker-compose.yml](../templates/docker-compose.yml)
