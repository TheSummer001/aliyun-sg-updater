<div align="center">

# 🔐 Aliyun SG Updater

**阿里云安全组 IP 自动更新工具**

自动获取本机公网 IP，更新阿里云安全组规则，让你的服务器只允许当前 IP 访问。

[![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

</div>

---

家庭宽带的公网 IP 会不定期变化，手动更新安全组规则非常繁琐。本工具定时获取本机公网 IP，自动更新阿里云安全组入方向规则，确保你的服务器始终只允许当前 IP 访问指定端口。

## ✨ 特性

- 🔄 **多源 IP 检测** — 支持多个公网 IP 查询 API，自动切换，容错可靠
- 🛡️ **标记隔离管理** — 通过规则描述标记区分自动/手动规则，绝不误删手动规则
- 📋 **历史 IP 去重** — 保留历史 IP 规则，自动清理重复条目
- 🌐 **代理环境兼容** — 显式绕过系统代理，确保获取真实公网 IP
- ⚙️ **灵活配置** — 端口、协议、网卡类型等参数均可通过配置文件自定义
- 🧪 **试运行模式** — `--dry-run` 预览操作，不实际修改安全组
- 📝 **完整日志** — 支持控制台 + 文件双输出

## 🚀 快速开始

### 安装

```bash
git clone https://github.com/TheSummer001/aliyun-sg-updater.git
cd aliyun-sg-updater
pip install -r requirements.txt
```

### 配置

```bash
cp config.ini.example config.ini
```

编辑 `config.ini`，填入你的阿里云配置：

```ini
[aliyun]
access_key_id      = LTAI5t...
access_key_secret  = 4JcYGK...
security_group_id  = sg-2ze8...
region_id          = cn-beijing

[security_group]
ports              = 22, 80, 443
```

> 💡 各配置项的获取方式见下方 [配置说明](#-配置说明)

### 多账号安全组

第一台继续使用 `[aliyun]` 和 `[security_group]`。在同一个本地 `config.ini` 中为其他账号添加 `[aliyun:名称]`，填写该账号的凭证、地域、安全组 ID 和端口，格式见示例配置末尾。每次运行只检测一次本机公网 IPv4，然后逐个更新；任一目标失败时进程返回非零退出码。

### 运行

```bash
# 先试运行，确认配置正确（不会修改安全组）
python sg_updater.py --dry-run

# 正式运行
python sg_updater.py
```

## 📋 配置说明

### 必填项

| 配置项 | 说明 | 获取方式 |
|--------|------|----------|
| `access_key_id` | 阿里云 AccessKey ID | [AccessKey 管理](https://ram.console.aliyun.com/manage/ak) |
| `access_key_secret` | 阿里云 AccessKey Secret | 同上 |
| `security_group_id` | 安全组 ID | ECS 控制台 → 网络与安全 → 安全组 → 复制 ID |
| `region_id` | 地域 ID | ECS 实例所在地域，见下方地域对照表 |
| `ports` | 开放端口 | 如 `22`、`22, 80, 443`、`8080/8090` |

### 可选项

| 配置项 | 默认值 | 说明 |
|--------|--------|------|
| `rule_description` | `auto-update` | 规则描述标记，程序只管理带此标记的规则 |
| `policy` | `accept` | 授权策略：`accept`（允许）/ `drop`（拒绝） |
| `nic_type` | `internet` | 网卡类型：`internet`（公网）/ `intranet`（内网） |
| `ip_protocol` | `tcp` | IP 协议：`tcp` / `udp` / `all` / `icmp` / `gre` |
| `api_urls` | ipify, ipip, ... | IP 检测 API，按优先级排列，逗号分隔 |
| `timeout` | `10` | IP 检测请求超时（秒） |

### 地域 ID 对照表

| 地域 | region_id | 地域 | region_id |
|------|-----------|------|-----------|
| 华东1（杭州） | `cn-hangzhou` | 华北2（北京） | `cn-beijing` |
| 华东2（上海） | `cn-shanghai` | 华北3（张家口） | `cn-zhangjiakou` |
| 华南1（深圳） | `cn-shenzhen` | 华北1（青岛） | `cn-qingdao` |
| 华南2（河源） | `cn-heyuan` | 中国香港 | `cn-hongkong` |
| 西南1（成都） | `cn-chengdu` | 新加坡 | `ap-southeast-1` |

> 更多地域请参考 [阿里云地域列表](https://help.aliyun.com/zh/ecs/user-guide/regions-and-zones)

## ⏰ 定时任务

### Windows

**任务计划程序（GUI）：**

1. Win+R → `taskschd.msc` → 创建基本任务
2. 触发器选择每天/每小时，操作选择启动程序
3. 程序填 Python 完整路径，参数填脚本路径

**命令行（推荐）：**

```cmd
:: 每小时执行一次
schtasks /create /tn "AliyunSGUpdater" /tr "C:\Python\python.exe C:\path\to\sg_updater.py" /sc hourly /st 00:00

:: 每30分钟执行一次
schtasks /create /tn "AliyunSGUpdater" /tr "C:\Python\python.exe C:\path\to\sg_updater.py" /sc minute /mo 30 /st 00:00

:: 查看任务
schtasks /query /tn "AliyunSGUpdater"

:: 删除任务
schtasks /delete /tn "AliyunSGUpdater" /f
```

### Linux / macOS

```bash
# 编辑 crontab
crontab -e

# 每小时执行
0 * * * * /usr/bin/python3 /path/to/sg_updater.py

# 每30分钟执行
*/30 * * * * /usr/bin/python3 /path/to/sg_updater.py
```

## 🧩 规则管理策略

程序通过**规则描述标记**（默认 `auto-update`）区分自动和手动添加的规则：

```
┌──────────────────────────────────────────────────┐
│  安全组规则                                       │
├──────────────┬──────────────┬────────────────────┤
│  描述标记     │  IP          │  操作              │
├──────────────┼──────────────┼────────────────────┤
│ auto-update  │ 当前IP       │ ✅ 保留            │
│ auto-update  │ 历史IP       │ ✅ 保留 (去重后)    |
│ auto-update  │ 重复IP       │ 🗑️ 删除            │
│ auto-update  │ 无当前IP     │ ➕ 添加            │
│ 手动添加      │ 任意         │ 🛡️ 不触碰          │
└──────────────┴──────────────┴────────────────────┘
```

## 🛠️ 命令行参数

```
python sg_updater.py [选项]

选项:
  -c, --config   配置文件路径 (默认: config.ini)
  --dry-run      试运行模式，只显示操作不实际执行
  -h, --help     显示帮助信息
```

## ❓ 常见问题

<details>
<summary><b>获取到的 IP 是代理服务器的，不是我的真实 IP</b></summary>

本工具已在 IP 检测和阿里云 API 请求中**显式禁用代理**（`proxies={"http": None, "https": None}`、`no_proxy="*"`）。如果你仍然获取到代理 IP，请检查：

- 是否有透明代理（如路由器层面）拦截了直连请求
- 系统环境变量 `HTTP_PROXY` / `HTTPS_PROXY` 是否被其他程序修改
- 尝试在 `config.ini` 中调整 `api_urls` 的顺序，使用不同的检测源

</details>

<details>
<summary><b>AccessKey 如何获取？最小权限怎么配？</b></summary>

1. 登录 [阿里云 RAM 控制台](https://ram.console.aliyun.com/users) 创建一个 RAM 子账号
2. 为子账号授权：`AliyunECSReadOnlyAccess`（只读）+ 自定义策略（仅允许安全组规则操作）

自定义策略示例：

```json
{
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "ecs:DescribeSecurityGroupAttribute",
        "ecs:AuthorizeSecurityGroup",
        "ecs:ModifySecurityGroupRule",
        "ecs:RevokeSecurityGroup"
      ],
      "Resource": "*"
    }
  ],
  "Version": "1"
}
```

</details>

<details>
<summary><b>安全组 ID 和地域 ID 在哪查看？</b></summary>

- **安全组 ID**：ECS 控制台 → 网络与安全 → 安全组 → 切换到实例所在地域 → 复制 ID（格式如 `sg-2ze...`）
- **地域 ID**：安全组 ID 和 ECS 实例在同一地域，在实例列表上方的地域选择器中可以看到

</details>

<details>
<summary><b>IP 多久会变？定时任务间隔设多少合适？</b></summary>

家庭宽带 IP 通常在路由器重启或运营商 DHCP 租期到期后变化，建议间隔设为 **30 分钟 ~ 1 小时**。如果对连续性要求高，可设为 15 分钟。

</details>

<details>
<summary><b>多台电脑怎么用？</b></summary>

每台电脑各自运行本程序即可，安全组会保留所有带标记的 IP 规则。如果需要区分不同电脑，可以设置不同的 `rule_description`（如 `auto-update-laptop`、`auto-update-desktop`）。

</details>

<details>
<summary><b>阿里云 API 调用超时怎么办？</b></summary>

本工具已设置 30 秒读取超时和 10 秒连接超时，且默认绕过代理直连阿里云。如果仍然超时：

- 检查本地网络是否能直接访问 `ecs.<region_id>.aliyuncs.com`
- 如果使用了 VPN 或特殊网络环境，可能需要调整 `no_proxy` 配置

</details>

## 🔒 安全建议

- 🔑 建议使用 **RAM 子账号**的 AccessKey（见上方 FAQ）
- 📋 定期检查安全组规则，清理不再需要的 IP
- 🔄 定期轮换 AccessKey

## 📄 License

[MIT](LICENSE)
