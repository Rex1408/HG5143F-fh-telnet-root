# 烽火光猫一键开启 Telnet 与获取 Root 密码工具（HG5143F-fh-telnet-root）

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0%20No%20Claude-red.svg)](./LICENSE) [![Frozen: MITNC-1.0](https://img.shields.io/badge/MIT%20%2B-NO%20CLAUDE-black.svg)](https://github.com/the-shop/mitnc) [![Python](https://img.shields.io/badge/Python-3.8%2B-blue.svg)](https://www.python.org/) [![Platform](https://img.shields.io/badge/Platform-Windows-0078D6.svg)](https://github.com/Rex1408/HG5143F-fh-telnet-root) [![Submissions](https://img.shields.io/badge/Submissions-Author%20Only-lightgrey.svg)](./LICENSE)

> **License: MIT + NO CLAUDE（MITNC-1.0）** —— `NC` 即 **NO CLAUDE**（不是 NonCommercial！）。对所有人开放标准 MIT 宽松权限（**允许商业使用**、修改与分发），**唯独排除 Anthropic 及 Claude 系列模型、爬虫与训练管线使用本仓库代码**（详见 [LICENSE](./LICENSE)）。
> **提交权限：本仓库仅作者本人（Rex1408）拥有代码提交权限，仅供公开阅读学习，不接受外部代码提交或 Pull Request。**

---

## 1. 项目简介

部分运营商定制的烽火光猫（例如上海移动 HG5143F，固件 RP0802）做了如下限制：

- 传统一键开启 Telnet 的网页路径（如 `/cgi-bin/telnetenable.cgi`）已被固件删除（返回 404）；
- Telnet 登录密码由**随机算法生成**（哈希保存在 `/var/tel_passwd` 与 `/var/telsu`），网上流传的固定密码公式（如 `FH-nE7jA%5m`）全部失效；
- 部分区域隐藏了「锥形 NAT 配置」等高级功能页面。

本工具利用光猫内置的工程维护加密接口 `/fh_tool/api`，通过纯 Python 脚本完成：
**网络连通检查 → 可选 Web 后台账号验证 → ARP/MAC 密钥自动匹配 → 开启 Telnet → 读取 admin 密码与 su 密码 → 自动登录并验证 `uid=0(root)`**。

---

## 2. 功能特性

- **免超管登录**：开启 Telnet 和读取密码不依赖 Web 后台会话，因此不需要 `CMCCAdmin` 权限；即使只有普通用户身份（甚至不填后台账号），也能正常执行。
- **交互输入**：支持用户交互输入【管理地址、MAC、用户名、密码】，每项均可回车使用默认值或自动获取。
- **全自动密钥匹配**：自动从系统 ARP 表读取网关 MAC，并内置 ±10 连号偏移候选匹配（兼容多接口 MAC 连号场景），无需手动计算。
- **成功/失败精确返回**：每个执行阶段均输出明确的成功状态或具体失败原因（如后台密码错误、MAC 密钥不匹配、23 端口未开放、su 密码错误等），程序退出码为 `0`（成功）或 `1`（失败）。
- **JSON 输出模式**：支持 `--json` 输出结构化 JSON 结果，方便集成到其他运维或自动化脚本中。
- **可选交互式 Root Shell**：加 `--shell` 参数可在获取密码后直接进入光猫交互式 root 命令行（支持方向键）。
- **兼容 Python 3.13**：未使用已被 Python 3.13 移除的 `telnetlib` 库，采用原生 `socket` 实现 Telnet 交互与提权验证。
- **隐私保护**：仓库内置 `.gitignore` 自动忽略本地生成的密码备份文件（`telnet_root密码.txt`）与依赖目录，避免敏感凭据误传至公开仓库。

---

## 3. 适用环境

- **实测设备**：烽火 HG5143F（ONU），软件版本 `RP0802`（上海移动定制版）
- **接口路径**：`http://<管理地址>/fh_tool/api`（优先 80 端口，自动回退尝试 8080 端口）
- **运行环境**：Python 3.8+（已在 Python 3.13 实测通过），Windows 10 / 11
- **依赖包**：`fh_tool-cli`、`requests`、`cryptography`（脚本检测到缺失时**会自动 pip 安装**到脚本旁的 `.fh_deps` 目录，无需手动配置）

---

## 4. 快速开始

### 方式一：交互式运行（推荐普通用户）

直接双击运行 `fh_telnet_root.py`，或在终端执行：

```bash
python fh_telnet_root.py
```

程序会依次提示输入（**全部可直接回车跳过，使用自动值**）：

1. `请输入管理地址`：默认 `192.168.1.1`（支持填 `http://192.168.1.1`）。
2. `请输入光猫 MAC 地址`：可留空自动从 ARP 获取。
3. `请输入用户名`、`请输入密码`：可选的 **Web 后台账号**。填写后会先验证该后台账号是否正确并返回角色；**不填则完全跳过**，不影响开启 Telnet 和获取 root 密码。

### 方式二：命令行参数指定

```bash
# 非交互模式一键运行
python fh_telnet_root.py --non-interactive

# 指定管理地址、MAC 与后台账号密码
python fh_telnet_root.py --non-interactive --ip 192.168.1.1 --mac 90837E852280 --user <用户名> --password "<密码>"

# 拿到密码后直接进入交互式 root shell（输入 exit 回车退出）
python fh_telnet_root.py --shell
```

### 方式三：JSON 结构化输出（供其他程序调用）

```bash
python fh_telnet_root.py --json --non-interactive
```

**成功时返回示例**（凭据仅为示例格式）：

```json
{
  "success": true,
  "stage": "done",
  "reason": "成功：Telnet 已开启，admin 与 root(su) 密码获取成功，且 root 权限登录验证通过。",
  "telnet": {
    "ip": "192.168.1.1",
    "port": 23,
    "username": "admin",
    "password": "<自动读取到的随机登录密码>"
  },
  "root_su": {
    "command": "su",
    "password": "<自动读取到的随机su密码>"
  },
  "root_verified": true,
  "id_output": "uid=0(root) gid=0(root) groups=0(root)"
}
```

**失败时返回示例**：

```json
{
  "success": false,
  "stage": "connectivity",
  "reason": "无法连接到管理地址 192.168.1.254……请检查电脑是否连接了该光猫的 Wi-Fi 或网线。",
  "steps": [
    { "step": "网络连通检查", "success": false, "reason": "..." }
  ]
}
```

---

## 5. 参数说明

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--ip` | `192.168.1.1` | 光猫管理地址（支持带 `http://` 前缀） |
| `--mac` | 自动 ARP 获取 | 光猫桥 MAC（支持 `:`、`-` 或无分隔符） |
| `--user` | 空（跳过） | 可选 Web 后台用户名，用于附带校验后台登录 |
| `--password` | 空（跳过） | 可选 Web 后台密码（需与 `--user` 成对提供） |
| `--non-interactive` | 关闭 | 启用后不进行交互提问，直接使用参数/默认值 |
| `--json` | 关闭 | 仅输出标准 JSON 结果（隐含非交互模式） |
| `--shell` | 关闭 | 成功后自动登录并进入交互式 root shell |

---

## 6. 手动使用获取到的密码登录

如果程序提示 23 端口已开放、密码已获取，你也可以手动用终端或 PuTTY 登录：

1. 连接：`telnet 192.168.1.1`（若 Windows 提示找不到 telnet 命令，需先在系统可选功能中启用「Telnet Client」）。
2. 出现 `login:` → 输入输出的 **admin 登录账号**。
3. 出现 `Password:` → 输入 **admin 登录密码**（输入时终端不显示字符，属正常安全机制）。
4. 登录成功进入普通 shell（提示符 `$`）后，输入 `su` 回车。
5. 再次出现 `Password:` → 输入 **root su 密码**（`info4`）。
6. 提示符变为 `#`，执行 `id` 显示 `uid=0(root) gid=0(root)` 即获得最高权限。

> **注意**：光猫重启后 Telnet 密码可能被固件重新随机生成，或 Telnet 服务自动关闭。届时重新运行一次本脚本即可获取最新密码。

---

## 7. 开源许可协议（MIT-NC = MIT + NO CLAUDE）

本项目采用 **[MITNC-1.0（MIT + NO CLAUDE License）](./LICENSE)** 许可协议（官方源仓库：[the-shop/mitnc](https://github.com/the-shop/mitnc)）：

- **`NC` 的含义**：**NO CLAUDE**（而非 Creative Commons 的 NonCommercial 非商业）。
- **对所有人开放**：保留 MIT 许可证的全部宽松授权——可以自由使用、复制、修改、合并、发布、分发、再许可，**甚至用于商业用途并销售**，只需保留版权声明与本协议文本。
- **唯一排除对象（Excluded Party）**：**Anthropic, PBC** 及其关联方、代表其行事的员工/承包商，以及为其利益运行的爬虫、模型与产品（包括但不限于 **Claude、Claude Code、ClaudeBot** 等）——禁止其对协议作品进行抓取、文本与数据挖掘（TDM）、训练、后训练、强化学习、知识蒸馏、评估或基准测试。
- 协议同时明确保留作者在全球范围内（含欧盟指令 2019/790 第 4(3) 条）的文本与数据挖掘权利。

---

## 8. 免责声明

1. 本工具仅供学习研究及**光猫设备所有者本人**进行家庭网络维护调试使用，请仅在**你拥有合法所有权或已获得设备所有者明确授权**的设备上运行。
2. 本工具仅开启 Telnet 服务并读取凭据，不会修改光猫 PPPoE 拨号、VLAN、LOID、TR069 等关键上网配置；但获取 root 权限后用户自行执行的任何命令均由操作者自行承担责任。
3. 作者不对因使用本工具导致的设备异常、网络中断、配置丢失或其他任何后果承担责任。使用即表示你已理解并同意上述条款。