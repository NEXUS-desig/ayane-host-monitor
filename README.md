# Ayane Host Monitor（宿主机资源监控面板）

一个**零第三方依赖**的 Linux 宿主机运维面板：单文件 Python 标准库 HTTP 服务 + 无框架中文前端。
一个进程同时提供实时资源监控、类 SFTP 的网页文件管理、用户/服务/日志/更新管理、网页 SSH 终端、
Docker / libvirt 虚拟机启停、海外 IP 拦截（nftables）与数据库备份状态查看。

- **纯标准库**：只用 `http.server`、`json`、`threading`、`zipfile`、`urllib` 等，不需要 pip 安装任何包；
  前端是原生 HTML/CSS/JS，内置 `xterm.js`（MIT）用于网页终端，不加载任何外部 CDN 资源。
- **深浅两套主题**：右上角一键切换，默认深色，偏好保存在浏览器 `localStorage`。
- **Linux 专属**：依赖 `/proc`、`/sys`、systemd、nftables、apt（Ubuntu / Debian 为主），仅支持 Linux。

![文件管理](docs/screenshot-files.png)

## 功能

### 总览
- CPU 使用率/频率/核心数、内存与 Swap、磁盘容量（支持 `disk_mounts` 里额外配置的数据盘）、磁盘 IO
- 网络流量（物理网卡单独展示，Docker 网桥自动拆分）、温度（`thermal_zone` + SMART 硬盘温度）
- 进程 Top（CPU/内存）、Docker 容器、libvirt 虚拟机（含开机/关机/重启/强制断电）
- 自选 systemd 单元状态（`watch_units`，以及 `user_units` 指定的用户级单元）
- 2 秒采样、历史曲线（内存内保留 `history_size` 个点）

### 文件管理（类 SFTP 双栏传输）
- 左侧「本机 · 待上传」队列：拖入文件/文件夹、选择文件、选择文件夹（保留相对目录结构）
- **分片上传 + 断点续传**：8MB 分片、2 路并发、临时 `.ayane-upload-*.part` 完成后原子改名；
  可暂停 / 继续 / 重试 / 取消；显示进度条、已传/总大小、实时速率与剩余时间；**不限制文件大小**
- 右侧「服务器」目录：直接拖入即上传到当前目录，或把左侧条目拖到右侧修改目标目录
- **流式下载**：单个文件不限大小，支持 HTTP `Range`（浏览器断点续传可用）
- **打包下载**：目录行一键由服务端边读边写 zip 流（不落盘，保留空目录与中文文件名，跳过符号链接）
- 在线编辑文本文件、**按文件名递归搜索（带内存索引加速）**：首次扫描后缓存目录树（stale-while-revalidate，5 分钟过期后先用旧索引秒回并后台刷新；搜索子目录可直接复用祖先索引；支持「重建索引」手动刷新；文件增删改名后自动失效）、新建目录/文件、重命名、删除  
  接口：`GET /api/files/search?path=&q=`（返回 `elapsed_ms` 与 `index` 信息）、`GET /api/files/index/status?path=`、`POST /api/files/index/warm|refresh {path}`
- 按链接下载到当前目录：`http/https/ftp`、`magnet` 磁力、`.torrent` 种子、`thunder://` 迅雷、`ed2k://` 电驴
  （GitHub 链接自动尝试加速镜像；HTTP/FTP/磁力走 `aria2c`，电驴走 `amuled`，需系统自行安装），带「下载任务」弹窗
- 受保护路径（系统顶层目录 + `disk_mounts`）不可删除/重命名

### 其它标签页
- **用户管理**：列出账号、添加/删除用户、改密、锁定/解锁、是否加入 sudo；受保护账号（root、面板登录名、`protected_users`）不可操作
- **SSH 登录**：当前登录会话（who）、`sshd -T` 配置摘要、最近成功/失败登录（last / lastb）、近 7 天 sshd 日志
- **海外拦截**：基于 nftables 的入站阻断（除中国大陆 IP 与内网、已建立连接、DHCP 与白名单外全部丢包）；
  IP 列表来自 APNIC / ipdeny，自动定期更新，可自定义白名单
- **服务 / 日志 / 更新**：systemd 服务列表与启停重启、journalctl 日志查看、apt 更新检查与升级
- **数据库备份**：对接外部备份脚本（见下文），查看最近一次运行结果、进度、备份文件列表与日志，可一键触发备份
- **磁盘网络**：磁盘/块设备/网卡/监听端口（端口搜索）信息
- **自动纠错**：失败 systemd 单元、磁盘占用、可用内存等自检项，支持一键修复（reset-failed / 重启、apt clean、释放页缓存等）
- **网页 SSH 终端**：右上角「SSH 控制台」，WebSocket + PTY 直连本机 shell，一次性短期令牌鉴权
- **AI 助手（本地大模型）**：服务器本机运行 `llama.cpp` `llama-server`（`deploy/ayane-llm.service`），以 **router 模式**（`--models-dir /opt/ayane-llm/models`）同时提供目录下所有 GGUF 模型（默认 DeepSeek-R1-Distill-Qwen-1.5B Q4_K_M，可再放入其它模型如 abliterated 无审查版本，面板「模型」下拉自动列出，按需加载），暴露 OpenAI 兼容 API（`http://127.0.0.1:8080/v1`）
  - 面板「AI 助手」页：多轮对话（历史存浏览器 localStorage）、模型选择、**深度思考**（展示模型 `reasoning_content` 推理过程）、**联网搜索**（模型输出 `[[SEARCH: 关键词]]` 时后端用 Bing RSS 检索并回填结果再回答，最多 3 轮）
  - 流式输出：`POST /api/ai/chat/stream`（SSE，实时推送 `status`/`search`/`reasoning`/`content`/`new_round`/`done` 事件，前端边思考边显示并带等待计时与「重试」按钮）
  - 云端模型：支持接入 OpenAI 兼容云端 API（如 DeepSeek 官方 `https://api.deepseek.com`）。`config.json` 配置 `ai_cloud_base_url`、`ai_cloud_api_key` 后，`/api/ai/status` 会把云端模型以 `cloud/<id>` 前缀并入模型下拉（例如 `cloud/deepseek-flash` 即 DeepSeek-V4.1-Flash、`cloud/deepseek-v4-pro`），选择后对话/流式思考/联网搜索走与本地模型同一套流程；`ai_model: "cloud/deepseek-flash"` 可设为默认
  - **AI 生成参数 & 速度统计**：AI 设置面板支持 温度 / Top-P / 最大长度 max_tokens / 重复惩罚 repeat_penalty（请求级），以及 线程数 -t / 上下文长度 -c / Flash Attention（写入 `/etc/systemd/system/ayane-llm.service.d/override.conf` 并重启 llama-server 生效）和系统提示词；每次回答结束显示「⚡ X Token/s · 总计 N Token」（流式用 stream_options.include_usage 精确统计，缺失时前端按 delta 估算）；自动联网搜索只在明确需要实时/外部信息时触发（`_ai_need_web_search`），寒暄/创作/编程/概念解释不搜，前端「联网搜索」默认不勾选
  - **知识库 RAG**：AI 助手页勾选「知识库」后，先在本机文档（默认 `rag_dirs`：`/sas-ubuntu2/运维日志`、`/sas-ubuntu2/网站` 下的 md/txt，可配置）里做 BM25 风格检索（中英文二元组 + 词），把命中的最多 4 段参考资料（标题/来源/正文）注入系统提示词，回答时附「知识库引用」；索引存 `state/rag_index.json`，支持「重建知识库」；接口 `GET /api/ai/rag/status`、`POST /api/ai/rag/rebuild`、`POST /api/ai/rag/search {q, top_k}`，聊天载荷增加 `rag: true`
  - **Ayane-Chat-1.5B（蒸馏版，2027-01-02 更新）**：云端 teacher（deepseek-flash）生成 342 条高质量中文对话/知识/编程/运维 QA（`tools/ayane-distill-gen.py`，6 并发约 1 分钟），合并原有数据共 574 条 SFT；Qwen2.5-1.5B-Instruct 上 LoRA r=16/alpha=32 训练 150 步（loss 降至 ~1.6-2.0），q8_0 GGUF 覆盖 `Ayane-Chat-1.5B-q8_0.gguf`。对话完整流畅（问候/闲聊/写代码/科普），RAG 勾选时准确引用 5 条文档；CPU 约 8–9 tok/s（短答 2–4s，长答 20–40s）。
  - **Ayane-Chat-1.5B（初版，2027-01-02）**：底座 Qwen2.5-1.5B-Instruct，纯 PyTorch LoRA（r=16, alpha=32, 18.5M 可训练参数, 196 层注入, 236 条 SFT 数据含 28 条 Ayane-Chat 身份问答, 80 步）微调合并 → llama.cpp 转 Q8_0 GGUF（1.64GB）`Ayane-Chat-1.5B-q8_0.gguf`，CPU 约 8.8 tok/s；面板系统提示词设为「你是 Ayane-Chat，绫音自研的本地 AI 助手（不是 Qwen/阿里云）。回答简单用 markdown 模式。」；RAG 升级为 6 条参考×500 字并严格提示引用 [n]/不编造，llama-server `-c 4096` 提高本地上下文；旧 0.5B 已删除
  - **Ayane-Chat-0.5B（旧，可正常聊天的自研模型）**：基于 Qwen2.5-0.5B-Instruct 用纯 PyTorch LoRA（r=8, alpha=16, 4.4M 可训练参数，168 层注入）在 217 条 Ayane 数据（164 组运维 FAQ + 48 组云端生成的日常中文对话 + 身份样本）上微调 120 步并合并；`tools/ayane-sft-gen.py` 生成 SFT 数据、`tools/ayane-lora-train.py` 训练/合并；用 llama.cpp `convert_hf_to_gguf.py --outtype q8_0` 转出 `Ayane-Chat-0.5B-q8_0.gguf`（525MB），llama-server CPU 约 27–29 tok/s，可自由中文聊天并配合 RAG 引用本机文档（旧 3.7M Ayane-Tiny 固定 FAQ 模型已删除）
  - **Ayane-Tiny 自训 GPT-2 玩具/FAQ 实验**：`tools/ayane-tiny-train.py` 从零训练 ByteLevel-BPE + GPT-2 小模型（纯 PyTorch CPU）；`tools/ayane-tiny-gen-qa.py` 用云端 API 把运维日志/文档转成 164 组问答，`tools/ayane-tiny-train-chat-faq.py` 做 QA 记忆训练（注意 `GPT2LMHeadModel(input_ids=x, labels=x)`，内部已 shift，切勿再手动错位）；`tools/ayane-tiny-export-gguf.py` 自写 GGUF 导出（GPT-2 arch，tokenizer_pre=gpt-2，chat_template）。产物 `Ayane-Tiny-Chat-3.7M-f32.gguf`（3.7M 参数）放进 `/opt/ayane-llm/models`，面板可选：0.03~0.15s/次，可干净回答已训练覆盖的 FAQ（通用聊天能力有限）。面板对 ≤2048 上下文的本地模型自动裁剪提示词并按 3 token/字符保守估算，配合 `stop=[\n\nuser:, \nuser:]`、temperature=0.2、生成预算自动适配；本地 AI 支持「停止思考」按钮（AbortController → 后端关闭流 → llama-server cancel task）
  - 网页内设置：AI 助手页顶部「AI 设置（API / 提示词）」面板可随时修改并保存——本地 AI 地址、云端 API 地址、云端 API Key（回显为遮罩，留空保持不变或勾选清除）、默认模型、系统提示词（自定义角色提示词，联网搜索/深度思考指令仍自动追加），保存后写入服务器 `config.json`（保持 600 权限）并立即生效
  - 本地 llama-server 可用 `--api-key-file /etc/ayane-llm/api_key` 启用 Bearer 鉴权；对应面板「本地 API Key」（config `ai_api_key`，只回显遮罩，可更新/清除）
  - 接口：`GET /api/ai/settings`、`POST /api/ai/settings {local_base_url?, local_api_key?, clear_local_api_key?, cloud_base_url?, api_key?, clear_api_key?, model?, system_prompt?}`、`GET /api/ai/status`、`GET /api/ai/search?q=&limit=`、`POST /api/ai/chat {messages, model?, think?, search?}`、`POST /api/ai/chat/stream`；`config.json` 可配 `ai_base_url`（默认 `http://127.0.0.1:8080/v1`）、`ai_api_key`、`ai_model`、`ai_timeout`、`ai_search_results`、`ai_max_rounds`
- **安全守护（恶意脚本防护）**：`tools/ayane-script-guard.py`（零依赖 Python 守护，systemd 常驻，默认每 60 秒扫描）
  - WebShell 扫描：网站目录脚本文件（php/jsp/asp/py/sh…）命中一句话木马 / 命令执行 / 混淆解码等特征 → 告警并自动隔离
  - 临时目录监控：`/tmp` `/var/tmp` `/dev/shm` 中的脚本与可执行文件，命中下载执行（curl|sh）、反弹 shell、crontab 注入、挖矿特征等 → 告警并自动隔离
  - 持久化监控：cron / systemd 单元 / 启动脚本 / profile / authorized_keys 基线比对，新增或篡改 → 告警
  - 进程监控：临时目录运行的可执行进程、反弹 shell、常见挖矿进程名 → 告警
  - 面板「安全守护」页：守护状态、告警记录、隔离区（含 SHA-256）、立即扫描 / 清空告警（归档）
  - ClamAV：`clamav-freshclam` 保持病毒库更新，`ayane-clamav-scan.timer` 每天 04:30 用 `clamscan` 扫描网站目录与 MCSM 插件目录，命中文件移入隔离区
  - 接口：`GET /api/guard/status|alerts|quarantine`、`POST /api/guard/scan|clear`
- **FRP 穿透（frpc，多节点 / 多格式）**：
  - **多节点**：可新建多个节点（每个节点 = 一份独立配置文件 + 独立 frpc 进程 + 独立日志），同时连接不同的 FRPS 服务器、各自启停互不影响；
    默认节点沿用 `frpc_config` / `frpc_log`，新节点配置存于默认配置同目录的 `nodes/<id>.<ext>`、日志为 `ayane-frpc-<id>.log`；节点注册表在 `state/frp_nodes.json`
  - **多格式**：支持 `TOML`（推荐）、`INI`（旧版 frpc 格式）、`JSON`、`YAML`，新建节点时选择格式并自动生成对应模板；保存前统一用 `frpc verify -c` 校验（按节点格式），上一版自动备份为 `.bak`，文件权限 600
  - 在线编辑 / 上传配置文件、一键启动 / 停止 / 重启、查看每个节点的状态（PID、启动时间、运行时长、版本）与运行日志；frpc 以独立会话后台运行，面板重启后按状态文件自动接管
  - 接口：`GET /api/frp/nodes`、`GET /api/frp/status|config|log?id=`、`POST /api/frp/nodes/create|delete`、`POST /api/frp/action {id, action}`、`POST /api/frp/config {id, content}`（不带 `id` 时操作默认节点，兼容旧调用）

## 运行要求

- Linux（主要面向 Ubuntu / Debian），systemd
- Python **3.10+**（在 3.14 上开发和测试）
- 建议以 `root` 运行（读取 `/proc`、systemd、nftables、SMART、启停服务、以 root 管理文件等都需要权限）
- 可选外部命令（用到对应功能时才需要）：`nft`（海外拦截）、`smartctl`（硬盘温度，来自 smartmontools）、
  `docker`、`virsh`（libvirt）、`aria2c`（磁力/种子/HTTP 下载）、`amuled` + `amulecmd`（ed2k）、`apt-get`（更新）、
  `frpc`（FRP 穿透，默认 `/usr/local/bin/frpc`）
- 前端依赖已随仓库内置：`static/xterm.js`、`static/addon-fit.js`、`static/xterm.css`（xterm.js，MIT）

## 快速开始

```bash
# 1. 放到任意目录，例如 /opt/ayane-host-monitor
sudo mkdir -p /opt/ayane-host-monitor
sudo cp -r monitor.py ops.py index.html static config.example.json /opt/ayane-host-monitor/

# 2. 准备配置（必须修改密码，默认占位密码 change-me 会拒绝启动）
cd /opt/ayane-host-monitor
sudo cp config.example.json config.json
sudo chmod 600 config.json
sudo nano config.json

# 3. 安装 systemd 服务
sudo cp deploy/ayane-host-monitor.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ayane-host-monitor
# 浏览器打开 http://服务器IP:8099 ，输入 config.json 里的 username / password
```

> ⚠️ 面板使用 HTTP Basic 认证，默认是明文 HTTP。请务必**只在内网 / VPN 中使用**，
> 或放在 HTTPS 反向代理（Nginx/Caddy）后面，不要直接暴露到公网。

## 配置（`config.json`）

`config.json` 已在 `.gitignore` 中，不会被提交。所有字段都有默认值（见 `monitor.py` 的 `DEFAULT_CONFIG`）。

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `host` | `0.0.0.0` | 监听地址；只给反代用可设 `127.0.0.1` |
| `port` | `8099` | 监听端口 |
| `username` | `admin` | Basic 认证用户名（同时会被视为受保护的系统账号名） |
| `password` | `change-me` | Basic 认证密码；为 `change-me` 或空时拒绝启动 |
| `interval` | `2` | 采样间隔（秒） |
| `history_size` | `300` | 历史曲线保留点数 |
| `disk_mounts` | `[]` | 额外展示的数据盘挂载点，如 `["/data", "/mnt/disk2"]`；`/` 始终展示。这些挂载点同时加入受保护路径并参与自动纠错磁盘检查 |
| `watch_units` | `["docker","ssh","nginx","cron"]` | 总览中监控的 systemd 单元名 |
| `user_units` | `{}` | 需要以用户身份查询的用户级 systemd 单元，如 `{"alice": ["my-service"]}` |
| `protected_users` | `[]` | 额外受保护（不可锁定/删除/改密）的系统账号名 |
| `backup_base` | `/var/backups/ayane-db` | 数据库备份输出目录 |
| `backup_script` | `/usr/local/sbin/ayane-db-backup.py` | 外部备份脚本路径 |
| `backup_log` | `/var/log/ayane-db-backup.log` | 备份日志路径 |
| `frpc_bin` | `/usr/local/bin/frpc` | FRP 客户端可执行文件路径 |
| `frpc_config` | `/etc/ayane-frpc/frpc.toml` | frpc 配置文件路径（面板内编辑/上传；保存时自动备份为 `.bak`，权限 600） |
| `frpc_log` | `/var/log/ayane-frpc.log` | frpc 运行日志路径（stdout/stderr 追加写入） |

### 数据库备份面板约定（可选）

「数据库备份」标签页只是外部备份脚本的前端，约定如下：

- 脚本位于 `backup_script`，支持 `--quiet` 与 `--only=mysql,redis` 参数；
- 向 `backup_base` 写 `running.json`（`pid`、`done`、`total`、`current`、`current_id`、`items`）、
  `latest.json`（`ts`、`ok`、`total`、`succeeded`、`duration`、`total_size`、`items`）以及每次运行的
  `runs/<timestamp>.json`；
- 备份文件按类型放在 `backup_base/{mysql,redis,postgres,nats,sqlite}/` 子目录下；
- 不配置该脚本也不影响其它功能，面板只会显示「备份脚本不存在」。

## 开发与测试

仓库带了两套针对「类 SFTP 文件传输」的端到端测试：

```bash
# 1) 用一份测试配置在临时目录、临时端口起实例（测试脚本默认连 127.0.0.1:18099 / admin:test-pass-123）
mkdir -p /tmp/hmtest && cp -r monitor.py ops.py index.html static /tmp/hmtest/
cat > /tmp/hmtest/config.json <<'EOF'
{"host":"0.0.0.0","port":18099,"username":"admin","password":"test-pass-123","interval":5,"history_size":10}
EOF
(cd /tmp/hmtest && nohup python3 monitor.py >/tmp/hmtest/run.log 2>&1 </dev/null &)

# 2) 接口测试：分片上传 / 续传 / 409 偏移 / 取消 / 隐藏 .part / Range / 目录 zip 流 / 大文件下载 / 鉴权
python3 tests/test_sftp_api.py

# 3) 界面测试（无头 Edge + CDP，需要 Node 22+ 和 Microsoft Edge）：
#    双栏布局、选择文件上传、限速下暂停→继续并校验 SHA-256、拖放上传、文件夹上传、深浅主题、控制台错误
node tests/cdp_ui_test.mjs http://127.0.0.1:18099
```

测试账号与地址可通过环境变量 `HM_BASE`、`HM_USER`、`HM_PASS` 覆盖。

## 目录结构

```
monitor.py            入口与主 HTTP 服务：采样、总览快照、静态文件、Basic 认证、WebSocket 终端
ops.py                扩展能力：文件管理（含分片上传/流式下载/zip 流/链接下载）、用户、SSH、海外拦截、
                      服务、日志、更新、系统信息、自动纠错、数据库备份面板、FRP 客户端（frpc）管理
index.html            单页前端（内联样式 + 总览脚本）
static/ops.js         扩展面板前端（文件管理双栏传输、用户、SSH、拦截、服务、日志、更新、备份、FRP、纠错）
static/xterm*.js/css  网页终端用 xterm.js 及 addon-fit（MIT）
config.example.json   配置样例
deploy/               systemd 单元示例
tests/                接口测试（Python）+ 界面测试（Node + 无头 Edge CDP）
docs/                 README 截图
```

## 安全说明

- 面板以 root 权限运行，文件管理、服务启停、apt 升级、终端等操作等同于直接 root shell——请严格限制访问来源。
- 默认 HTTP Basic 认证为明文，**务必**走内网 / VPN 或 HTTPS 反代；建议在反代上再做一层访问控制。
- 首次启动前必须把 `config.json` 里的 `password` 改成强密码（仓库中没有任何默认可用密码）。
- 海外拦截会改写 nftables（表 `ayane_geo`）的 prerouting 规则，启用前请确认规则符合你的网络环境。
- 在线编辑/上传文件对系统内任意路径生效（受保护目录不可删除/重命名，但仍可在其中创建和编辑文件），请按生产运维工具对待。

## 第三方组件

- [xterm.js](https://xtermjs.org/) 与 `@xterm/addon-fit`（MIT License），已内置在 `static/`，用于网页 SSH 终端。

## License

[MIT](LICENSE) © 2026 NEXUS-desig
