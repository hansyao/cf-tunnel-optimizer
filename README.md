# cf-tunnel-optimizer

独立的 Linux / Raspberry Pi Cloudflare Tunnel 连接观测工具。它默认只读，支持
QUIC、HTTP/2 和 `auto` 策略的实际连接监控、历史 JSONL、官方 endpoint 预检、协议
对比及本机回环 Web 页面。

> 使用 0.3.4 或更新版本，**不要部署 0.3.0–0.3.3**（旧版 root manager 协议不完整）。支持独立测试连接器、候选边缘 IP 评分和服务级受保护切换。它不会尝试预测 Cloudflare Anycast 的固定 POP，
> 不会通过 Hosts 把任意地址伪装成“香港”或“东京”，也不会默认变更任何 Tunnel。

## 能力边界

- 从 cloudflared 的 `ready`、`/diag/tunnel` 和 `/metrics` 读取实际连接。
- 以连接 `index` 关联诊断和 Prometheus label；cloudflared JSON 中省略的零值
  `index` / `protocol` 会按当前版本安全解释为 0 / HTTP/2，重复或不完整数据会
  被拒绝，绝不按数组顺序关联。
- QUIC 展示 smoothed/latest/min RTT、cwnd 和 QUIC 丢包。
- HTTP/2 只在目标 unit 是专用 `DynamicUser` cloudflared 时，通过 Linux
  `INET_DIAG` 读取其 7844/TCP 的 TCP_INFO；若 D-Bus 不可用，则要求 cgroup v2 单进程、动态 UID 正反映射和进程身份一致，无需 CAP_NET_ADMIN。展示 RTT、min RTT（内核提供时）、
  TCP 重传和拥塞窗口。无法读取时显示未知，不伪造 QUIC 丢包。
- 计数器只在同一 cloudflared 进程、同一协议、时间间隔 ≤180 秒且连接身份可
  关联时计算增量。重启、协议切换和 counter reset 会断开统计区间。
- 历史报告要求足够样本后才给分；小于 5 分的 QUIC / HTTP/2 差异显示为没有
  明确赢家。真实应用请求、SSE 中断、首 token 延迟仍需业务侧对照。
- Web 只绑定 `127.0.0.1`，没有登录层；不要把 20900 端口暴露出去。

## 构建和测试

主监控是 Rust（最低 1.89，已用 stable 1.100.1 验证），可选探针是 Go 1.27.4+
（使用 `golang.org/x/net/quic`）。测试及打包需要 Python 3.9+、GNU Make、Bash、tar、
coreutils；`make check` 需要 rustfmt、clippy、Node.js。目标机无需 Rust、Go 或 Node.js。
探针单独执行，使用 Cloudflare 官方 region1/region2 IPv4 和 probe SNI；它只做
7844/TCP TLS 和 QUIC 预检，不使用 Tunnel token，也不注册连接。

```bash
git clone https://github.com/hansyao/cf-tunnel-optimizer.git "$HOME/cf-tunnel-optimizer"
cd "$HOME/cf-tunnel-optimizer"
source "$HOME/.cargo/env"
rustup target add aarch64-unknown-linux-musl
make test
make check
make build    # 本机；只构建常驻二进制可以用 cargo build --locked --release
make package  # 包含 make arm64 和打包
```

`make arm64` 的结果是静态 ARM64 Linux 二进制，适合 Raspberry Pi 的 glibc 2.31；
musl 静态链接不依赖树莓派上的 glibc。`make check` 还会运行 Rust clippy、Go vet
和 shell 语法检查。

## 只读使用

在运行 cloudflared 的主机执行。以下假设已将本机架构的两个程序放在同一目录并加入 PATH。
指标端口默认是 `127.0.0.1:20888`。`--baseline` 是运维人员声明的原始策略，默认 unknown，
不是由当前连接推测的配置。`--unit` 用于读取本工具的运行时策略和 TCP_INFO。

```bash
cf-tunnel-optimizer status --metrics 127.0.0.1:20888 --unit cloudflared.service --baseline auto
cf-tunnel-optimizer doctor
cf-tunnel-optimizer serve --state "$HOME/state" --unit cloudflared.service --baseline auto --interval 30
# 同一主机的另一个终端
cf-tunnel-optimizer benchmark --protocol both --rounds 3 --state "$HOME/state" --save
cf-tunnel-optimizer report --state "$HOME/state" --compare --hours 24
cf-tunnel-optimizer report --state "$HOME/state" --protocol http2 --hours 168
cf-tunnel-optimizer plan --protocol http2 --minutes 30
```

`record` 追加 `samples-<UTC day>.jsonl`，保留约 30 天；文件和锁为 0600。`report`
读取历史并对 QUIC、HTTP/2 分开统计。若当前 service 不是独立的 DynamicUser
cloudflared，HTTP/2 TCP_INFO 仅显示 unavailable，不要求以 root 运行监控。

每次预检串行、间隔至少 1 秒、每次限时 5 秒、1–5 轮。`ok` 只统计已验证的 TLS
或 QUIC 握手，TCP 端点可能不协商 ALPN，不等于 HTTP/2 注册成功。每组至少 3 轮、
2 次成功才按握手通过率减去 P95、波动惩罚排名；不替代真实链路报告。`--save`
更新最近一次预检并按 UTC 日追加到 `benchmarks/probes-*.jsonl`（约 30 天），同目录并发写入被拒绝。
`alpn_ok` 统计成功协商目标 ALPN 的次数，与 `ok` 分列；窗口排名基于每次成功耗时而不是各批 P95 的平均值。
两个统计来源不会互相填补缺失值。

报告采用 nearest-rank 分位数。每种实际协议至少 30 个样本、900 秒有效区间、
30 个请求、80% RTT 覆盖率，且有注册计数，才计算启发式评分：满连接率百分数
减去 `min(P95毫秒/10,40)`、`min(错误比例×500,40)`、`min(每小时新注册×2,20)`。
无法归属、采集失败或损坏记录会阻止整个窗口的协议推荐。建议重复相同时段、
相近负载测试；分差不代表统计显著性。每个连接器使用独立状态目录。

官方 endpoint 范围来自 Cloudflare Tunnel firewall 文档，端口为 TCP/UDP 7844：

- `region1.v2.argotunnel.com`: 198.41.192.167、.67、.57、.107、.27、.7、.227、.47、.37、.77
- `region2.v2.argotunnel.com`: 198.41.200.13、.193、.33、.233、.53、.63、.113、.73、.43、.23

## 可选 Raspberry Pi 安装

仅限可信的 Debian arm64 + systemd ≥ 247 目标，需要 Python 3.9+、curl、CA 证书、
flock、已核验的 SSH 主机指纹及非交互 sudo。只在已构建并审阅的 optimizer 目录执行：

```bash
cd "$HOME/cf-tunnel-optimizer"
make package
PI_HOST=pi@raspberrypi.local deploy/pi-install.sh \
  target/aarch64-unknown-linux-musl/release/cf-tunnel-optimizer.tar.gz \
  cloudflared.service auto
ssh -N -L 127.0.0.1:20900:127.0.0.1:20900 pi@raspberrypi.local
```

可选安装脚本会创建独立的 `cf-tunnel-optimizer.service`、状态目录和 127.0.0.1
Web 端口；它不读取应用数据库、token 或账号，也不会修改 Tunnel 服务。包校验 SHA-256，
安装时拒绝采用意外的现存路径。打开 `http://127.0.0.1:20900/`。使用 systemd 部署后，
程序在 `/opt/cf-tunnel-optimizer`，状态目录为 `/var/lib/cf-tunnel-optimizer`，升级保留
`/etc/cf-tunnel-optimizer/monitor.env`。按需在目标机运行
`sudo /opt/cf-tunnel-optimizer/cf-tunnel-optimizer benchmark --protocol both --rounds 3 --state /var/lib/cf-tunnel-optimizer --save`。
停止监控使用 `sudo systemctl disable --now cf-tunnel-optimizer.service`。

## 可选独立测试连接器（0.2）

三个层次可以分别启用：基础监控、定时预检、独立测试对照。升级包**不会启动新定时器**，不会覆盖已有监控配置和历史。
预检不依赖第二条 Tunnel；执行 `sudo systemctl enable --now cf-tunnel-probe.timer` 后每小时的 05、35 分各执行一次三轮双协议预检，最久 14 分钟，不补跑。手动启动同一作业可用 `sudo systemctl start --no-block cf-tunnel-probe.service`。

测试对照使用两个独立的远程管理 Tunnel，均为四连接，生产指标固定 `127.0.0.1:20888`、测试 `127.0.0.1:20889`。不要复用同一 Tunnel 的第二枚凭据。先在 Cloudflare 控制台核对测试 Tunnel **无生产、业务和私网路由**；无需为链路对照发布网站。令牌不能证明远程路由安全，变更远程路由前必须停止自动化。目标机需 `/usr/bin/cloudflared` 支持 `--token-file`，且没有本地 cloudflared 配置。

在可信开发机从独立仓库运行（输入文件仅一枚测试令牌、当前用户持有且权限 0600）：

```bash
PI_HOST=pi@raspberrypi.local bash "$HOME/cf-tunnel-optimizer/deploy/pi-shadow.sh" < "$HOME/.config/cloudflared/test.token"
```

脚本只安装 `cf-tunnel-shadow.service`，通过 SSH stdin 单独配置 `/etc/cf-tunnel-shadow/tunnel.token`。不会启动或启用。升级或重新下发令牌必须先停止测试单元并恢复默认协议，重新下发会取消审批。启动时由 DynamicUser 在同一个 ExecStart 中检查 LoadCredential 里的批准身份、生产健康、独立 Tunnel ID 和端口，再 exec cloudflared。协议默认 HTTP/2。日志在该单元的 journal 内，不要公开完整日志。

在目标机**确认路由隔离后**，启用测试和双采集：

```bash
sudo python3 -I /opt/cf-tunnel-shadow/shadow.py approve --confirm-isolated-routes
sudo systemctl enable --now cf-tunnel-shadow.service
curl -fsS http://127.0.0.1:20889/ready
printf '%s\n' 'SHADOW_OPTIONS=--shadow-metrics 127.0.0.1:20889' | sudo install -m 0600 /dev/stdin /etc/cf-tunnel-optimizer/shadow.env
sudo systemctl restart cf-tunnel-optimizer.service
curl -fsS http://127.0.0.1:20900/api/shadow
```

单独运行 `serve` 可用 `--shadow-metrics 127.0.0.1:20889`。历史保存在状态目录下的 `shadow/`，`role=test`，未标识的旧记录属于生产。用 `report --shadow --compare` 查看对应状态目录的对照。两组各满 30 样本、900 秒有效区间、80% RTT 覆盖且有连续注册计数与抖动样本才有链路评分；用 `min(相邻 RTT 变化 P95 毫秒 / 2,40)` 替代流量错误惩罚，无请求也可评分。测试评分不与生产评分横比，不能推断业务吞吐或流式质量。两条链路独立采集；切换及首次观察到满连接后的 60 秒预热记录不参与评分。

### 定时轮换与恢复

仅在确认可中断测试连接、空闲且测试服务已就绪后，在目标机显式授权持续测试窗口。与下方生产实验策略完全无关。

```bash
printf '%s\n' '{"enabled":true,"maintenance":true}' | sudo install -m 0600 /dev/stdin /etc/cf-tunnel-optimizer/rotation.json
sudo systemctl enable --now cf-tunnel-watch.timer
# 可选：短时 QUIC 试运行，约 120 秒后看门狗恢复默认 HTTP/2
sudo python3 -I /opt/cf-tunnel-optimizer/rotate.py trial
# 确认恢复、无异常后再启用
sudo systemctl enable --now cf-tunnel-rotate.timer
systemctl list-timers 'cf-tunnel-*'
```

每小时 00、30 分按 UTC 半小时槽选择协议，每个 UTC 日交换先后次序。测试单元仅通过 `/run/cf-tunnel-rotation/protocol.env` 临时切到 QUIC；不改生产单元、drop-in、Hosts 或 DNS。每 30 秒检查未完成操作、连接健康和到期时间。独占锁、固定单元名、受管文件和 InvocationID 检查阻止并发及过期操作。恢复受生产健康与测试空闲保护，指标缺失、请求未排空、外部重启或文件冲突可延迟恢复；应检查 `cf-tunnel-watch.service` 和 `/var/log/cf-tunnel-optimizer/rotation.json`，不要盲删运行时文件。三次连续失败暂停，排障后手动归档该日志再恢复。系统重启自动清除运行时协议覆盖。

停用顺序（在无测试流量时）：

```bash
sudo systemctl disable --now cf-tunnel-rotate.timer cf-tunnel-probe.timer
printf '%s\n' '{"enabled":false,"maintenance":false}' | sudo install -m 0600 /dev/stdin /etc/cf-tunnel-optimizer/rotation.json
sudo python3 -I /opt/cf-tunnel-optimizer/rotate.py restore
sudo test ! -e /run/cf-tunnel-rotation/operation.json && sudo systemctl disable --now cf-tunnel-watch.timer
```

恢复成功后才可升级或停止测试服务。完全退回单监控，删除 `/etc/cf-tunnel-optimizer/shadow.env`，仅重启 `cf-tunnel-optimizer.service` 并停用 `cf-tunnel-shadow.service`。历史保留。所有 Web API 只读；`/api/automation` 显示 timers.target 的开机启用状态（不代表当前任务正在运行）和最近切换，`/api/shadow/report?hours=24`、`/api/probes?hours=24` 显示独立统计。

## 实验和回滚

### QuotaSail 可选集成（0.3）

0.3.4 的 `/api/capabilities` 使用 `api_version=2`。`/api/candidates` 和 `/api/shadow/candidates` 返回当前连接、逐 IP 握手分、`preview` 和 `recommended`。按最近 45 分钟内一批预检的原始耗时重算分数，要求 120 秒内的四条同协议连接，官方两区各两条，缺基线、混合协议、预热期、重复或非法输入均不推荐。每区取同协议全成功且至少三次握手的最高两项，QUIC 要求 ALPN。整组均分比当前高至少 5 分才能推荐；预检不代表业务提速。

安装只启用只读监控，不启用新定时器，不向应用授予 sudo，不使用 20901 或共享 token。0.3.0 用户需先停止并禁用旧 `cf-tunnel-edge-manager.service`，人工复核旧覆盖及恢复，归档旧 unit 和 `/etc/cf-tunnel-optimizer/manager.token`，再升级。不要覆盖或删除来源不明的文件。

切换控制仅支持单机 QuotaSail、生产 `quotasail-tunnel.service`、源站 8088 和已审批的隔离影子服务。先完成上一节配置。在测试连接器默认 HTTP/2 窗口、无在途请求、预检已完成时，保持 `/etc/cf-tunnel-optimizer/edge.json` 的 `enabled=false`，启动 `sudo systemctl start cf-tunnel-edge-manager.timer` 提供故障恢复，再执行 `sudo python3 -I /opt/cf-tunnel-optimizer/edge-manager.py shadow`。该命令只测试影子预览组，重启影子服务并检查四条实际注册，然后恢复。检查 `/var/log/cf-tunnel-optimizer/edge-switch.jsonl` 的 verified、restored 及无 `/run/cf-tunnel-optimizer-edge/pending.json` 后可停止此定时器。与生产协议实验互斥。

生产授权需另外配置 QuotaSail 优化构建的 `OPTIMIZER_AUTO_SWITCH=true`、启用上述 edge timer 并显式将 root 管理的 `edge.json` 设为 `{"enabled":true}`。定时器每分钟检查；每批至多试一次，冷却 15 分钟。production tick 会在申请生产 lease 前自动运行一次隔离 shadow preview，因此不要求测试用 `rotation.json` 开启；`rotation.json` 仍只控制独立测试轮换。实际推荐组必须先在影子验证并还原，再经本机 `/run/quotasail-maintenance/edge.sock` 双向进程身份检查、排空、主机锁、数据库阻断检查；仅 root oneshot 持有 `/run/lock/quotasail-manage.lock` 和受管文件写权限。只在 `/run` 为指定服务绑定临时 Hosts 并固定观测协议，不改全局 Hosts、DNS、Nginx 或路由。检查四连接完整集合、协议、本地及公网健康，失败回滚到先前配置。恢复失败或进程中断保留写前记录，下次定时器重新申请租约，文件冲突或缺失流量指标时拒绝强制覆盖。恢复仍受严格财务和流量保护，不能保证立即执行。

停用生产时先将 `edge.json` 的 `enabled` 改回 false，保留应用授权和定时器直到受管配置已恢复（也可执行 `sudo python3 -I /opt/cf-tunnel-optimizer/edge-manager.py rollback`）。确认无 pending.json、active.json 及运行时 drop-in 后再停用 timer 及应用授权。不要在切换或恢复中升级、撤销租约、启用旧版手工实验或改变路由。

监控服务没有 root 权限。Web 只提交经过管理员认证和审计的维护意图，不写受管文件、不重启服务；root edge-manager 仍是租约、策略、切换和回滚的唯一权威。`deploy/guard.py` 是单独的 root
guard，默认 `/etc/cf-tunnel-optimizer/experiment.json` 的 `enabled=false`，需运维
人员在 Pi 本地审阅并启用，且每次 apply 都需要 `--confirm-maintenance`。

实验规则：

1. 只允许 `auto`、`quic`、`http2`，5–60 分钟；Hosts 只允许官方清单中每个
   region 各两个地址，并且必须固定协议。
2. 检查目标 unit 为专用 DynamicUser、标准 `--metrics` + `--token-file`，拒绝
   既有 drop-in、环境文件、`--protocol`、`--post-quantum` 和本地 cloudflared
   配置冲突。
3. 实验前要求应用本地和公网健康且在途请求为 0，保存无 token 的 baseline，创建独立
   systemd 定时恢复和 watchdog。
4. 只写 `/run/systemd/system/<unit>.d/90-cf-tunnel-optimizer.conf`，不覆盖原始
   unit；健康失败、连接不完整、协议不符或定时器到期就删除该 drop-in、daemon
   reload、重启并健康检查。
5. Hosts 实验使用 `/run` 临时 overlay，恢复时若管理文件内容被人工改变则拒绝
   覆盖并要求人工处理。

生产建议顺序是 Auto 基线 → HTTP/2 只改协议的短时对照 → 重复时段对照 → 再考虑
Hosts。每次切换都可能中断流式请求，需维护窗口；后量子选项与 HTTP/2 不混用。

仅当管理员确认维护窗口、已停止接入新流量并人工核对计费与长请求全部结束后，
在目标机配置 `unit`、`hostname`、`origin_port`、`health_path`。健康检查要求本地
HTTP 和公网 HTTPS 都返回 200、JSON `status` 为 `ok`。`enabled` 需设为 `true`，
`allow_hosts` 默认 `false`。只支持标准 `127.0.0.1:20888` 和至少四条连接的服务。
管理员可用 `sudo /opt/cf-tunnel-optimizer/cf-tunnel-optimizer apply-experimental --protocol http2 --minutes 30 --confirm-maintenance`
发起限时实验；同一程序的 `rollback` 或 `reset` 子命令可提前恢复。恢复不会等待
现有流量排空。仅在原配置没有覆盖时允许实验，备份记录此前覆盖不存在及脱敏快照，
不复制凭据。系统重启会自动清除运行时覆盖。若有人改写托管文件，保护器拒绝删除，
必须人工核对。事件在 `/var/log/cf-tunnel-optimizer/experiments.jsonl`，备份在
`/var/backups/cf-tunnel-optimizer`。实验数据不同于内置的性能基准，需另用 `report` 比较。

## 参考

- [Cloudflare Tunnel run parameters](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/cloudflared-parameters/run-parameters/)：`--protocol auto|quic|http2`、
  `TUNNEL_TRANSPORT_PROTOCOL`
- [Cloudflare Tunnel firewall](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/tunnel-with-firewall/)：7844 TCP/UDP、region endpoint 清单和 SNI
- [cloudflared 2026.12.0](https://github.com/cloudflare/cloudflared/blob/2026.12.0/connection/protocol.go)：`h2.cftunnel.com`、`quic.cftunnel.com`、
  `probe.cftunnel.com`、`argotunnel`

代码采用 MIT 许可证。探针仅对预检主机使用 Cloudflare 公布的 [ECC](https://developers.cloudflare.com/ssl/static/origin_ca_ecc_root.pem) 和 [RSA](https://developers.cloudflare.com/ssl/static/origin_ca_rsa_root.pem) 公共 CA 证书，不修改系统信任库。非 Cloudflare 官方项目。