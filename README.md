# cf-tunnel-optimizer

独立的 Linux / Raspberry Pi Cloudflare Tunnel 连接观测工具。它默认只读，支持
QUIC、HTTP/2 和 `auto` 策略的实际连接监控、历史 JSONL、官方 endpoint 预检、协议
对比及本机回环 Web 页面。

> 当前版本是可运行的首个实现。它不会尝试预测 Cloudflare Anycast 的固定 POP，
> 不会通过 Hosts 把任意地址伪装成“香港”或“东京”，也不会默认变更任何 Tunnel。

## 能力边界

- 从 cloudflared 的 `ready`、`/diag/tunnel` 和 `/metrics` 读取实际连接。
- 以连接 `index` 关联诊断和 Prometheus label；cloudflared JSON 中省略的零值
  `index` / `protocol` 会按当前版本安全解释为 0 / HTTP/2，重复或不完整数据会
  被拒绝，绝不按数组顺序关联。
- QUIC 展示 smoothed/latest/min RTT、cwnd 和 QUIC 丢包。
- HTTP/2 只在目标 unit 是专用 `DynamicUser` cloudflared 时，通过 Linux
  `INET_DIAG` 读取其 7844/TCP 的 TCP_INFO；展示 RTT、min RTT（内核提供时）、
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
只更新最近一次预检，供 Web 展示。两个统计来源不会互相填补缺失值。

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

## 实验和回滚

监控服务没有 root 权限，Web 无写入入口。`deploy/guard.py` 是单独的 root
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