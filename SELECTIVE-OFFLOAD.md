# Bandix Plus 选择性卸载与 conntrack 统计

本分支在 Bandix Plus 0.1.3 上增加两项可选功能，核心版本标识为 `0.1.3-offload.2`。
Rust 核心源码位于 `source/`，上游提交记录在 `source/UPSTREAM.md`。
配套 LuCI 位于 `tzjjzzz/luci-app-bandix-plus` 的同名 `feature/selective-offload` 分支。
当前构建产物针对 `aarch64-unknown-linux-musl`。此功能分支的软件包依赖限定为 aarch64，二进制来自本仓库预发布 `v0.1.3-offload.2`，Makefile 固定其 SHA256。

## 设置

LuCI 的 Bandix Plus 设置页增加以下选项。

- **自动排除限速流量的卸载**，默认关闭。复用核心当前生效的限速策略，涵盖设备限速、接口共享限速、接口下设备默认限速和定时规则。接口共享限速会排除整个接口及其地址段，设备策略会按 MAC 解析邻居 IPv4 和 IPv6 地址。
- **使用 conntrack 统计的接口**，默认留空。选中的客户端接口统一使用 conntrack 累计字节差值，其余接口沿用 eBPF。限速执行继续使用已有 eBPF 逻辑。
- **conntrack 采样周期**，默认 2 秒，可选 1、2、5 秒。一个工作线程持有 Netlink socket，同时接收连接事件和定期查询。连接结束时处理 DESTROY 的最终计数。conntrack 派生速率用 5 秒滑动累计字节窗口计算，以平滑 PPE 延迟回写。累计字节仍使用精确差值。

当前网络的推荐设置为开启自动排除，将 `br-lan` 选入 conntrack 统计接口，`guest` 保持原统计方式。现有的限速数值保留，由原有策略页面编辑。

设置也可通过 UCI 修改。

```sh
uci set bandix_plus.general.auto_no_offload='1'
uci -q delete bandix_plus.general.conntrack_iface
uci add_list bandix_plus.general.conntrack_iface='br-lan'
uci set bandix_plus.general.conntrack_interval='2'
uci commit bandix_plus
/etc/init.d/bandix-plus restart
```

## 防火墙处理

核心每 5 秒检查 `fw4` 的 forward 链，覆盖 inet、bridge、ip、ip6 表族中存在的对应表。它把现有 flow add 表达式转到带有归属标记的辅助链，并保留原规则的匹配条件。匹配限速对象时从辅助链返回，后续防火墙规则继续执行。

fw4 reload 或 OpenClash 重建这些规则后，下一次检查会重新应用排除。刚被排除的地址会定向删除旧 conntrack 连接，设备连接需要重建。这也发生在防火墙重新允许卸载后恢复排除的情形。规则恢复存在最多约 5 秒的检查间隔，以及命令执行耗时。

正常停止服务会恢复由本服务替换的 flow add 表达式并移除自己拥有的规则。强制终止留下的规则可由下一次启动识别并处理。默认关闭时会执行一次遗留规则清理。

## 统计口径与运行状态

conntrack 统计覆盖受连接跟踪的 IP 流量。硬件卸载驱动需要持续回写计数，设备归属依赖客户端接口的邻居地址信息。IPv4、IPv6、NAT 的两个方向分别处理，连接 ID、zone 和双向元组一起用于去重。

首次查询会为已有连接建立基线。历史累计沿用 Bandix Plus 的持久化机制，停机期间的流量存在采集空窗。硬件计数回写和查询各自具有时间间隔，速率图可能呈现阶梯变化。它与 eBPF 原统计的链路层字节口径也可能存在差异。

Netlink 接收溢出、查询超时和缺少计数器会在状态接口体现。溢出后会重新查询存活连接，丢失的已结束连接可能造成少计。查询超时会重新建立 socket。

```sh
wget -qO- http://127.0.0.1:8787/api/collection_status
sysctl net.netfilter.nf_conntrack_acct
nft list chain inet fw4 forward
nft list chain inet fw4 bxp_gate_ft
logread -e bandix-plus
```

启用前需要 `net.netfilter.nf_conntrack_acct=1`。旧连接可能缺少计数器，需在启用记账后重建。

## 验证范围

CI 运行 `46276640811` 已通过 97 项核心单元测试和 2 项隔离网络命名空间测试，并成功编译 aarch64 musl 二进制。命名空间测试覆盖 nft 规则创建与恢复，以及真实 Netlink 查询和 DESTROY 事件。LuCI 分支运行 `46249274751` 已通过 10 项设置校验、RPC 注册和刷新逻辑测试。后端 APK 构建待运行。LuCI APK 构建运行 `46253087310` 已通过。新版核心二进制 SHA256 为 `87a54f01ef2f22c298a4cf12235a011e9ac13b3e3556e1c5855ae0b1becd8a77`，已验证 aarch64 musl 构建。路由器加载尚待验证。

IPQ50xx 的 PPE、nss-wifi、OpenClash 并存场景仍需在路由器上验收。检查 guest 的 TCP 与 UDP 双向限速、LAN 的 HW_OFFLOAD 保留、固件防火墙重载后的恢复，以及持续下载时 conntrack 计数是否增长。CPU 和内存占用需要在该路由器的实际连接量下测量。

## 构建

`.github/workflows/offload.yml` 包含固定工具链、Linux 测试和 aarch64 交叉编译命令。软件包 Makefile 对应本分支测试产物，配套 LuCI 需要从同名分支获取。

```sh
make package/bandix-plus/compile V=s
make package/luci-app-bandix-plus/compile V=s
```

在导入这两个分支的软件包目录并完成 feeds 配置后，于固件源码根目录运行上述命令。产物格式由固件构建系统决定，支持使用 apk 的固件构建流程。

## APK 升级

后端安装包待新版本 CI 发布，目标预发布为 `v0.1.3-offload.2`，包版本为 `bandix-plus-0.1.3-r3.apk`，架构为 `aarch64_cortex-a53`。
APK SHA256 为 `c1f365cdf6d0cf3fbed9ad1893bbf2e029de9713fc4c25a86cfda89002465df2`。
包内含核心程序、procd 启动脚本、UCI 配置和补齐默认值的升级脚本。新增功能默认关闭。

在路由器执行以下命令。此包使用 CI 构建密钥签名，安装时使用 `--allow-untrusted`，下载后先验证发布页提供的 SHA256SUMS-APK。

```sh
(
    cd /tmp || exit 1
    wget -O bandix-plus-0.1.3-r3.apk 'https://github.com/tzjjzzz/openwrt-bandix-plus/releases/download/v0.1.3-offload.2/bandix-plus-0.1.3-r3.apk' || exit 1
    printf '%s  %s\n' 'c1f365cdf6d0cf3fbed9ad1893bbf2e029de9713fc4c25a86cfda89002465df2' 'bandix-plus-0.1.3-r3.apk' | sha256sum -c - || exit 1
    apk add --allow-untrusted /tmp/bandix-plus-0.1.3-r3.apk || exit 1
    /etc/init.d/bandix-plus restart
)
```

升级后确认版本及状态接口。

```sh
apk list --installed 'bandix-plus'
PORT="$(uci -q get bandix_plus.general.port)"
wget -qO- "http://127.0.0.1:${PORT:-8787}/api/collection_status"
echo
```

配套 LuCI 安装包在 `tzjjzzz/luci-app-bandix-plus` 的预发布 `v0.1.3-r3-offload.1`。
