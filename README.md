# fnvm · 飞牛 OS 虚拟机管理（macOS on KVM）

一个用于 **fnOS / 飞牛 OS** 的自托管 fnpk 应用包：以 root 直连系统 libvirt/virsh，提供创建与管理 macOS on KVM 虚拟机的 Web 前端，核心能力是**基于只读黄金镜像派生 qcow2 overlay 独立副本**（不动原盘、秒级建副本）。

- 应用名：`fnvm`，当前版本 `0.4.3`
- 后端：Python 3 标准库（`http.server` / `socketserver`），无第三方依赖
- 前端：单文件静态 HTML，无构建步骤
- 运行权限：`run-as: root`（`config/privilege`），需要直连 libvirt

## 目录结构

```
fn-vm-manager/            # fnpack 源码树（打包输入）
├── manifest              # 应用元数据；末尾 checksum 由 build.sh 自动重写
├── build.sh              # 离线打包脚本（复刻 fnpack 1.2.3 产物格式）
├── cmd/                  # 应用生命周期脚本（main / install / upgrade / uninstall / config）
├── config/               # privilege、resource
├── wizard/               # 安装向导与默认配置（overlay 派生默认值在此注入）
├── ICON.PNG / ICON_256.PNG
└── app/
    ├── ui/               # index.html、config、图标
    └── server/
        ├── server.py     # HTTP API + CMD watchdog + overlay 派生逻辑
        ├── verify_macos_support.sh  # QEMU 能力自检脚本
        └── templates/    # macOS-libvirt.xml、macOS-golden.xml、macOS.conf
tests/
├── selftest.py           # 端到端自测（mock virsh / qemu-img，不接触真机）
└── mockbin/              # virsh、qemu-img 测试桩
```

## 快速开始

### 构建安装包

```bash
bash fn-vm-manager/build.sh fnvm-0.4.3.fpk
```

产物是 gzip tar，顶层为 `manifest`、`app.tgz`、`cmd`、`config`、`wizard`、`ICON*`，其中 `manifest` 的 `checksum` 会被重写为 `md5(app.tgz)`，并记录 `root:root` 属主与执行位，与 fnpack 产物格式一致。

### 下载与 Releases

预编译安装包发布在 [GitHub Releases](https://github.com/RockJesus/fnvm/releases)：

- 最新稳定版 [v0.4.3](https://github.com/RockJesus/fnvm/releases/tag/v0.4.3) 附带 `fnvm-0.4.3.fpk`（32,957 字节，MD5 `0526f4c33fab7151f882b7b6323d4ac0`，manifest checksum `2c20cac654ac81927c7073221cfeffff`）
- `v0.4.2` / `v0.4.1` / `v0.4.0` 为版本记录（不提供下载）：这些旧包内模板注释含验证环境标识，未作为公开 asset 发布，请统一使用 v0.4.3

```bash
curl -fLO https://github.com/RockJesus/fnvm/releases/download/v0.4.3/fnvm-0.4.3.fpk
md5sum fnvm-0.4.3.fpk   # macOS: md5 -q fnvm-0.4.3.fpk
```

### 安装到 fnOS

1. 应用中心卸载旧的 fnvm（卸载不会删除 `/vol1/@appdata/fnvm` 数据目录）
2. 手动安装 `fnvm-0.4.3.fpk`；这是未签名的第三方包，需在应用中心确认包风险
3. 打开桌面图标，或用带登录态的网关地址 `/app/fnvm/`

> `service_port = 9012`。9011 被 fnOS 官方「虚拟机工作站」占用，务必避开。
> 后端同时监听 Unix socket `app.sock`（网关入口）与 TCP 9012（局域网直连），任一通道失败均不影响另一条。

验证：

```bash
curl http://<NAS>:9012/api/version      # {"ok": true, "version": "0.4.3"}
curl http://<NAS>:9012/api/health       # virsh 可用性
```

### 本地自测

```bash
python3 tests/selftest.py
```

用 `tests/mockbin/` 下的 virsh / qemu-img 桩完成：黄金镜像字节不变、派生 XML 14 项改写、define/start 参数、幂等保护、CMD 分块回传、HTTP API 与缓存头、capability 缓存。不接触真机 NAS。

## 架构要点

| 主题 | 说明 |
| --- | --- |
| 双通道 | `ThreadingTCPServer` 绑定 9012；`ThreadingUnixServer` 绑定 `app.sock` 供 `/app/fnvm/` 网关转发 |
| iframe 缓存 | 页面与 JSON 一律 `Cache-Control: no-store`，请求带 `?v=<version>`，提供 `/api/version` 并在版本不一致时提示 |
| CMD 文件通道 | watchdog 轮询 `/vol1/@appdata/fnvm/CMD_<cid>_1.json`，结果 base64url 分块写为 `R_<cid>_NNNofNNN_<chunk>.txt`，便于无网关 token 时通过 `file ls` 回传（fnos-cli 场景） |
| 能力自检 | `verify_macos_support.sh` 扫描 QEMU 候选，检测 `isa-applesmc` / `e1000-82545em` / `Penryn` / OVMF，结论同时编码进 `RESULT_*.txt` 文件名 |
| 缓存（0.4.3） | 自检真机约 60 秒，结果写入 `capability_cache.json`（默认 TTL 6 小时，可用 `FNVM_CAP_TTL` 改），GET 秒回；缺失时后台计算并返回 `pending`，前端自动重试 |

## overlay 派生流程

`POST /api/vm/clone-overlay`（或 CMD `{"op":"overlay"}`）：

1. `virsh dumpxml <source>` 读源域真实配置（读不到时用 `templates/macOS-golden.xml` 兜底）
2. `qemu-img create -f qcow2 -F qcow2 -b <golden>` 生成 overlay 副本，黄金镜像保持只读
3. 复制 NVRAM 与 esp / ins 小盘；改写 UUID、MAC、NVRAM 路径、VNC 端口、串口、磁盘路径
4. **改写安全标签与两处串口**：`<serial>` 与 `<console>` 端口一并替换；AppArmor 改 `type='none'`，DAC 改 `+0:+0` static `relabel='no'`（沿用源域 seclabel 会导致 libvirt 拒绝启动副本）
5. `virsh define`，可选 `start`

安全约束：所有外部命令 `shell=False`、VM 名与路径白名单（仅 `/volN/...`）、同名域或已存在 overlay 时拒绝覆盖（幂等）。

## HTTP API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/version` `/api/config` `/api/health` | 版本、向导默认值、virsh 状态 |
| GET | `/api/vms` `/api/vm/<name>` | 域列表、单域信息 |
| GET | `/api/capability` | 自检结果（缓存）；`?refresh=1` 后台强制重测 |
| GET | `/api/templates` `/api/template/<name>` | 模板列表与内容 |
| POST | `/api/vm/create` | 由模板创建域定义 |
| POST | `/api/vm/clone-overlay` | 黄金镜像 overlay 派生（支持 `name`/`source`/`golden`/`outdir`/`vnc_port`/`serial_port`/`start`） |
| POST | `/api/vm/undefine` | 删除域定义 |

## CMD 通道命令

把 JSON 存成 `CMD_<cid>_1.json` 上传到 `/vol1/@appdata/fnvm/`，watchdog 消费后把结果分块写成 `R_<cid>_*`：

- `vms` / `version` / `capabilities` / `domcap` / `net-list` / `pool-list`：预定义 virsh 查询
- `{"op":"virsh","args":[...]}`：白名单参数透传 virsh
- `{"op":"overlay",...}`：触发派生
- `{"op":"cat","path":"..."}` / `{"op":"write","path":"...","content":"..."}`：读写文本文件
- `{"op":"define","xml":"..."}` / `{"op":"start","name":"..."}`
- `{"op":"capability","refresh":true}`：查看自检缓存 / 触发后台重测

## 版本历史

| 版本 | 内容 |
| --- | --- |
| 0.3.8 | 基线：CMD watchdog、DIAG 诊断、macOS 模板 |
| 0.4.0 | 黄金镜像 qcow2 overlay 派生 + 真机域 XML 固化模板 + CMD overlay 通道 + iframe 缓存根治 |
| 0.4.1 | 修复自检 30s 超时误报（120s + 探测合并 + applesmc 宽松匹配）；`service_port` 9011 → 9012 |
| 0.4.2 | 修复派生副本启动失败：seclabel 不再沿用源域、serial 与 console 端口一并改写 + 回归断言 |
| 0.4.3 | 自检结果落盘缓存 + 后台异步刷新，`/api/capability` 秒回、支持强制重测、CMD capability op |

## 真机验证记录（0.4.2 / 0.4.3）

在 QEMU 10.0.2 的飞牛 OS 上：黄金镜像 `tahoe-26-golden.qcow2`（52GB）保持只读、mtime 未变；派生副本 `macOS-cmd1`（VNC 5901 / 串口 4556）与 `macOS-cmd2`（5902 / 4557）均一次 define + start 成功，与原域并行运行；`/api/capability` 返回 `macos_ready: true`，标记 `RESULT_applesmc-YES_qemu2_e10001_penryn1_ovmf1.txt`。

0.4.3 缓存实测（9012 直连）：安装后立即请求返回 `pending: true`（预热线程在跑）耗时 **0.08s**；后台自检完成后 `capability_cache.json` 落盘，命中 `cached: true / age_sec: 17` 耗时 **0.068s**；`?refresh=1` 返回 `stale + refreshing` 同为 **0.068s**。相比 0.4.2 每次约 62 秒的同步阻塞，查询侧已是毫秒级。

## 安全与限制

- 未签名第三方包，需 root 运行；生产使用前请审阅 `cmd/main` 与 `server.py`
- 向导默认值（黄金镜像路径、源域 UUID、VNC/串口端口）来自验证环境，部署前请按自己的环境修改 `wizard/config`
- `capability_cache.json` 与 `RESULT_*`、`R_*` 落盘在应用数据目录，属于可读的诊断结果，不含凭据
- 后端对 TCP 端口绑定失败做非致命降级；桌面图标走 Unix socket，不受局域网端口影响

## 许可

暂未指定开源许可证；如需采用 MIT / GPL 等协议，请自行添加 LICENSE 文件。
