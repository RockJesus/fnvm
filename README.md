<div align="center">
  <img src="assets/banner.svg" alt="FNVMac — fnOS / macOS on KVM / golden-image overlay clones" width="100%">
</div>

<p align="center"><a href="https://github.com/RockJesus/fnvm/releases/latest"><img src="https://img.shields.io/github/v/release/RockJesus/fnvm?style=for-the-badge&color=28f0ff&label=release" alt="release"></a> <a href="https://github.com/RockJesus/fnvm/releases"><img src="https://img.shields.io/github/downloads/RockJesus/fnvm/total?style=for-the-badge&color=ff3da6" alt="downloads"></a> <a href="https://github.com/RockJesus/fnvm"><img src="https://img.shields.io/badge/platform-fnOS%20%2F%20%E9%A3%9E%E7%89%9B-7b6bff?style=for-the-badge" alt="platform"></a> <a href="https://github.com/RockJesus/fnvm/tree/main/fn-vm-manager/app/server"><img src="https://img.shields.io/badge/python-3.x%20stdlib-28f0ff?style=for-the-badge" alt="python"></a> <a href="#许可"><img src="https://img.shields.io/badge/license-MIT-28f0ff?style=for-the-badge" alt="license"></a></p>

> **FNVMac** 是一个用于 **fnOS / 飞牛 OS** 的自托管 fnpk 应用：以 root 直连系统 libvirt，提供 macOS on KVM 虚拟机的 Web 管理界面。核心能力是**从只读黄金镜像派生 qcow2 overlay 独立副本** —— 不动原盘，秒级建副本。

<table align="center">
<tr>
<td align="center" width="180"><img src="assets/fnvm-logo.svg" alt="FNVMac neon glaze apple mark" width="150"><br><sub>原创釉面苹果标记 · 非 Apple 官方标识</sub></td>
<td>

<ul>
<li>后端：Python 3 标准库（<code>http.server</code> / <code>socketserver</code>），<strong>零第三方依赖</strong></li>
<li>前端：单文件静态 HTML，<strong>无构建步骤</strong></li>
<li>运行权限：<code>run-as: root</code>（<code>config/privilege</code>），需直连 libvirt</li>
<li>双通道：HTTP API（网关 <code>/app/FNVMac/</code> 或 <code>service_port=9012</code>）＋ CMD 文件通道</li>
</ul>

</td>
</tr>
</table>

---

<a id="toc"></a>

## 目录

[下载与 Releases](#下载与-releases) · [亮点](#亮点) · [快速开始](#快速开始) · [架构](#架构) · [overlay 派生流程](#overlay-派生流程) · [HTTP API](#http-api) · [CMD 通道](#cmd-通道) · [目录结构](#目录结构) · [安全与限制](#安全与限制) · [许可](#许可)

> **版本更新日志统一维护在 [GitHub Releases](https://github.com/RockJesus/fnvm/releases)**，本文件只保留静态技术文档与当前状态。

---

<a id="下载与-releases"></a>

## 下载与 Releases

<div align="center">

**[前往 Releases 下载最新版 .fpk](https://github.com/RockJesus/fnvm/releases/latest)** · [全部 Releases](https://github.com/RockJesus/fnvm/releases) · [Release Notes / 更新日志](https://github.com/RockJesus/fnvm/releases/latest)

</div>

从 1.8.0 起每个 Release 提供两个架构包，请按飞牛主机架构选择：

| 安装包 | manifest `platform` | 适用宿主 | macOS 支持 |
| --- | --- | --- | --- |
| `fnvm-<version>-x86.fpk` | `x86` | Intel / AMD（x86_64）飞牛 | macOS 26 Tahoe（x86_64）一键安装 |
| `fnvm-<version>-arm.fpk` | `arm` | ARM64 飞牛 | macOS 27（Apple Silicon `vmapple`）能力检测与入口，一键安装暂未开放，当前会明确提示不支持 |

```bash
# 自动解析最新版附件地址；会同时下载 x86 与 ARM 两个包，按需安装对应架构
curl -fLO "$(curl -fsSL https://api.github.com/repos/RockJesus/fnvm/releases/latest \
  | grep -o '"browser_download_url": *"[^"]*\.fpk"' | cut -d'"' -f4)"
md5sum fnvm-*.fpk        # macOS: md5 -q fnvm-*.fpk
```

安装包大小、MD5 与 manifest checksum 以对应 Release 的附件与说明为准；`manifest` 中的 `checksum` 恒等于 `md5(app.tgz)`。

历史版本仅有版本记录、不提供下载：这些旧包内模板注释含验证环境标识，未作为公开 asset 发布，请统一使用最新版。

---

<a id="亮点"></a>

## 亮点

| | 能力 | 说明 |
| --- | --- | --- |
| ▸ | **一键安装 macOS** | 内置 OpenCore 引导与苹果官方 Recovery 下载校验，可从 Recovery 在线安装或从黄金镜像派生；自动生成 SMBIOS，支持自定义 CPU / 内存（至少 8192 MB）/ 磁盘 / 存储目录，内置 NAT 网络无需配置网桥，并可勾选宿主 PCI、GPU 与 USB 直通 |
| ▸ | **黄金镜像只读派生** | `qemu-img create -f qcow2 -F qcow2 -b` 生成 overlay 副本盘，52GB 黄金镜像字节不变、不复制 |
| ▸ | **真实配置优先** | `virsh dumpxml <source>` 读源域真实 XML；读不到时用 `templates/macOS-golden.xml` 兜底 |
| ▸ | **自动改写 14 项** | UUID、MAC、NVRAM、VNC、`<serial>` 与 `<console>` 两处串口、磁盘路径、AppArmor / DAC 安全标签等 |
| ▸ | **双通道操作** | HTTP API 与 CMD 文件通道；无网关 token 时也能通过 `file ls` 回传结果 |
| ▸ | **macOS 能力自检** | 探测 QEMU 的 `applesmc` / `e1000-82545em` / Penryn 与 OVMF 固件，结果落盘缓存、查询毫秒级 |
| ▸ | **无缓存困扰** | 页面与 JSON 一律 `Cache-Control: no-store`，请求带版本戳，前后端版本不一致时提示 |
| ▸ | **内置 Web 控制台** | 随包附带 noVNC，后端自带 WebSocket→VNC 代理，浏览器里直接看画面、发键鼠，无需安装 websockify |
| ▸ | **快照与配置可见** | 列表显示 VNC / 串口端口，支持快照创建 / 回滚 / 删除，以及域 XML 在线编辑（先备份再 `define`） |
| ▸ | **屏幕预览** | 列表「预览」调 `virsh screenshot` 抓一帧 PNG，面板每 3 秒刷新；不想连控制台时先看一眼画面 |

**当前验证状态**：在飞牛 OS 的 QEMU / libvirt 环境上，黄金镜像保持只读、mtime 未变，overlay 副本一次 `define + start` 成功并与原域并行运行；`/api/capability` 返回 `macos_ready: true`。每次发布的具体验证结果见 [Releases](https://github.com/RockJesus/fnvm/releases/latest)。

---

<a id="快速开始"></a>

## 快速开始

### 构建安装包

```bash
bash fn-vm-manager/build.sh ./fnvm-1.9.3-x86.fpk x86   # x86 架构包，platform=x86
bash fn-vm-manager/build.sh ./fnvm-1.9.3-arm.fpk arm   # ARM 架构包，platform=arm，且不携带 x86_64 宿主 macserial
```

产物是 gzip tar，顶层为 `manifest`、`app.tgz`、`cmd`、`config`、`wizard`、`ICON*`；`manifest` 的 `checksum` 会被重写为 `md5(app.tgz)`，`platform` 按传入架构写入，并记录 `root:root` 属主与执行位，与 fnpack 产物格式一致。正式签名包由 fnpack 按同样的架构 manifest 分别产出。

### 安装到 fnOS

1. 旧版本（包名 `fnvm`）若已安装，先在应用中心卸载；卸载不会删除 `/vol1/@appdata/FNVMac` 数据目录（旧版目录 `/vol1/@appdata/fnvm` 按需迁移保留）
2. 手动安装下载得到的 `.fpk` 包；这是未签名的第三方包，需在应用中心确认包风险
3. 打开桌面图标，或用带登录态的网关地址 `/app/FNVMac/`

用 [fnos-cli](https://github.com/fnnas-labs/fnos-cli-skill) 也可以：

```bash
fnos-cli --profile home app uninstall fnvm --yes
fnos-cli --profile home app install-fpk ./FNVMac.fpk --volume-id 1 \
  --accept-package-risk <fingerprint> --yes
```

> `service_port = 9012`。9011 被 fnOS 官方「虚拟机工作站」占用，务必避开。
> 后端同时监听 Unix socket `app.sock`（网关入口）与 TCP 9012（局域网直连），任一通道失败均不影响另一条。
> 已安装的第三方手动包直接覆盖安装会被后端以 `10236` 拒绝，请先卸载。

验证：

```bash
curl http://<NAS>:9012/api/version      # {"ok": true, "version": "<当前版本>"}
curl http://<NAS>:9012/api/health       # virsh 可用性
```

### 把母机固化为黄金镜像

先在一台已装通、**关机**的母机上把系统盘拍平成独立黄金 qcow2，之后所有副本都从它派生：

```bash
curl -X POST -H 'Content-Type: application/json' \
  -d '{"source":"<母机域名或 UUID>","outdir":"/vol3/vm/macos","set_default":true}' \
  http://<NAS>:9012/api/vm/goldenize
```

- 源盘留空时自动选最大数据盘（排除 ESP / EFI / 引导 / 安装 / 恢复小盘）；也可用 `disk` 手动指定。
- `name` 自定义黄金文件名（默认 `<母机>-golden.qcow2`）；`compress:true` 走 `-c` 压缩。
- 固化在后台 `qemu-img convert` 拍平，任务进度走 `/api/transfer/status?task=`；成功后可设为默认黄金镜像并落盘持久化。
- 母机必须关机；目标路径限定 `/volN` 数据卷白名单，不覆盖已有黄金镜像，转换失败自动清理半截产物。

### 新建虚拟机

在「新建 macOS 虚拟机」表单填名称、内存、核数、磁盘大小与存储目录即可创建；后端在所选目录自动 `qemu-img create` 一块 qcow2 系统盘（已存在则复用、不覆盖已有数据），再 `virsh define` 注册域。

- **引导介质（可选）**：可挂自备 OpenCore / 安装盘 `.iso` / `.img` 作为光驱引导；留空则不挂光驱、从硬盘。路径可点「浏览…」在数据卷目录中点选，不必手填绝对路径。
- **网桥**：新建普通虚拟机时留空会自动选取宿主机首个真实网桥；一键安装 macOS 使用内置 NAT 网络，无需填写网桥。
- 存储目录与介质路径均限定 `/volN` 数据卷白名单；磁盘大小按数字+单位解析（纯数字按 GiB）。

### 派生一个副本

```bash
curl -X POST -H 'Content-Type: application/json' \
  -d '{"name":"macOS-test1","source":"<源域 UUID 或名称>","vnc_port":5901,"serial_port":4556,"start":true}' \
  http://<NAS>:9012/api/vm/clone-overlay
```

或向 `/vol1/@appdata/FNVMac/` 上传 `CMD_ov1_1.json`：

```json
{"op":"overlay","name":"macOS-cmd1","start":true}
```

### 用控制台连上虚拟机

在管理页点某个域的「控制台」，会在新标签页打开 `console.html?name=<域名称>`：

- 画面走 noVNC，连接地址由页面自动推导为 `ws://<同一主机>:9012/console?name=<域名称>`
- 标题左边的版本徽标直接显示后端 `/api/version` 报的版本；升级后页面一定换新（html/js/css 一律 `no-store`，列表页打开控制台也带版本号），不会出现"刷新了还是旧版"
- 后端从该域的 XML 里取 `<graphics type='vnc'>` 端口（只放行 5900–5999），与浏览器做 WebSocket ↔ `127.0.0.1:<port>` 的双向转发，因此**不需要**在 NAS 上另跑 websockify
- 工具栏提供 Ctrl+Alt+Del、自适应缩放开关与重连；VNC 若设了密码，会弹出输入框走 `credentialsrequired`
- 也可直接访问 `http://<NAS>:9012/console.html?name=<域名称>`，或用 `?ws=wss://...` 指向自己的反代地址

#### 控制台上的「显示器」菜单

工具栏右侧的下拉可以直接改**客机自己**的显示布局，改完立刻生效、无需重启：

| 选项 | 作用 |
| --- | --- |
| 主屏 → 实体屏 / 虚拟屏 | 把菜单栏与主屏切到直通显卡那块屏，或切回虚拟屏 |
| 虚拟屏 1280×800 / 1600×900 / 2560×1440 | 改虚拟屏分辨率（虚拟屏的帧缓冲越大，VNC 越吃 CPU） |

它只改客机的系统设置，不搬画面。要**看到**直通显卡那块屏，用下面的「画面」菜单。

前置条件只有一条：客机要能 SSH 登录。第一次使用会自动生成 FNVMac 的公钥，把错误信息里给出的那行 `echo ... >> ~/.ssh/authorized_keys` 在客机里执行一次即可；之后的域复用同一把钥匙。帮手程序 `dispctl` 会随第一次调用自动推送到客机 `/tmp`。

#### 控制台上的「画面」菜单：看直通显卡那块屏

QEMU 的 VNC 只有模拟显卡那一帧，直通 GPU 一接管就没人再写它，所以 VNC 必然是黑的。0.6.1 起改由**客机自己抓屏**：

- 工具栏「画面」下拉：`QEMU 显卡（VNC）`，或自动列出的每一块客机屏（如 `客机屏A · 1440×2560 竖屏（主屏）`、`客机屏B · 1280×800 横屏（副屏）`）
- 客机里的 `fnscr` 用 ScreenCaptureKit 建一条持久流（不是每帧截一次图），按目标宽度缩放到 JPEG，后端把 MJPEG 原样转给网页；画面静止时每 1.2 秒补发一帧，看起来不会"卡死"
- 鼠标（移动/左右中键/滚轮/拖拽）与键盘（字母数字标点走美式键盘的真实键码，功能键与 Cmd/Ctrl/Alt 组合键走 keycode）经后端用 CGEvent 按**该显示器的坐标系**注回客机——所以点 730 那块屏上的窗口，落点就是那块屏
- 画质档位把画面缩过（730 屏 1440 宽，标准档 1280、流畅档 900），点击坐标会在前端按显示器原生像素换算回去，不管选哪档都不会点偏
- 中文这类打不出来的字符：写进客机剪贴板再按 `Cmd+V` 粘上——所以控制台里打字会覆盖客机当前的剪贴板内容
- 连着敲的字会在前端攒 120ms 合并成一次请求，不会因为并发把字序打乱
- 触屏可用：按下即点击，按住拖动即拖拽
- 「画质」三档：流畅 / 标准 / 清晰（`maxw` 900/1280/1700、JPEG 质量 42/55/72、帧率 8/12/15），选择记在浏览器本地

客机侧需要两件东西，缺了控制台会提示：

1. **屏幕录制 + 辅助功能**授权：第一次抓帧时客机会弹「fnscr 正在请求…允许」，点允许；或在 系统设置 → 隐私与安全性 里勾上
2. 让它在后台常驻（可选但推荐）：把二进制放到 `/usr/local/bin/fnscr`，配一个 `RunAtLoad` + `KeepAlive` 的 LaunchAgent（`fnscr -p 9021`）。没配也没关系——后端会推一份到客机 `/tmp` 并在需要时拉起

> 换过 `fnscr` 二进制后如果还能看画面但**键鼠没反应**，去客机 `TCC.db` 把 `/usr/local/bin/fnscr` 几条记录的 `csreq` 置空（或直接在 系统设置 → 隐私与安全性 里把 fnscr 的辅助功能、屏幕录制重新勾一遍），再 `killall tccd`。原因是 TCC 的记录还绑着旧二进制的代码签名，注入会被静默丢弃。

对应接口：`GET /api/vm/<name>/screen`（显示器列表）、`GET /api/vm/<name>/screen-stream?id=&maxw=&q=&fps=`（MJPEG）、`POST /api/vm/<name>/screen-input`（`{"op":"move|click|dblclick|drag|scroll|text|key",...}`）。

列表里的「预览」是只读旁路：每 3 秒 `virsh screenshot` 抓一帧存到应用数据目录再返回 PNG，不占用 VNC 连接；要交互仍走「控制台」。

### 删除：只删定义，或连磁盘一起删

点「删除」会问两次：

1. 第一次确认要删这台虚拟机（域必须已关机或强停，运行中直接拒绝）
2. 第二次问「是否连磁盘一起删」——**取消 = 只删域定义，磁盘全部保留**；**确定 = 彻底删除**，此时还要手动输入域名确认

彻底删除（`POST /api/vm/<name>/purge`，body `{"confirm":"<域名>"}`）的闸门：

- 只删**这台域自己的**文件：`<disk>` 里的 `source file`（跳过 cdrom / floppy 这类只读介质）+ `<nvram>`
- 仍被其它域引用的文件**整体跳过**并在结果里列出来（黄金镜像挂在原域上，派生副本可以放心删）
- 黄金镜像本身、`/volN` 白名单之外的路径、非普通文件一律不碰
- 顺带清掉该域的预览图、XML 编辑备份，并关掉它的「外连」端口

删除结果会回一份清单：删了哪些文件、释放多少空间、哪些因为共用而保留。

### 列表只显示本应用创建的虚拟机

同一个 libvirt 里可能还有飞牛官方「虚拟机工作站」建的域，名字是随机串，以前会混在列表里。现在列表只显示**本应用管理**的域：

- 自己创建、派生副本的域自动纳入（`managed.json`，位于应用数据目录）
- 升级到 0.5.7 后第一次启动会做一次性迁移：域名以 `macOS-` 开头、或直接挂黄金镜像的域纳入管理（不改域 XML）
- 列表右上三态筛选：仅本应用创建（默认）/ 全部（含外部创建）/ 仅外部创建，对应 `GET /api/vms?filter=managed|all|external`（老链接 `?all=1` 等价于 `filter=all`，`?filter=xxx` 可直接深链）；响应带 `mode`、`hidden`、`managed_count`、`external_count`
- 外部域带「外部」标记，行首有复选框：勾几台点「批量纳入管理」一次搞定（`POST /api/vm/adopt`，body `{"names":[...]}`，单台失败不影响其它台），也可点该行「纳入管理」；`release` 只移出清单，域与磁盘都不动
- 删除域（`undefine` / `purge`）后自动移出清单

### 清理临时文件

「环境状态」卡片上的「清理临时文件」扫的是应用数据目录里的残留：

- 超过 1 小时的通道与诊断残留：`CMD_*` / `R_*` / `DIAG_*` / `RESULT_*` / `CLONE_*`
- 对应域已经不在的 `*-preview.png`、`*-edit.xml`、`*-before-edit.xml`

先给出清单与合计大小，确认后才删（`GET /api/cleanup` 扫描，`POST /api/cleanup {"apply":true}` 执行）。存活域的预览图与缓存不会被算进去。

### 用外部 VNC 客户端直连（飞牛「虚拟机工作站」建的域）

飞牛官方工作站建的域只用 unix socket（`<graphics type='vnc' socket='/var/run/vms/<域>.vnc.sock'>`），没有 TCP 端口，外部客户端连不上。点该行的「外连」，应用会在 5950–5999 里挑一个端口做 `TCP → unix socket` 转发（相当于内建 socat，不用 docker、不改域 XML，飞牛自己的控制台照旧可用）：

- 开启后 VNC 列显示 `socket · 5951`，此时用任意 VNC 客户端连 `<NAS>:5951`
- 端口映射持久化在应用数据目录 `vnc_relay.json`，应用重装/重启后自动恢复
- 外连端口默认只绑 `127.0.0.1`、来源策略 `loopback`（与主 API 同一套 `FNVM_TCP_POLICY`），本机与网关链路之外不可直连；需要局域网外部 VNC 客户端直连时，再用 `FNVM_BIND_ADDR=0.0.0.0` 放开监听、`FNVM_TCP_POLICY=lan` 放行私网，且该端口**无密码**，只在可信网络开启；不需要时再点一次「外连」关掉（`POST /api/vm/<name>/vnc-tcp {"port":0}`）
- 端口范围刻意避开 5900–5949，免得和域自己的 TCP VNC 撞车；已被别的域或系统进程占用会直接报错

> macOS 自带的「屏幕共享」连这类无认证 VNC 会先弹密码框；用 RealVNC Viewer / TigerVNC / Jump Desktop 或本应用内嵌控制台即可直接进画面。

> 控制台默认经飞牛网关同源 wss 进入（与主站同前缀 `/app/FNVMac/`），不依赖直连 9012；TCP 9012 仅作局域网兜底，默认绑回环。直连兜底线路若从 HTTPS 页面打开，新标签页里的 `ws://` 会被浏览器按混合内容拦截；此时用 `http://<NAS>:9012/` 打开管理页，或给 9012 套一层 TLS 反代后用 `?ws=` 指定 `wss://` 地址。

### 本地自测

```bash
python3 tests/selftest.py
```

用 `tests/mockbin/` 下的 virsh / qemu-img 桩完成：黄金镜像字节不变、派生 XML 改写、define/start 参数、幂等保护、CMD 分块回传、HTTP API 与缓存头、capability 缓存，以及域详情端口解析、生命周期动作、快照增删回滚、XML 编辑与名称一致性校验、`console.html` 与 noVNC 静态资源（含 JS MIME）、本地 mock VNC 上的 WebSocket 双向转发。不接触真机 NAS。

---

<a id="架构"></a>

## 架构

| 主题 | 说明 |
| --- | --- |
| 双通道 | `ThreadingTCPServer` 绑定 9012；`ThreadingUnixServer` 绑定 `app.sock` 供 `/app/FNVMac/` 网关转发 |
| iframe 缓存 | 页面与 JSON 一律 `Cache-Control: no-store`，请求带 `?v=<version>`，提供 `/api/version` 并在版本不一致时提示 |
| CMD 文件通道 | watchdog 轮询 `/vol1/@appdata/FNVMac/CMD_<cid>_1.json`，结果 base64url 分块写为 `R_<cid>_NNNofNNN_<chunk>.txt`，便于无网关 token 时通过 `file ls` 回传 |
| 能力自检 | `verify_macos_support.sh` 扫描 QEMU 候选，检测 `applesmc` / `e1000-82545em` / Penryn / OVMF，结论同时编码进 `RESULT_*.txt` 文件名 |
| 缓存 | 自检真机约 60 秒，结果写入 `capability_cache.json`（默认 TTL 6 小时，可用 `FNVM_CAP_TTL` 改）；缺失时后台计算并返回 `pending`，过期返回 `stale` 并后台刷新，`?refresh=1` 强制重测 |

---

<a id="overlay-派生流程"></a>

## overlay 派生流程

`POST /api/vm/clone-overlay`（或 CMD `{"op":"overlay"}`）：

1. `virsh dumpxml <source>` 读源域真实配置（读不到时用 `templates/macOS-golden.xml` 兜底）
2. `qemu-img create -f qcow2 -F qcow2 -b <golden>` 生成 overlay 副本，黄金镜像保持只读
3. 复制 NVRAM 与 esp / ins 小盘；改写 UUID、MAC、NVRAM 路径、VNC 端口、串口、磁盘路径
4. **把 VNC 端口钉死**：源域常是 `port='-1' autoport='yes'`（端口在启动那一刻才分配），派生时一并写成 `autoport='no'`，否则副本每次启动端口都会漂移，客户端和表单里的端口对不上
5. **改写安全标签与两处串口**：`<serial>` 与 `<console>` 端口一并替换；AppArmor 改 `type='none'`，DAC 改 `+0:+0` static `relabel='no'`（沿用源域 seclabel 会导致 libvirt 拒绝启动副本）
6. `virsh define`，可选 `start`

安全约束：所有外部命令 `shell=False`、VM 名与路径白名单（仅 `/volN/...`）、同名域或已存在 overlay 时拒绝覆盖（幂等）。

---

<a id="http-api"></a>

## HTTP API

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/version` `/api/config` `/api/health` | 版本、向导默认值、virsh 状态 |
| GET | `/api/vms` `/api/vm/<name>` | 域列表、单域信息；列表默认只含本应用管理的域，`?all=1` 返回全部并带 `managed` / `hidden` 标记 |
| GET | `/api/vm/<name>/detail` | 从域 XML 解析状态、VNC / 串口端口、UUID / MAC / 内存 / vCPU / 磁盘 |
| GET | `/api/vm/<name>/snapshots` | 快照列表与当前快照 |
| GET | `/api/vm/<name>/display` | 客机显示状态：`virtual` / `physical` 各自的分辨率、主屏与镜像标记，附 `guest_ip` |
| POST | `/api/vm/<name>/display` | `{"op":"refresh"}`、`{"op":"set","w":1280,"h":800}`、`{"op":"main","target":"real|qemu"}`；命令经 SSH 交给客机 `dispctl` 执行，返回执行明细与最新状态（镜像/取消镜像已在 0.6.5 摘除：直通显卡 + macOS 26 上会把 WindowServer 拖崩） |
| GET | `/api/vm/<name>/screen` | 客机屏幕列表：每块显示器的 `id` / 坐标 / 分辨率 / 是否主屏，附 `guest_ip` |
| GET | `/api/vm/<name>/screen-stream` | `?id=&maxw=&q=&fps=` 转客机 `fnscr` 的 MJPEG（`multipart/x-mixed-replace`），同源直出给网页 |
| POST | `/api/vm/<name>/screen-input` | `{"op":"move|down|up|click|dblclick|drag|scroll|text|key","x":..,"y":..,"btn":0|1|2,...}` 按该屏坐标用 CGEvent 注回客机 |
| GET | `/api/vm/<name>/xml` | 域当前定义（`virsh dumpxml` 原文） |
| GET | `/api/vm/<name>/preview` | `virsh screenshot` 抓一帧，返回 `image/png`（`no-store`）；域未运行或抓屏失败返回 503 |
| POST | `/api/vm/<name>/<action>` | `start` / `reboot` / `shutdown` / `destroy` / `suspend` / `resume`（列表每行都有对应按钮） |
| POST | `/api/vm/<name>/snapshot` | `{"op":"create|revert|delete","name":"..."}`；创建时按磁盘类型自动生成 `--diskspec`（qcow2 走 `internal`，raw 显式 `no`） |
| POST | `/api/vm/<name>/xml` | `{"xml":"..."}` 覆盖定义；先备份原 XML 再 `virsh define`，`<name>` 必须与目标域一致 |
| GET (升级) | `/console?name=<name>` | WebSocket → `127.0.0.1:<VNC 端口>` 双向转发，供 `console.html` 的 noVNC 使用 |
| GET | `/api/capability` | 自检结果（缓存）；`?refresh=1` 后台强制重测 |
| GET | `/api/templates` `/api/template/<name>` | 模板列表与内容 |
| POST | `/api/vm/create` | 由模板创建域定义 |
| POST | `/api/vm/goldenize` | 把关机母机固化为黄金 qcow2（支持 `source`/`disk`/`outdir`/`name`/`compress`/`set_default`）；后台 `qemu-img convert` 拍平，可设为默认黄金镜像 |
| GET | `/api/hardware` | 宿主机可直通硬件清单：PCI/GPU 设备、IOMMU 分组、USB 设备与占用/风险提示 |
| POST | `/api/vm/quick-install` | 一键安装 macOS：`mode=recovery\|golden`、`memory_mb`（≥ 8192）、`cores`、`disk_size`、`storage_dir`、`passthrough`、`start`；后台任务进度走 `/api/transfer/status?task=`，失败自动回滚本次产物 |
| POST | `/api/vm/clone-overlay` | 黄金镜像 overlay 派生（支持 `name`/`source`/`golden`/`outdir`/`vnc_port`/`serial_port`/`start`） |
| POST | `/api/vm/undefine` | 删除域定义 |
| POST | `/api/vm/<name>/purge` | `{"confirm":"<域名>"}` 彻底删除：先 undefine 再删本域磁盘与 NVRAM（共用盘 / 黄金镜像 / CDROM 跳过），返回已删清单、释放空间与保留原因 |
| POST | `/api/vm/<name>/adopt` `/api/vm/<name>/release` | 把外部创建的域纳入 / 移出本应用的管理清单（只改清单，不动域定义与磁盘） |
| POST | `/api/vm/adopt` | `{"names":["a","b"]}` 批量纳入管理，返回 `adopted` 与逐台 `failed`（最多 50 台） |
| GET | `/api/cleanup` | 扫描应用数据目录残留（过期 `CMD_*`/`R_*`、已消失域的预览图与 XML 备份） |
| POST | `/api/cleanup` | `{"apply":true}` 执行清理，返回删除数量与释放空间 |

---

<a id="cmd-通道"></a>

## CMD 通道

把 JSON 存成 `CMD_<cid>_1.json` 上传到 `/vol1/@appdata/FNVMac/`，watchdog 消费后把结果分块写成 `R_<cid>_*`：

- `vms` / `version` / `capabilities` / `domcap` / `net-list` / `pool-list`：预定义 virsh 查询
- `{"op":"virsh","args":[...]}`：白名单参数透传 virsh
- `{"op":"overlay",...}`：触发派生
- `{"op":"cat","path":"..."}` / `{"op":"write","path":"...","content":"..."}`：读写文本文件
- `{"op":"define","xml":"..."}` / `{"op":"start","name":"..."}`
- `{"op":"capability","refresh":true}`：查看自检缓存 / 触发后台重测

> `cat` 回传文本首行是 `$ cat <path>`，写回 XML 前需去掉首行，否则 `virsh define` 会报 `Start tag expected`。

---

<a id="目录结构"></a>

## 目录结构

```
assets/                   # banner、logo、应用图标源（透明底釉面苹果标记）
fn-vm-manager/            # fnpack 源码树（打包输入）
├── manifest              # 应用元数据；末尾 checksum 由 build.sh 自动重写
├── build.sh              # 离线打包脚本（复刻 fnpack 产物格式）
├── cmd/                  # 应用生命周期脚本（main / install / upgrade / uninstall / config）
├── config/               # privilege、resource
├── wizard/               # 安装向导与默认配置（overlay 派生默认值在此注入）
├── ICON.PNG / ICON_256.PNG
└── app/
    ├── ui/               # index.html、console.html、noVNC、config、图标
    │   └── novnc/        # 随包的 noVNC 运行时（rfb.js / websock / decoders / pako）
    └── server/
        ├── server.py     # HTTP API + CMD watchdog + overlay 派生逻辑
        ├── verify_macos_support.sh  # QEMU 能力自检脚本
        ├── assets/       # 客机侧助手：dispctl（显示布局）、fnscr（抓屏+注入，含 .c/.m 源码）
        └── templates/    # macOS-libvirt.xml、macOS-golden.xml、macOS.conf
tests/
├── selftest.py           # 端到端自测（mock virsh / qemu-img，不接触真机）
└── mockbin/              # virsh、qemu-img 测试桩
```

---

<a id="安全与限制"></a>

## 安全与限制

- 未签名第三方包，需 root 运行；生产使用前请审阅 `cmd/main` 与 `server.py`
- 向导默认值（黄金镜像路径、源域 UUID、VNC/串口端口）来自验证环境，部署前请按自己的环境修改 `wizard/config`
- 网关（Unix socket）入口校验 `X-Trim-Userid` 身份头，缺身份拒绝访问；写/管理接口要求管理员（`X-Trim-Isadmin=true`）。TCP 兜底通道按来源 IP 策略放行，默认 `loopback` 仅本机；**9012 与 relay 端口请勿暴露到公网**
- 控制台同样无独立鉴权：能访问 9012 就能连上任一域的 VNC（端口限制在 5900–5999 且只连 `127.0.0.1`）；请仅在可信局域网使用，或置于带认证的反向代理之后
- 「外连」5950–5999 relay 默认只绑 `127.0.0.1`、策略 `loopback`；一旦用 `FNVM_BIND_ADDR=0.0.0.0` + `FNVM_TCP_POLICY=lan` 放开到私网，该端口即**无密码** VNC 入口，等于把画面与键鼠交给任何能连到该端口的人；用完请关掉，不要把这段端口映射到公网
- 域 XML 编辑会直接 `virsh define` 覆盖定义，原定义仅备份到应用数据目录（`<域>-before-edit.xml`）；运行中的域需重启才生效
- 快照受 libvirt 限制：内部快照只支持 qcow2 盘。派生副本的 ESP / 安装盘是 raw，创建时逐盘声明 `snapshot=no`；但**运行中的域不允许跳过可写盘**，libvirt 会以 `must use snapshot mode 'internal'` 拒绝，此时接口会直接返回这条原因。纯 qcow2 磁盘的域（以及关机状态的域）可正常创建内部快照
- 回滚（`revert`）需要域处于关机状态，运行中的域请先 `destroy` / `shutdown`
- `capability_cache.json` 与 `RESULT_*`、`R_*` 落盘在应用数据目录，属于可读的诊断结果，不含凭据
- 后端对 TCP 端口绑定失败做非致命降级；桌面图标走 Unix socket，不受局域网端口影响
- `assets/fnvm-logo.svg` 是原创釉面质感概念标记，比例参考 Apple 官方苹果标记（咬口、叶子、宽高比），透明底只有苹果主体；与 Apple Inc. 无关，不表示任何官方认可或关联；macOS 虚拟化请遵循适用的许可条款

---

## 常见问题

### 应用中心下载时报「下载错误」，连到一个 IPv6 地址后提示 Network is unreachable

**触发环境**：纯 IPv4 网络（虚拟机 / 容器、路由器或防火墙拦截了 IPv6、运营商未下发 v6 前缀）。商店包源域名会同时解析出 IPv6 地址，本机 v6 不可达时，下载器优先尝试该 v6、失败后未回退 IPv4，安装包下载不下来。这是 fnOS 应用中心下载层在该网络环境下的兼容表现，与本应用安装包本身无关，同一网络下其它应用也可能遇到；双栈或 IPv6 出口可用的网络不受影响。

**可按顺序尝试**：

1. 把 NAS 网口 DNS 改为 IPv4 公共 DNS（如 `223.5.5.5` 或 `119.29.29.29`）后重试；
2. 在 NAS 网络设置或路由器上关闭 IPv6 后重试；
3. 直接从 [Releases](https://github.com/RockJesus/fnvm/releases/latest) 下载 `.fpk`，在应用中心手动安装，绕过商店在线下载。

手动安装若提示未签名 / 第三方包风险，按应用中心确认流程接受即可。

---

### 控制台一直「找不到客机 IP / SSH 连不上」，但客机显示器已经进桌面

**现象**：会话停在「开机中 / 未知」，`guest_ip` 为空，控制台、屏幕助手、显示布局都连不上客机；可直通显卡接的显示器上客机确实已进到桌面。

**先排除公钥授权**：后端提示里给出的 `echo '<公钥>' >> ~/.ssh/authorized_keys` 要在客机用户 `rock` 下执行过一次（见上面「显示器」菜单的前置条件）。

**公钥没问题仍拿不到 IP**，多为网卡是手工用裸 `qemu:arg` 注入的：域 XML 的 `qemu:commandline` 里挂了 `-netdev tap,...` + `-device vmxnet3/...`，libvirt 不把它识别成标准接口，`domifaddr` 报不到地址，XML 里也没有对应 `<interface>` 的 MAC 可去邻居表匹配，后端自然解析不到客机 IP。

**处理**：把这块网卡改成标准 libvirt 桥接接口——`<interface type='bridge'>`，`<source bridge='<网桥>'/>`，挂到 OVS 或 Linux 网桥上；改完需关机重启域才生效。本应用新建/派生模板默认是标准桥接接口（一键安装 macOS 模板使用内置 NAT 的 `user` 接口），此问题只出现在手工改过 commandline 网卡的旧域。

> 网卡修好、客机拿到局域网 IP 后，助手会自动 SSH 上去推送 `dispctl` / `fnscr`，无需手工部署。

---

<a id="许可"></a>

## 许可

本项目采用 MIT License，版权所有 © 2026 RockJesus，详见仓库根目录 `LICENSE`。

随包附带的第三方运行时各自保留原许可：

| 组件 | 位置 | 许可 |
| --- | --- | --- |
| noVNC | `fn-vm-manager/app/ui/novnc/` | MPL-2.0（见 `novnc/LICENSE.txt`） |
| pako | `fn-vm-manager/app/ui/novnc/vendor/pako/` | MIT（见同目录 `LICENSE`） |

<div align="center">
  <sub>FNVMac · macOS on KVM for fnOS · 更新日志见 <a href="https://github.com/RockJesus/fnvm/releases">GitHub Releases</a></sub>
</div>
