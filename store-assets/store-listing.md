# FNVMac 应用中心上架素材

> 供 fnOS 开发者后台（developer.fnnas.com）填写应用信息时直接取用。版本基线 v0.12.24，平台 x86。
> 截图见同目录 `01-…07-*.png`。

## 一、后台身份信息（manifest 对照）

| 后台字段 | 值 | 说明 |
| --- | --- | --- |
| 应用标识 appname | `FNVMac` | 安装后系统识别身份，不可改；网关前缀 `/app/FNVMac`、安装/数据目录名与之一致 |
| 显示名称 display_name | FNVMac 虚拟机 | 应用中心与桌面入口显示名 |
| 当前版本 version | 0.12.24 | 每次升级必须递增（段内 ≤9，进位规则见仓库偏好） |
| 平台 platform | x86 | 含 x86_64 客机助手二进制，且 KVM 虚拟化场景面向 x86 设备 |
| 来源 source | thirdparty | 第三方应用 |
| 维护者 maintainer | RockJesus | |
| 维护者主页 maintainer_url | https://github.com/RockJesus/fnvm | |
| 服务端口 service_port | 9012 | 已避开官方「虚拟机工作站」占用的 9011 |
| 最低系统版本 os_min_version | 1.1.3100 | 大陆 fnOS 统一网关最低要求；0.12.23 首版声明 1.0.0 被驳回，0.12.24 提升至 1.1.3100 |
| 依赖应用 install_dep_apps | （无） | 后端 Python 纯标准库、零第三方依赖，不声明运行时依赖 |

## 二、一句话简介（列表短描述）

面向 fnOS 的 macOS on KVM 虚拟机 Web 管理工具：黄金镜像只读派生副本、内置网页控制台、快照备份、体检自愈与告警推送，浏览器里一屏管理虚拟机。

## 三、长介绍（应用详情页 / manifest desc，HTML）

<p>FNVMac 是运行在 fnOS 上的自托管虚拟机管理应用，通过系统 libvirt/virsh 管理 macOS on KVM 虚拟机，提供一套浏览器内完成的图形化操作界面。</p>
<p><b>核心能力：</b></p>
<ul>
<li><b>黄金镜像只读派生</b>：基于只读黄金镜像生成 qcow2 overlay 独立副本，原盘字节不变、不整盘复制，秒级建副本；自动改写 UUID、MAC、NVRAM、VNC 与串口端口、磁盘路径与安全标签。</li>
<li><b>网页控制台</b>：随包内置 noVNC，后端自带 WebSocket↔VNC 转发，浏览器直接看画面、发键鼠；支持 QEMU 虚拟屏与客机直采屏切换、三档画质、自适应缩放、Ctrl+Alt+Del。</li>
<li><b>生命周期管理</b>：开机、重启、关机、强停、暂停、恢复、恢复桌面、快照创建/回滚/删除、域 XML 在线编辑（先备份再 define）。</li>
<li><b>备份与迁移</b>：整机（含磁盘）或仅配置导出包，支持从备份导入重建、覆盖同名域前自动备份 XML；可配置定时导出与保留份数。</li>
<li><b>体检与自愈</b>：逐台体检健康度、网络、磁盘余量与后备链；可开启自动自愈，卡住的机器按计划接手修复，全过程留修复记录。</li>
<li><b>告警推送</b>：支持企业微信群机器人、钉钉群机器人、Home Assistant 与通用 Webhook，可按级别路由、设静默时段、失败重试并记录推送历史。</li>
<li><b>总览大屏</b>：只读投屏看板，汇总运行台数、今日修复、剩余空间、自愈状态与最近告警，每 10 秒自刷。</li>
</ul>
<p>后端为 Python 3 标准库实现，零第三方依赖；前端为原生静态页面，无构建步骤。</p>

## 四、建议分类 / 标签

- 主分类：**系统工具 / 虚拟化 / 虚拟机管理**（以后台实际可选类目为准）
- 标签：虚拟化、KVM、虚拟机、macOS、libvirt、Web 控制台、备份、监控告警

## 五、权限与隐私说明（审核重点）

> 应用以 root 运行（`config/privilege` 声明 `run-as: root`），原因是必须直连系统 libvirt/virsh 管理虚拟机定义与磁盘。

| 权限 / 资源 | 用途 |
| --- | --- |
| root 权限 | 直连 libvirtd、执行 virsh 生命周期操作、读写虚拟机磁盘与镜像目录 |
| 存储卷读写（/volN/…） | 存放派生副本磁盘、NVRAM、导出包、快照与配置备份；路径受 `/volN` 白名单与普通文件校验约束 |
| 监听本地端口 9012 + Unix socket | Web 管理接口；桌面入口走系统网关 Unix socket；TCP 端口默认仅监听本机回环，不对外暴露 |
| 向客机发起 SSH | 用于客机显示布局调整与屏幕采集助手（dispctl / fnscr）的首次部署与状态读取 |

**隐私与安全边界（需在详情页如实说明）：**
- **鉴权与访问边界**：网关（Unix socket）入口校验 `X-Trim-Userid` 身份头，缺身份一律拒绝访问；写/管理接口要求管理员（`X-Trim-Isadmin=true`）；独立 TCP 9012 与 VNC relay 默认只绑 `127.0.0.1`、策略默认 loopback，仅本机可达，局域网/外部源 IP 连接被内核拒绝（`FNVM_BIND_ADDR=0.0.0.0`、`FNVM_TCP_POLICY=lan` 可按需放开，0.12.21）；控制台 WebSocket 经网关同源 wss 进入，不依赖直连 9012。
- **文件路径边界**：导入包、导入/派生输出目录、黄金镜像、导出目录等路径先 abspath 规范化、再 realpath 解析符号链接双重复核，结果仍须落在 `/volN` 数据卷白名单内，阻断目录穿越与符号链接逃逸（0.12.19）。
- **虚拟机直连端口收窄**：新建/派生/导入域的 QEMU VNC、串口 TCP 与 SSH hostfwd 绑定地址统一为 `127.0.0.1`，外部独立 VNC 客户端与 SSH 不再能旁路应用鉴权直连客机；网页控制台与后端连接均走本机回环，不受影响（0.12.20）。
- 应用数据保存在应用数据目录 `@appdata/FNVMac/`，不含凭据；升级、卸载默认保留该目录（旧 `@appdata/fnvm/` 目录按需迁移保留）。
- 应用管理的是 KVM 虚拟机及其配置；macOS 虚拟化请遵循适用的许可条款。应用图标为原创概念标记，与 Apple Inc. 无关。
- 随包附带的第三方运行时（noVNC MPL-2.0、pako MIT）保留各自原许可。

## 六、截图与卖点对照（同目录）

| 文件 | 页面 | 展示卖点 |
| --- | --- | --- |
| `01-overview.png` | 概览 | 四宫格总览（台数/运行中/导出包/体检结论）、一眼看懂四条结论、环境状态 |
| `02-vm-list.png` | 虚拟机列表 | 状态三态点、VNC/串口端口、磁盘实占/虚拟、体检结论、归属与状态筛选、搜索 |
| `03-vm-actions.png` | 更多操作菜单 | 一键修复、重启/关机/强停/暂停/恢复、恢复桌面、预览；不适用项按状态置灰并给原因 |
| `04-add-vm.png` | 添加机器 | 备份导入 + 新建 macOS 表单（名称/内存/核数/磁盘/网桥），高级项折叠收起 |
| `05-backup.png` | 备份与导入 | 整机/仅配置导出、压缩、导出包列表与剩余空间、定时导出入口 |
| `06-settings.png` | 告警推送设置 | 渠道管理、级别路由、静默时段、静默补发、推送记录；自愈/巡检等收进高级折叠 |
| `07-wall.png` | 总览大屏 | 投屏看板：运行台数、今日修复、剩余空间、自愈状态、近 14 天修复、最近告警 |

> 说明：控制台页（VNC/客机屏画面）在无头后台环境下帧流不合成、截图为黑屏，未纳入素材；真实局域网环境下控制台画面正常。正式提交前建议在一台真机局域网内补一张控制台画面截图。

## 七、上架前合规状态（实测结论）

### 已就绪
- **开发者证书已签发**：开发者 ID `dev_de27bc5a31`，证书 ID `3654139815`，CA「fnOS App Center CA」，有效期至 2027-12-23；`.key/.crt` 已本地导入 fnpack，公钥指纹配套校验一致。
- **签名打包链路已跑通**：官方 fnpack 1.3.4（Linux x86）`build` 直接读 `fn-vm-manager/` 目录出包，产物带 `META-INF/signature.json`（RSA-SHA256）、`checksums.json`、`developer.crt`；可执行位、LICENSE 均保留。以后正式发版改用 `fnpack build`，旧 `build.sh` 仅作未签名兜底。
- **素材**：图标（64/256）、7 张真机截图、文案与权限说明见本文件。

### 硬阻塞（必须先解决，否则审核会被拒）
1. **root 运行不可上架（实测：常规降权不可行，官方同类应用同形态 root 常驻）**。官方 FAQ 明确——「配置 run-as=root，或 Web 服务、后台监听进程长期以 root 运行的应用不能上架」；权限文档给的标准非 root 路径是 `run-as=package` + `join-groups`。真机（fn.rockjesus.cn）2026-12-24 复核降权可行性，**结论是不能改成包用户运行**：
   - libvirt system socket `/var/run/libvirt/libvirt-sock` 为 0666 root:root，层面对全员开放；但 polkit `org.libvirt.unix.manage` 三条默认全为 `auth_admin_keep`（`/usr/share/polkit-1/actions/org.libvirt.unix.policy`），`/etc/polkit-1/rules.d/` 为空、无自定义豁免；libvirt/kvm 用户组虽存在且 `/usr/share/polkit-1/rules.d/60-libvirt.rules` 对 libvirt 组成员免密 manage，但本机该组成员为空，专用包用户非管理员、非登录会话，`join-groups` 附加系统组无法取得免密管理授权。define/start/destroy/autostart/undefine/snapshot 等管理操作需管理员授权，包用户拿不到；`monitor` 只读才全放开。
   - 磁盘：`/vol1/vm` 0755 root:root、`/vol3/vm` 0700 libvirt-qemu:libvirt-qemu；包用户进不去目录，无法 `qemu-img create/convert`、无法读写或删除客机磁盘。
   - **官方同类应用同样 root 常驻**：真机 `/var/apps/trim.vm`（官方虚拟机工作站）privilege 为 `{"defaults":{"run-as":"root"},"username":"trim.vm","groupname":"trim.vm"}`——声明了包用户但仍以 root 常驻；`/var/apps/Virtual`（第三方工作站）privilege 为 `{"defaults":{"run-as":"root"}}`，常驻 `./virtual-web`。虚拟机管理前端的特权是功能必需，与本应用同形态。
   - 替代路径：不做降权盲改（改了功能必坏）。上架时作为特权类应用向平台开发者支持报备，申请 root/特权发布特例，由人工审核特批；文案与权限说明需如实写明「需要 libvirt 管理员权限以创建/启停/管理虚拟机及其磁盘」，并参照官方 trim.vm 同形态 root 常驻说明。报备渠道：帮助中心「联系我们」给出的商务邮箱 business@fnnas.com，或问题/意见反馈表单；开发者文档与 FAQ 均未提供文档化的特权特批自助通道。
2. **应用鉴权与访问边界（已落地 0.12.16 / 0.12.17，0.12.18–0.12.21 收口加固）**：网关（Unix socket）入口校验 `X-Trim-Userid` 非空，缺身份 403；写/管理接口校验 `X-Trim-Isadmin=true`，非管理员 403；新增 `/api/whoami` 回显通道与身份便于核对。控制台按钮改走网关同源 wss（0.12.17），不再经公网直连 9012；VNC relay 转发端口纳入同一套来源收口（0.12.18）；文件路径经 abspath + realpath 双重白名单复核，阻断目录穿越与符号链接逃逸（0.12.19）；QEMU VNC/串口/SSH hostfwd 绑定地址统一收窄到 127.0.0.1，外部独立客户端不再旁路鉴权直连客机（0.12.20）；主 API 9012 与 VNC relay 兜底 TCP 端口默认只绑 127.0.0.1、策略默认 loopback，仅本机可达，局域网/外部直连被内核拒绝（0.12.21）。已在真机经 5667 网关端到端验证：身份头透传正确、API 200、同源 wss 101 握手成功；9012/5951 仅监听回环。
3. **注册包名（已定，0.12.22 联动改名完成）**：后台「创建应用」的注册包名长度 5–30、字母/数字/点/短横，**创建后不可改**。旧包名 `fnvm` 仅 4 字符不合规，已确定改为 `FNVMac`：manifest `appname`、微应用服务名 `FNVMac.Application`、网关前缀 `/app/FNVMac`、安装目录 `/var/apps/FNVMac` 与数据目录 `@appdata/FNVMac` 四处联动一致；应用内部环境变量前缀 `FNVM_*`、客机助手二进制、导出包格式名 `fnvm-export` 保持不变以兼容既有导出包。真机换装时旧 `@appdata/fnvm` 数据按需迁移保留。

### 后台状态（2026-12-25 0.12.24 已正式上线）
- 后台应用 `app_3e31bcde94a035c7`，包名 `FNVMac`、显示名 `FNVMac 虚拟机`；0.12.24 签名 fpk **审核通过并已发布上线**，概览标记「正式版本 0.12.24 x86」，历史版本记录状态「已上线」（上线时间 2026-12-25 23:32，大小 480.6 KB，x86，≥1.1.3100）。
- **审核历程**：0.12.23 首次驳回，理由为网关接入正常但 `os_min_version=1.0.0` 低于统一网关要求的 `1.1.3100`；0.12.24 提升门槛后二次提交，**审核通过**。root 常驻本轮未被卡、未单独报备即通过。
- **发布动作**：内测两轮（只读 + 写操作点验）通过后，点「发布上线」并在「确认发布上线？」弹窗确认；发布后版本对所有用户可见可安装，新版本页回归「上传 .fpk」态，「撤销/发布」按钮消失，历史版本落记录。
- 桌面截图 7 张已上传（后台硬性要求 1920×1080、JPG/PNG、≤5MB；本地原图 1280×960 等比补白放大到 1920×1080，板在 `listing-1080/`，脚本 `pad_1080.py`）；手机/平板分页留空沿用桌面截图。
- 后台版本页**没有独立的应用介绍/分类/权限编辑框**：应用名称、介绍、更新说明均取自 fpk manifest（`display_name` / `desc` / `changelog`）；长介绍 HTML 写入 `desc`，页面渲染正常、无标签泄漏。
- 审核说明 textarea 为必填（≤500 字）：已填主要功能、本次变更、验证步骤（复用 NAS 登录态、无云端账号无需测试账号）与 root 常驻原因及回环收口说明。

### 内测设备冒烟（2026-12-25 真机 fn.rockjesus.cn，0.12.24）
- **测试设备已绑定**：后台「测试设备」加入真机 machineId `65518740e4ff4fdc80d0d09f32f4720067d8234e`（40 位，备注「fn.rockjesus.cn 真机」，1/10）；该设备可装预览版。
- **后端只读接口全绿**：`version / vms(managed,all) / health / preflight / selfheal / insight / exports / export/schedule / notify / config / relays / fix/stats / diag` 均 200、JSON 结构完整、数据合理；托管域 1 台 running、外部域 1 台隐藏，磁盘实占 78.4 GB。
- **链路收口正常**：9012、relay 5951、VNC 5900 均只绑 `127.0.0.1`；VNC 回环握手返回 `RFB 003.008`；nginx 5667 对外。
- **前端七页渲染正常**：概览、虚拟机列表、添加机器、备份、设置（含高级自愈折叠）、总览大屏、控制台；更多菜单中「启动/恢复」在 running 态正确置灰并给原因；新建表单默认 8192 MB / 4 核 / 120G / docker0，与后端 defaults 一致。
- **控制台链路正常**：VNC 通道状态「已连接」、noVNC 画布 1280×800 挂载；客机屏采集 `screen / preview / screen-stream / session / display` 均 200；后端日志见 WebSocket 101 升级、relay → 5900，无 500/403/异常栈。
- **唯一告警项**：preflight 等级 warn，原因是「未配通知渠道」，属预期提示，非缺陷；配好 webhook 后即消。
- **本轮未触发写操作**：开机/重启/关机/强停/暂停/恢复/导出/导入/删除等管理动作未在冒烟中实跑（避免动到在跑的真机域），发布前建议人工在真机点验一轮生命周期与备份导入。

### 写操作链路点验（2026-12-25 真机补验，0.12.24）
- **巡检与清理**：手动巡检 `diag/run` 落库正常（ok 1、age 16s）；`cleanup` 扫描仅列出过程残留、`apply=false` 未删除。
- **仅配置导出闭环**：`export` mode=config 后台任务成功（6.1 KB，manifest `fnvm-export` v1、mode=config）；`exports/preview` 正确解析包内配置（内存/核数/NVRAM/需空间）；`exports/download` 200、gzip 头正确；`exports/delete` 删除后列表清空。测试包已清理。
- **快照降级**：该域含 raw 可写盘 + OVMF pflash，内部快照按 libvirt 约束创建失败，后端返回中文友好说明（含 raw 盘原因、关机/副本快照建议），`snapshot-list` 无残留；失败路径文案与行为正确。
- **可逆生命周期**：`suspend` → 状态 `paused` → `resume` → 回到 `running`，detail/VNC 端口正常；同一 `vm_action` 通道承载 start/shutdown/destroy/reboot/suspend/resume。
- **未触发的高风险项**：关机/重启/强停、删除域（undefine/purge）、快照回滚、从备份导入、新建/派生副本、XML 在线改写、客机重启、整机 full 导出（需关机）未在本轮实跑；这些动作会打断在跑的真机域或不可逆，发布前如需覆盖应在备用域上人工验证。
- 本轮所有 POST 写端点返回 200，后端日志无 500/403/异常栈。

### 其余待办
- 高风险破坏性链路人工点验：关机/重启/强停、删除域、快照回滚、从备份导入、新建/派生、整机导出（建议在备用域上进行）。
- 控制台真机截图（无头环境黑屏，真机局域网补一张；若进商店素材，按 1920×1080 底板补白）。
