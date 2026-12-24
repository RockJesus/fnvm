# FNVMac 上架特权报备文案（提交前请人工核对，暂不发送）

> 渠道：帮助中心「联系我们」商务邮箱 business@fnnas.com，或问题/意见反馈表单。
> 背景：FAQ/权限文档要求应用以包用户运行；本应用为虚拟机管理前端，需直连系统 libvirt 管理虚拟机定义与磁盘，实测无法降权到包用户。现申请 root 特权上架特例。

## 邮件主题

申请上架特权应用报备：FNVMac 虚拟机（macOS on KVM Web 管理前端，需 libvirt 管理员权限）

## 正文

您好，

我是 FNVMac 虚拟机（包名 FNVMac，应用 ID `app_3e31bcde94a035c7`，开发者 ID `dev_de27bc5a31`，当前版本 0.12.23，GitHub RockJesus/fnvm）的开发者。该应用是运行在 fnOS 上的自托管虚拟机管理前端，通过系统 libvirt/virsh 管理 macOS on KVM 虚拟机，提供浏览器内的生命周期管理、网页控制台、快照备份、体检自愈与告警推送。

**关于运行权限（run-as=root）**

应用当前以 root 常驻运行，这是功能必需，原因如下：

1. **libvirt 管理操作需要管理员授权**：`/var/run/libvirt/libvirt-sock` 虽为 0666，但 polkit `org.libvirt.unix.manage` 三条默认策略均为 `auth_admin_keep`；define / start / reboot / shutdown / destroy / undefine / snapshot / autostart 等管理操作需管理员授权，专用包用户（非管理员、非登录会话）免密无法取得。仅 `org.libvirt.unix.monitor` 只读查询全放开。
2. **客机磁盘目录对包用户不可写、不可达**：客机镜像与 NVRAM 位于数据卷目录，实测 `/vol1/vm` 为 `0755 root:root`（其他用户只读不可写）、`/vol3/vm` 为 `0700 libvirt-qemu:libvirt-qemu`（其他用户不可进入）。专用包用户及其可加入的附加系统组既非 root 也非 libvirt-qemu，无法执行 `qemu-img create/convert`、派生 overlay、读写或删除客机磁盘，也无法持有快照与备份所需的文件归属。
3. **官方同类应用同形态**：本机实测，官方虚拟机工作站 `trim.vm` 的 privilege 为 `{"defaults":{"run-as":"root"},"username":"trim.vm","groupname":"trim.vm"}`，声明包用户但仍以 root 常驻；第三方工作站 `Virtual` 同样 `run-as=root`、常驻 `./virtual-web`。虚拟机管理前端的特权属于该类应用的功能必需。

我们已评估过 `run-as=package` + `join-groups` 路径：polkit manage 授权受管理员/会话条件约束，附加系统组不能为专用包用户取得免密的虚拟机管理授权；客机磁盘目录的 DAC 也对包用户不可写、不可达。盲目降权会导致创建、启停、快照、磁盘读写全部失效，故未做降权改动。

**已落地的安全边界**

- 网关（Unix socket）入口校验 `X-Trim-Userid` 身份头，缺身份拒绝访问；写/管理接口要求 `X-Trim-Isadmin=true`，非管理员 403。
- 主 API 9012 与 VNC relay（5950–5999）默认只监听 `127.0.0.1`，策略默认 loopback，局域网/外部直连被内核拒绝；控制台 WebSocket 经网关同源 wss 进入。
- 新建/派生/导入域的 QEMU VNC、串口、SSH hostfwd 绑定地址统一收窄到 127.0.0.1，外部独立客户端不能旁路鉴权直连客机。
- 文件路径经 abspath 规范化 + realpath 符号链接双重复核，结果须落在 `/volN` 数据卷白名单内，阻断目录穿越与符号链接逃逸。
- 后端为 Python 3 标准库实现，零第三方依赖；数据保存在应用数据目录 `@appdata/FNVMac/`，不含凭据。

**诉求**

恳请平台评估对本类虚拟机管理前端给予 root 特权上架特例，批准 `run-as=root` 常驻。如审核还需要测试账号、真机截图或补充说明，我可以随时提供。

开发者：RockJesus
仓库：https://github.com/RockJesus/fnvm
