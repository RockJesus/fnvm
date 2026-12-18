#!/bin/bash
# 在飞牛 OS 的 SSH 里运行（或由 fnvm 后端“运行检测”按钮触发）
# 只读检测，不修改任何系统文件。扫描所有已知 QEMU 位置，含自编译 qemu10。

echo "===== macOS 虚拟机支持检测（fnvm 增强版）====="

# 0. 收集候选 QEMU 二进制（去重、只保留可执行）
CANDIDATES=""
add() { [ -x "$1" ] && CANDIDATES="$CANDIDATES $1"; }
# 系统常见位置
for b in /usr/bin/kvm /usr/bin/qemu-system-x86_64 /usr/bin/qemu-system-amd64 \
         /usr/local/bin/qemu-system-x86_64; do add "$b"; done
# libvirt domain 里声明的 emulator（权威来源）
if command -v virsh >/dev/null 2>&1; then
  for emu in $(virsh domcapabilities 2>/dev/null | grep -oP '(?<=<emulator>)[^<]+' | sort -u); do add "$emu"; done
fi
# 真机上已知的自编译 QEMU（用户环境实测存在 vol1/vm/qemu10）
for v in /vol1 /vol2 /vol3; do
  for b in "$v/vm/qemu10/bin/qemu-system-x86_64" \
           "$v/vm/qemu10/qemu-system-x86_64" \
           "$v/vm/qemu/qemu-system-x86_64"; do add "$b"; done
done
# 全盘有限搜索（浅层，避免卡死）
for b in $(find /vol1 /vol2 /vol3 -maxdepth 4 -type f -name 'qemu-system-x86_64' 2>/dev/null | head -10); do add "$b"; done

CANDIDATES=$(echo "$CANDIDATES" | tr ' ' '\n' | grep -v '^$' | sort -u | tr '\n' ' ')
if [ -z "$(echo "$CANDIDATES" | tr -d ' ')" ]; then
  echo "[!] 未找到任何 qemu-system-x86_64 / kvm 可执行文件"
  echo "    请确认已安装飞牛虚拟机组件，或提供自编译 QEMU 路径"
  exit 1
fi

echo "[+] 发现以下 QEMU 候选："
for b in $CANDIDATES; do echo "    - $b  ($($b --version 2>/dev/null | head -1))"; done

# 0.4.0：应用刚重启头几秒动态链接库缓存未就绪，qemu 可能瞬时返回 127/缺库，
# 曾因此把"QEMU 原生支持 applesmc"误判成"必须重编译"。先延时，再对每个探测重试。
sleep 2
probe() {
  local q="$1"; shift
  local tries=0 out=""
  while [ "$tries" -lt 3 ]; do
    out=$("$q" "$@" 2>&1)
    if [ "$(printf '%s\n' "$out" | grep -c .)" -ge 10 ]; then break; fi
    tries=$((tries+1)); sleep 1
  done
  printf '%s\n' "$out"
}

# 0.4.1：每个候选只探测两次（-device help / -cpu help），复用结果做三项判定，
# 并把命中的真实设备名打印出来，避免 "isa-applesmc" 精确串与 QEMU 10 实际命名不符造成误判。
FOUND_APPLSMC=0
BEST=""
for QEMU_BIN in $CANDIDATES; do
  echo
  echo "----- 检测: $QEMU_BIN -----"
  DEVOUT=$(probe "$QEMU_BIN" -device help)
  CPUOUT=$(probe "$QEMU_BIN" -cpu help)
  if printf '%s\n' "$DEVOUT" | grep -qi 'applesmc'; then
    echo "  [✓] isa-applesmc 支持（macOS 引导关键设备）"
    printf '%s\n' "$DEVOUT" | grep -i 'applesmc' | head -2 | sed 's/^/      命中: /'
    FOUND_APPLSMC=1; BEST="$QEMU_BIN"
  else
    echo "  [✗] 无 isa-applesmc"
  fi
  if printf '%s\n' "$DEVOUT" | grep -qi 'e1000-82545em'; then
    echo "  [✓] e1000-82545em 网卡支持"
  else
    echo "  [!] 无 e1000-82545em"
  fi
  if printf '%s\n' "$CPUOUT" | grep -qi 'Penryn'; then
    echo "  [✓] Penryn CPU 型号支持"
  else
    echo "  [!] 无 Penryn（可用 Haswell/Skylake/host 替代）"
  fi
done

echo
echo "----- OVMF UEFI 固件 -----"
FW=$(find /usr/share /vol1 /vol2 /vol3 -name 'OVMF_CODE*.fd' 2>/dev/null | head -3)
if [ -n "$FW" ]; then
  echo "[✓] 找到 OVMF 固件："; echo "$FW" | sed 's/^/    /'
else
  echo "[!] 未找到 OVMF_CODE*.fd，需安装固件包或用你已有的 vol-boot.efi"
fi

echo
echo "===== 检测完成 ====="
if [ "$FOUND_APPLSMC" = "1" ]; then
  echo "[结论] ✓ 具备 macOS 关键能力，可用 QEMU: $BEST"
  echo "        下一步：用 macOS-libvirt.xml 模板 define 域，建 qcow2 盘后启动。"
else
  echo "[结论] ✗ 所有 QEMU 均缺少 isa-applesmc"
  echo "        这是唯一绕不开的环节：需用 fygo_pve-qemu 源码重编译 QEMU 并启用 applesmc。"
fi
