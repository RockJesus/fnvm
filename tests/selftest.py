#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fnvm 0.5.8 端到端自测：mock virsh / qemu-img，不接触真机 NAS。

覆盖：
  1. clone_overlay 直接调用（overlay 派生、XML 改写、define/start、幂等）
  2. CMD watchdog 的 overlay op（R_* base64 分块回传）
  3. HTTP API（/api/version、/api/config、/api/vm/clone-overlay、缓存头）
"""
import base64
import io
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "fn-vm-manager" / "app" / "server"
MOCKBIN = ROOT / "tests" / "mockbin"
PORT = 19011


def die(msg):
    print("SELFTEST_FAIL " + msg)
    sys.exit(1)


def setup():
    tmp = Path(tempfile.mkdtemp(prefix="fnvm-selftest-"))
    (tmp / "pkgvar").mkdir()
    (tmp / "vol3" / "vm" / "macos").mkdir(parents=True)
    (tmp / "vol3" / "vm" / "macos" / "overlay").mkdir()
    for f in ("tahoe-26-golden.qcow2", "esp6.img", "ins4g.img", "macos-VARS19.fd"):
        (tmp / "vol3" / "vm" / "macos" / f).write_bytes(b"MOCK-" + f.encode())
    golden = tmp / "vol3" / "vm" / "macos" / "tahoe-26-golden.qcow2"
    outdir = tmp / "vol3" / "vm" / "macos" / "overlay"
    srcxml = """<domain type='kvm'>
  <name>golden-domain</name>
  <uuid>5f3c9a1e-8b2d-4d51-9c33-11a1a1a1a1a1</uuid>
  <memory unit='KiB'>8388608</memory>
  <vcpu placement='static'>4</vcpu>
  <os><type arch='x86_64' machine='q35'>hvm</type>
    <loader readonly='yes' type='pflash'>/usr/share/OVMF/OVMF_CODE_4M.fd</loader>
    <nvram>{v}/macos-VARS19.fd</nvram><boot dev='hd'/></os>
  <seclabel type='dynamic' model='apparmor' relabel='yes'><label>libvirt-5f3c9a1e-8b2d-4d51-9c33-11a1a1a1a1a1</label><imagelabel>libvirt-5f3c9a1e-8b2d-4d51-9c33-11a1a1a1a1a1</imagelabel></seclabel>
  <seclabel type='dynamic' model='dac' relabel='yes'><label>+64055:+64055</label><imagelabel>+64055:+64055</imagelabel></seclabel>
  <devices>
    <disk type='file' device='disk'><source file='{v}/esp6.img'/><target dev='sda' bus='sata'/></disk>
    <disk type='file' device='disk'><source file='{v}/ins4g.img'/><target dev='sdb' bus='sata'/></disk>
    <disk type='file' device='disk'><source file='{g}'/><target dev='sdc' bus='sata'/></disk>
    <interface type='bridge'><mac address='BC:24:11:00:00:01'/><source bridge='vmbr0'/>
      <model type='e1000-82545em'/></interface>
    <serial type='tcp'><source mode='bind' host='0.0.0.0' service='4555'/><protocol type='raw'/></serial>
    <console type='tcp'><source mode='bind' host='0.0.0.0' service='4555' tls='no'/><protocol type='raw'/></console>
    <graphics type='vnc' port='5900' autoport='no' listen='0.0.0.0'/>
    <qemu:commandline xmlns:qemu='http://libvirt.org/schemas/domain/qemu/1.0'>
      <qemu:arg value='-device'/>
      <qemu:arg value='isa-applesmc,osk=ourhardworkbythesewordsguardedpleasedontsteal(c)AppleComputerInc'/>
    </qemu:commandline>
  </devices>
</domain>
""".format(v=str(tmp / "vol3" / "vm" / "macos"), g=str(golden))
    (tmp / "source.xml").write_text(srcxml, encoding="utf-8")

    env = dict(os.environ)
    (tmp / "br" / "br-test" / "bridge").mkdir(parents=True)
    env.update({
        "MOCK_DIR": str(tmp),
        "FNVM_VIRSH": str(MOCKBIN / "virsh"),
        "FNVM_QEMU_IMG": str(MOCKBIN / "qemu-img"),
        "FNVM_PVE_CONF": str(tmp / "pve-conf"),
        "FNVM_BRIDGE_DIR": str(tmp / "br"),
        "FNVM_SAFE_PATH": r"^%s/[A-Za-z0-9_\-./@ ]{1,240}$" % re.escape(str(tmp)),
        "wizard_golden": str(golden),
        "wizard_overlay_dir": str(outdir),
        "wizard_source": "golden-domain",
        "wizard_vnc": "5901",
        # 0.5.3：官方工作站的域走 unix socket，测试里把白名单根目录指到 tmp
        "vnc_socket_roots": str(tmp / "run"),
        "wizard_serial": "4556",
    })
    # mockbin 前置 PATH：假 ssh/scp 立即失败、假 ip 空邻居表，避免 fix 链路对沙箱网关设备做 SSH 探测阻塞
    env["PATH"] = str(MOCKBIN) + ":" + env.get("PATH", "")
    for k in ("FNVM_VIRSH", "FNVM_QEMU_IMG"):
        os.chmod(env[k], 0o755)
    return tmp, golden, outdir, env


def main():
    tmp, golden, outdir, env = setup()
    os.environ.update(env)
    sys.path.insert(0, str(SRC))
    import server
    server.PKG_VAR = str(tmp / "pkgvar")
    server.TEMPLATE_DIR = str(SRC / "templates")
    before = golden.read_bytes()

    # --- 1. clone_overlay 直接调用 ---
    res = server.clone_overlay({"name": "macOS-test1", "start": True})
    if not res.get("ok"):
        die("clone_overlay: " + json.dumps(res, ensure_ascii=False))
    if not Path(res["overlay"]).is_file():
        die("overlay 未生成")
    if golden.read_bytes() != before:
        die("黄金镜像被改动")
    xml = Path(res["xml"]).read_text(encoding="utf-8")
    checks = {
        "name": "<name>macOS-test1</name>" in xml,
        "uuid_changed": res["uuid"] in xml and "5f3c9a1e-8b2d" not in xml,
        "golden_removed": str(golden) not in xml,
        "overlay_mounted": res["overlay"] in xml,
        "vnc": "port='%s'" % res["vnc_port"] in xml,
        "serial": "service='%s'" % res["serial_port"] in xml,
        "nvram": res["nvram"] in xml,
        "mac_new": "BC:24:11:00:00:01" not in xml,
        "applesmc_kept": "isa-applesmc" in xml,
        "namespace_kept": "xmlns:qemu=" in xml,
        "serial_console": "service='4555'" not in xml and xml.count("service='%s'" % res["serial_port"]) >= 2,
        "seclabel_dac": "<label>+0:+0</label>" in xml and "relabel='no'" in xml and "+64055:+64055" not in xml,
        "seclabel_apparmor": "<seclabel type='none' model='apparmor'/>" in xml and "libvirt-5f3c9a1e" not in xml,
        "copies": all(Path(p).is_file() for p in res["copied_disks"]),
        # v1.6.1：qemu:commandline 必须位于 </devices> 之后、</domain> 之前，且带齐参数
        "qemu_root_level": (xml.find("</devices>") < xml.find("<qemu:commandline") <
                            xml.find("</qemu:commandline>") < xml.rfind("</domain>")),
        "namespace_on_domain": "xmlns:qemu=" in xml[:xml.find(">") + 1] and "xmlns:qemu=" not in xml[xml.find(">") + 1:],
        "qemu_full_args": all(k in xml for k in ("isa-applesmc", "-smbios", "type=2")),
        # 不能再给 qemu -cpu：会覆盖 libvirt 域 XML 的宿主直通 CPU，丢掉 vmx/AVX2
        "qemu_no_cpu_override": "<qemu:arg value='-cpu'/>" not in xml and "Penryn,kvm=on" not in xml,
        # v1.6.1：Penryn 缺 AVX2/SSE4.2，macOS 26 会卡死在启动早期；必须用宿主直通 CPU
        "cpu_host_passthrough": ("<cpu mode='host-passthrough' check='none'/>" in xml
                                 and "Penryn" not in xml),
        "video_vga64": "<model type='vga' vram='65536'" in xml,
    }
    again, again_notes = server._ensure_macos_boot_args(xml)
    checks["boot_args_idempotent"] = (again == xml and not again_notes)
    bad = [k for k, v in checks.items() if not v]
    if bad:
        die("XML 改写检查失败: " + ",".join(bad))
    # 旧域：命令块在 devices 内但已有参数，也要识别并搬到根层，同时补上 vga 显卡
    leg = ("<domain type='kvm'><devices><disk/>\n"
           "  <qemu:commandline xmlns:qemu='%s'><qemu:arg value='isa-applesmc,osk=x'/>"
           "<qemu:arg value='-smbios'/><qemu:arg value='type=2'/>"
           "<qemu:arg value='-cpu'/><qemu:arg value='Penryn,kvm=on,vendor=GenuineIntel'/>"
           "</qemu:commandline></devices></domain>" % server._QEMU_NS)
    lx, ln = server._ensure_macos_boot_args(leg)
    if not ("</devices>" in lx and lx.find("<qemu:commandline") > lx.find("</devices>")
            and "移到 domain 根下" in " ".join(ln) and "vga(64MB)" in " ".join(ln)
            and "去掉与域内 CPU 定义冲突的 -cpu 参数" in " ".join(ln)
            and "host-passthrough" in lx and "Penryn" not in lx
            and "<qemu:arg value='-cpu'/>" not in lx and "Penryn,kvm=on" not in lx):
        die("旧域命令块搬迁/显卡/冲突CPU自愈失败: %r" % (ln,))
    # 旧域带的 Penryn <cpu> 块也必须被替换成宿主直通 CPU
    cpu_old = ("<domain type='kvm'><name>cpu-old</name>"
               "<cpu mode='custom' match='exact' check='full'><model fallback='forbid'>Penryn</model>"
               "<feature policy='require' name='vmx'/></cpu>"
               "<features><acpi/><apic/></features><devices/></domain>")
    cpx, cpn = server._ensure_macos_boot_args(cpu_old)
    if not ("host-passthrough" in cpx and "Penryn" not in cpx and "vmx" not in cpx
            and any("host-passthrough" in n for n in cpn)):
        die("旧域 Penryn CPU 自愈失败: %r" % (cpn,))
    calls = (tmp / "calls.log").read_text()
    if "virsh define" not in calls or "virsh start macOS-test1" not in calls:
        die("define/start 未被调用")
    if "qemu-img create -f qcow2 -F qcow2 -b" not in calls:
        die("qemu-img backing 参数不正确")

    # 幂等：同名再次派生必须拒绝
    res2 = server.clone_overlay({"name": "macOS-test1"})
    if res2.get("ok") or "已存在" not in res2.get("error", ""):
        die("幂等保护失效: " + json.dumps(res2, ensure_ascii=False))
    # v1.0.4：可选内存/核数越界必须拒绝
    res3 = server.clone_overlay({"name": "macOS-specmem", "memory_mb": "512"})
    if res3.get("ok") or "内存" not in res3.get("error", ""):
        die("派生非法内存未被拒绝: " + json.dumps(res3, ensure_ascii=False))
    res4 = server.clone_overlay({"name": "macOS-speccores", "cores": "99"})
    if res4.get("ok") or "核数" not in res4.get("error", ""):
        die("派生非法核数未被拒绝: " + json.dumps(res4, ensure_ascii=False))
    res5 = server.clone_overlay({"name": "macOS-testsrc", "source": "../bad src"})
    if res5.get("ok") or "源域" not in res5.get("error", ""):
        die("派生非法源域名未被拒绝: " + json.dumps(res5, ensure_ascii=False))
    # v1.2.0：黄金镜像/输出目录越界路径必须拒绝
    res6 = server.clone_overlay({"name": "macOS-badgolden", "golden": "/etc/evil.qcow2"})
    if res6.get("ok") or "数据卷" not in res6.get("error", ""):
        die("派生非法黄金镜像路径未被拒绝: " + json.dumps(res6, ensure_ascii=False))
    res7 = server.clone_overlay({"name": "macOS-badoutdir", "golden": str(golden), "outdir": "/etc"})
    if res7.get("ok") or "数据卷" not in res7.get("error", ""):
        die("派生非法输出目录未被拒绝: " + json.dumps(res7, ensure_ascii=False))

    # --- 0.12.30：母机固化为黄金镜像 ---
    macdir = tmp / "vol3" / "vm" / "macos"
    (macdir / "gtest-esp.img").write_bytes(b"EFI-32MB")
    (macdir / "gtest-system.qcow2").write_bytes(b"S" * 100000)
    pick, _ = server._pick_golden_disk([str(macdir / "gtest-esp.img"), str(macdir / "gtest-system.qcow2")])
    if pick != str(macdir / "gtest-system.qcow2"):
        die("选盘未排除引导小盘: %s" % pick)
    pick2, _ = server._pick_golden_disk([str(macdir / "gtest-esp.img")])
    if pick2 != str(macdir / "gtest-esp.img"):
        die("全小盘回退失败: %s" % pick2)

    gsr = server.golden_cfg_save({"golden": str(macdir / "x-golden.qcow2"), "dir": str(macdir)})
    if not gsr.get("ok"):
        die("黄金配置保存失败: " + json.dumps(gsr, ensure_ascii=False))
    if server.golden_cfg_load().get("golden") != str(macdir / "x-golden.qcow2"):
        die("黄金配置回读失败")
    gbad = server.golden_cfg_save({"golden": "/etc/evil.qcow2"})
    if gbad.get("ok"):
        die("越界黄金路径未被拒绝")

    (tmp / "defined-gtest.xml").write_text("<domain/>", encoding="utf-8")
    gxml = ('<domain type="kvm"><name>gtest</name><devices>'
            '<disk type="file" device="disk"><source file="%s/gtest-esp.img"/></disk>'
            '<disk type="file" device="disk"><source file="%s/gtest-system.qcow2"/></disk>'
            '</devices></domain>') % (macdir, macdir)
    (tmp / "xml-gtest.xml").write_text(gxml, encoding="utf-8")

    run = server.vm_goldenize({"source": "golden-domain", "outdir": str(macdir)})
    if run.get("ok") or "关机" not in run.get("error", ""):
        die("运行中母机未被拒绝: " + json.dumps(run, ensure_ascii=False))
    od = server.vm_goldenize({"source": "gtest", "outdir": "/etc"})
    if od.get("ok"):
        die("越界输出目录未被拒绝: " + json.dumps(od, ensure_ascii=False))
    bd = server.vm_goldenize({"source": "gtest", "outdir": str(macdir), "disk": "/etc/evil.img"})
    if bd.get("ok") or "数据卷" not in bd.get("error", ""):
        die("固化非法源盘路径未被拒绝: " + json.dumps(bd, ensure_ascii=False))
    nm = server.vm_goldenize({"source": "gtest", "outdir": str(macdir), "name": "evil.img"})
    if nm.get("ok"):
        die("非法文件名未被拒绝: " + json.dumps(nm, ensure_ascii=False))

    gout = macdir / "golden-out"
    gout.mkdir(exist_ok=True)
    gres = server.vm_goldenize({"source": "gtest", "outdir": str(gout), "set_default": True})
    if not gres.get("ok"):
        die("goldenize 提交失败: " + json.dumps(gres, ensure_ascii=False))
    tid = gres["task"]
    for _ in range(50):
        job = server._TRANSFER.get(tid)
        if job and not job.get("running"):
            break
        time.sleep(0.1)
    job = server._TRANSFER.get(tid)
    if not job or not (job.get("result") or {}).get("ok"):
        die("goldenize 任务失败: " + json.dumps(job, ensure_ascii=False))
    gpath = job["result"]["golden"]
    if not Path(gpath).is_file():
        die("黄金镜像未生成: " + gpath)
    if server.golden_cfg_load().get("golden") != gpath:
        die("固化后未设为默认黄金镜像")
    ov = server.vm_goldenize({"source": "gtest", "outdir": str(gout), "name": Path(gpath).name})
    if ov.get("ok"):
        die("覆盖已有黄金镜像未被拒绝")
    # 复位落盘黄金，避免影响后续 HTTP 段的向导默认值断言
    server.golden_cfg_save({"golden": "", "dir": ""})
    print("  [ok] 母机固化黄金镜像（选盘/落盘/关机闸门/越界/幂等）")

    # 0.5.2：源域是 autoport='yes' + port='-1' 时，派生必须把端口钉死
    src_auto = ("<domain><name>g</name><devices>"
                "<graphics type='vnc' port='-1' autoport='yes' listen='0.0.0.0'/>"
                "</devices></domain>")
    fixed = server.derive_domain_xml(src_auto, {
        "name": "macOS-fixed", "uuid": "11111111-2222-3333-4444-555555555555",
        "mac": "52:54:00:aa:bb:cc", "vnc_port": 5907, "serial_port": 4558,
        "golden": "/nonexistent/golden.qcow2", "overlay": "/nonexistent/ov.qcow2",
        "nvram": "/nonexistent/nv.fd", "disk_map": {},
    })
    if "port='5907'" not in fixed or "autoport='no'" not in fixed or "autoport='yes'" in fixed:
        die("派生未锁定 VNC 端口: " + fixed)
    # 源域完全没有 autoport 属性时也要注入
    src_plain = "<domain><devices><graphics type='vnc' port='5900'/></devices></domain>"
    injected = server.derive_domain_xml(src_plain, {
        "name": "macOS-plain", "uuid": "11111111-2222-3333-4444-555555555556",
        "mac": "52:54:00:aa:bb:cd", "vnc_port": 5908, "serial_port": 4559,
        "golden": "/nonexistent/golden.qcow2", "overlay": "/nonexistent/ov.qcow2",
        "nvram": "/nonexistent/nv.fd", "disk_map": {},
    })
    if "port='5908'" not in injected or "autoport='no'" not in injected:
        die("缺失 autoport 时未注入: " + injected)
    print("  [ok] 派生锁定 VNC 端口（autoport='no'）")

    # --- v1.0.0：新建自动建盘 + 可选引导介质 + 网桥自动选 ---
    install_iso = macdir / "oc-install.iso"
    install_iso.write_bytes(b"ISO-IMAGE")
    (macdir / "note.txt").write_bytes(b"plain")
    calls = tmp / "calls.log"

    def _read_define(vmid):
        return (tmp / "pve-conf" / ("%s-fnvm.xml" % vmid)).read_text(encoding="utf-8")

    r1 = server.create_vm({"vmid": "101", "template": "macOS-libvirt.xml",
        "substitutions": {"NAME": "vm-create1", "MEMORY": "8192", "CORES": "4",
            "DISKSIZE": "64G", "STORAGE": str(macdir), "BRIDGE": ""}})
    if not r1.get("ok"):
        die("新建(无介质)失败: " + json.dumps(r1, ensure_ascii=False))
    if not Path(r1["disk"]).is_file():
        die("系统盘未生成: " + r1["disk"])
    x1 = _read_define("101")
    if "device='cdrom'" in x1:
        die("未挂介质时仍残留光驱段")
    if str(macdir / "vm-create1.qcow2") not in x1:
        die("系统盘未挂进 XML")
    if "<interface type='user'>" not in x1 or "slot='0x03'" not in x1 or "bridge=" in x1:
        die("XML 模板应使用 user 网络 + PCI 总线 0 slot 3 的 legacy virtio 网卡")
    if "hostdev" in x1:
        die("留空 USB 直通时不应残留 hostdev 段")

    r2 = server.create_vm({"vmid": "102", "template": "macOS-libvirt.xml",
        "install_media": str(install_iso),
        "substitutions": {"NAME": "vm-create2", "MEMORY": "8192", "CORES": "4",
            "DISKSIZE": "120", "STORAGE": str(macdir), "BRIDGE": "br-test"}})
    if not r2.get("ok"):
        die("新建(挂介质)失败: " + json.dumps(r2, ensure_ascii=False))
    x2 = _read_define("102")
    if "device='cdrom'" not in x2 or str(install_iso) not in x2:
        die("引导介质未挂进 XML")

    r9 = server.create_vm({"vmid": "109", "template": "macOS-libvirt.xml",
        "substitutions": {"NAME": "vm-create9", "STORAGE": str(macdir), "USB": "0000:00:14.0"}})
    if not r9.get("ok"):
        die("新建(USB 直通)失败: " + json.dumps(r9, ensure_ascii=False))
    x9 = _read_define("109")
    if "hostdev" not in x9 or "0x14" not in x9 or "function='0x0'" not in x9:
        die("USB/PCI 直通未注入 hostdev 段: " + x9[:300])
    r10 = server.create_vm({"vmid": "110", "template": "macOS-libvirt.xml",
        "substitutions": {"NAME": "vm-create10", "STORAGE": str(macdir), "USB": "not-a-bdf"}})
    if r10.get("ok") or "BDF" not in r10.get("error", ""):
        die("非法 USB 直通地址未被拒绝: " + json.dumps(r10, ensure_ascii=False))
    r11 = server.create_vm({"vmid": "111", "template": "macOS-libvirt.xml",
        "substitutions": {"NAME": "vm-create11", "STORAGE": str(macdir),
            "MAC": "52:54:00:ab:cd:ef", "UUID": "3f2504e0-4f89-41d3-9a0c-0305e82c3301"}})
    if not r11.get("ok"):
        die("合法 MAC/UUID 新建失败: " + json.dumps(r11, ensure_ascii=False))
    x11 = _read_define("111")
    if "52:54:00:ab:cd:ef" not in x11 or "3f2504e0-4f89-41d3-9a0c-0305e82c3301" not in x11:
        die("合法 MAC/UUID 未写进 XML")
    r12 = server.create_vm({"vmid": "112", "template": "macOS-libvirt.xml",
        "substitutions": {"NAME": "vm-create12", "STORAGE": str(macdir), "MAC": "aa:bb"}})
    if r12.get("ok") or "MAC" not in r12.get("error", ""):
        die("非法 MAC 未被拒绝: " + json.dumps(r12, ensure_ascii=False))
    r13 = server.create_vm({"vmid": "113", "template": "macOS-libvirt.xml",
        "substitutions": {"NAME": "vm-create13", "STORAGE": str(macdir), "UUID": "bad-uuid"}})
    if r13.get("ok") or "UUID" not in r13.get("error", ""):
        die("非法 UUID 未被拒绝: " + json.dumps(r13, ensure_ascii=False))
    server.managed_mark("vm-dup", "created")
    r14 = server.create_vm({"vmid": "114", "template": "macOS-libvirt.xml",
        "substitutions": {"NAME": "vm-dup", "STORAGE": str(macdir)}})
    if r14.get("ok") or "已在本应用管理清单" not in r14.get("error", ""):
        die("清单内重名域未被拒绝: " + json.dumps(r14, ensure_ascii=False))
    r15 = server.create_vm({"vmid": "115", "template": "macOS-libvirt.xml",
        "substitutions": {"NAME": "vm-create15", "STORAGE": str(macdir), "DISKSIZE": "5G"}})
    if r15.get("ok") or "至少" not in r15.get("error", ""):
        die("过小磁盘未被拒绝: " + json.dumps(r15, ensure_ascii=False))
    r16 = server.create_vm({"vmid": "116", "template": "macOS-libvirt.xml",
        "substitutions": {"NAME": "vm-create16", "STORAGE": str(macdir), "DISKSIZE": "5000M"}})
    if r16.get("ok") or "至少" not in r16.get("error", ""):
        die("按 M 折算过小磁盘未被拒绝: " + json.dumps(r16, ensure_ascii=False))

    r3 = server.create_vm({"vmid": "103", "template": "macOS-libvirt.xml",
        "install_media": str(macdir / "note.txt"),
        "substitutions": {"NAME": "vm-create3", "STORAGE": str(macdir)}})
    if r3.get("ok"):
        die("非法介质扩展名未被拒绝")
    r4 = server.create_vm({"vmid": "104", "template": "macOS-libvirt.xml",
        "install_media": "/etc/evil.iso",
        "substitutions": {"NAME": "vm-create4", "STORAGE": str(macdir)}})
    if r4.get("ok"):
        die("越界介质未被拒绝")
    r5 = server.create_vm({"vmid": "105", "template": "macOS-libvirt.xml",
        "substitutions": {"NAME": "vm-create5", "STORAGE": str(macdir), "DISKSIZE": "abc"}})
    if r5.get("ok"):
        die("非法磁盘大小未被拒绝")
    r6 = server.create_vm({"vmid": "106", "template": "macOS-libvirt.xml",
        "substitutions": {"NAME": "vm-create6", "STORAGE": "/etc/evil"}})
    if r6.get("ok"):
        die("越界存储目录未被拒绝")
    r7 = server.create_vm({"vmid": "107", "template": "macOS-libvirt.xml",
        "substitutions": {"NAME": "vm-create7", "MEMORY": "512", "STORAGE": str(macdir)}})
    if r7.get("ok") or "内存" not in r7.get("error", ""):
        die("新建非法内存未被拒绝: " + json.dumps(r7, ensure_ascii=False))
    r8 = server.create_vm({"vmid": "108", "template": "macOS-libvirt.xml",
        "substitutions": {"NAME": "vm-create8", "CORES": "99", "STORAGE": str(macdir)}})
    if r8.get("ok") or "核数" not in r8.get("error", ""):
        die("新建非法核数未被拒绝: " + json.dumps(r8, ensure_ascii=False))
    if "qemu-img create -f qcow2" not in calls.read_text():
        die("未调用 qemu-img 建系统盘")
    print("  [ok] 新建自动建盘 + 可选引导介质 + 网桥自动选")

    # --- v1.0.1：浏览选择器扩展名过滤 ---
    bdir = macdir / "browse-media"
    bdir.mkdir(exist_ok=True)
    for fn in ("golden.qcow2", "oc.iso", "esp.img", "backup.tar.gz", "note.txt"):
        (bdir / fn).write_bytes(b"X")
    def _bnames(res):
        return sorted(f["name"] for f in res.get("files", []))
    r_def = server.export_browse(str(bdir))
    if _bnames(r_def) != ["backup.tar.gz"]:
        die("默认扩展名过滤错误: " + str(_bnames(r_def)))
    r_q = server.export_browse(str(bdir), ["qcow2", "img"])
    if _bnames(r_q) != ["esp.img", "golden.qcow2"]:
        die("qcow2/img 过滤错误: " + str(_bnames(r_q)))
    r_i = server.export_browse(str(bdir), ["iso", "img"])
    if _bnames(r_i) != ["esp.img", "oc.iso"]:
        die("iso/img 过滤错误: " + str(_bnames(r_i)))
    print("  [ok] 浏览选择器扩展名过滤（默认 tar.gz / qcow2,img / iso,img）")

    # --- 2. CMD overlay op ---
    cid = "ovtest"
    cmd = tmp / "pkgvar" / ("CMD_%s_1.json" % cid)
    cmd.write_text(json.dumps({"op": "overlay", "name": "macOS-cmd1", "start": False}),
                   encoding="utf-8")
    server._run_cmd_file(str(cmd))
    parts = sorted((tmp / "pkgvar").glob("R_%s_*" % cid))
    if not parts:
        die("CMD overlay 未产生 R_* 结果文件")
    chunks = []
    for p in parts:
        m = re.search(r"_\d+of\d+_([A-Za-z0-9_\-=]*)\.txt$", p.name)
        if m:
            chunks.append(m.group(1))
    decoded = base64.urlsafe_b64decode("".join(chunks)).decode("utf-8")
    if '"ok": true' not in decoded or "macOS-cmd1" not in decoded:
        die("CMD overlay 回传结果异常: " + decoded[:300])
    if cmd.exists():
        die("CMD 文件未清理")

    # --- 3. HTTP API ---
    sock = tmp / "app.sock"
    proc = subprocess.Popen(
        [sys.executable, str(SRC / "server.py"), "--port", str(PORT),
         "--socket", str(sock), "--server-dir", str(SRC),
         "--pkgvar", str(tmp / "pkgvar")],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        for _ in range(30):
            try:
                urllib.request.urlopen("http://127.0.0.1:%d/api/version" % PORT, timeout=1).read()
                break
            except Exception:
                time.sleep(0.2)
        else:
            die("HTTP 服务未就绪")
        def get(path):
            r = urllib.request.urlopen("http://127.0.0.1:%d%s" % (PORT, path), timeout=5)
            return r.headers, json.loads(r.read().decode("utf-8"))
        h, v = get("/api/version")
        # 期望版本从 manifest 读，避免每次发版都改测试
        with open(os.path.join(ROOT, "fn-vm-manager", "manifest"), encoding="utf-8") as f:
            want = re.search(r"^version\s*=\s*(\S+)", f.read(), flags=re.M).group(1)
        if v.get("version") != want or "no-store" not in (h.get("Cache-Control") or ""):
            die("/api/version 或缓存头异常")
        _, cfg = get("/api/config")
        if cfg["defaults"]["golden"] != str(golden):
            die("/api/config 向导默认值异常")
        req = urllib.request.Request(
            "http://127.0.0.1:%d/api/vm/clone-overlay" % PORT,
            data=json.dumps({"name": "macOS-http1", "start": False}).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=10) as r:
            api_res = json.loads(r.read().decode("utf-8"))
        if not api_res.get("ok") or not Path(api_res["overlay"]).is_file():
            die("HTTP clone-overlay 失败: " + json.dumps(api_res, ensure_ascii=False))
        r = urllib.request.urlopen("http://127.0.0.1:%d/" % PORT, timeout=5)
        page = r.read().decode("utf-8")
        if "派生测试副本" not in page or "no-store" not in (r.headers.get("Cache-Control") or ""):
            die("前端页面或 no-store 头异常")
        # 0.4.3：能力自检非阻塞 + 落盘缓存 + 秒回 + 强制刷新不阻塞
        t0 = time.time()
        _, cap = get("/api/capability")
        if not cap.get("ok") or not (cap.get("pending") or cap.get("cached")):
            die("/api/capability 非阻塞状态异常: " + json.dumps(cap, ensure_ascii=False)[:200])
        if time.time() - t0 > 5:
            die("/api/capability 阻塞超过 5s")
        cpath = tmp / "pkgvar" / "capability_cache.json"
        for _ in range(20):
            if cpath.is_file():
                break
            time.sleep(0.5)
        if not cpath.is_file():
            die("capability_cache.json 未落盘")
        _, cap2 = get("/api/capability")
        if not cap2.get("cached") or cap2.get("pending") or "age_sec" not in cap2:
            die("capability 缓存命中异常: " + json.dumps(cap2, ensure_ascii=False)[:200])
        if isinstance(cap2.get("checks"), list):
            ckeys = [c.get("key") for c in cap2["checks"]]
            for need in ("applesmc", "ovmf", "e1000", "penryn"):
                if need not in ckeys:
                    die("capability 缺分项 %s：%r" % (need, ckeys))
        t1 = time.time()
        _, cap3 = get("/api/capability?refresh=1")
        if time.time() - t1 > 5 or not cap3.get("ok"):
            die("capability 强制刷新阻塞或异常")

        # --- 4. 域详情 / 端口 / 生命周期 / 快照 / XML 编辑 ---
        def post(path, body):
            req = urllib.request.Request(
                "http://127.0.0.1:%d%s" % (PORT, path),
                data=json.dumps(body).encode("utf-8"),
                headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=10) as r:
                return json.loads(r.read().decode("utf-8"))
        _, det = get("/api/vm/golden-domain/detail")
        if not det.get("ok") or det.get("vnc_port") != 5900 or det.get("serial_port") != 4555:
            die("vm_detail 端口解析异常: " + json.dumps(det, ensure_ascii=False)[:200])
        _, snaps = get("/api/vm/golden-domain/snapshots")
        if not snaps.get("ok") or snaps["snapshots"][0]["name"] != "snap1" or snaps.get("current") != "snap1":
            die("snapshot-list 解析异常: " + json.dumps(snaps, ensure_ascii=False)[:200])
        for act in ("suspend", "resume", "reboot"):
            r = post("/api/vm/golden-domain/" + act, {})
            if not r.get("ok") or r.get("action") != act:
                die("生命周期动作异常 " + act + ": " + json.dumps(r, ensure_ascii=False)[:200])

        # 0.7.2 用的本地收信端：验证告警真的发出去了
        import http.server as _hs
        _recv = []

        class _Hook(_hs.BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                _recv.append({"path": self.path,
                              "body": self.rfile.read(n).decode("utf-8", "replace")})
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":1}')

            def log_message(self, *a):
                pass

        _hook_srv = _hs.HTTPServer(("127.0.0.1", 0), _Hook)
        threading.Thread(target=_hook_srv.serve_forever, daemon=True).start()
        _hook = "http://127.0.0.1:%d/hook" % _hook_srv.server_address[1]

        def diag_round(trigger="selftest"):
            post("/api/diag/run", {"trigger": trigger})
            for _ in range(80):
                _, stt = get("/api/diag/status")
                if not stt.get("running"):
                    return stt
                time.sleep(0.2)
            return stt

        # --- 4a. 0.6.8：开机自启 + 批量生命周期 ---
        _, det2 = get("/api/vm/golden-domain/detail")
        if det2.get("autostart") is not False or det2.get("persistent") is not True:
            die("detail 未带 autostart/persistent: " + json.dumps(det2, ensure_ascii=False)[:200])
        r = post("/api/vm/golden-domain/autostart", {"enable": True})
        if not r.get("ok") or not r.get("autostart"):
            die("开启自启失败: " + json.dumps(r, ensure_ascii=False)[:200])
        _, det3 = get("/api/vm/golden-domain/detail")
        if det3.get("autostart") is not True:
            die("自启状态未生效: " + json.dumps(det3, ensure_ascii=False)[:200])
        r = post("/api/vm/golden-domain/autostart", {})
        if not r.get("ok") or r.get("autostart") is not False:
            die("自启翻转（不传 enable）失败: " + json.dumps(r, ensure_ascii=False)[:200])
        r = post("/api/vms/action", {"names": ["golden-domain"], "action": "start"})
        if not r.get("ok") or r.get("count") != 1 or r.get("failed"):
            die("批量启动异常: " + json.dumps(r, ensure_ascii=False)[:200])
        r = post("/api/vms/action", {"names": ["golden-domain"], "action": "destroy"})
        if r.get("ok") or "不支持" not in (r.get("error") or ""):
            die("批量接口未拦住 destroy: " + json.dumps(r, ensure_ascii=False)[:200])
        r = post("/api/vms/action", {"names": [], "action": "start"})
        if r.get("ok"):
            die("批量接口对空选择未报错")

        # --- 4a2. 0.6.9：磁盘用量 + 批量任务化 + 移出/纳入 ---
        _, disk = get("/api/vm/golden-domain/disk")
        if not disk.get("ok") or disk.get("count", 0) < 1 or "human_actual" not in disk:
            die("磁盘用量读取异常: " + json.dumps(disk, ensure_ascii=False)[:250])
        if any(x.get("missing") for x in disk["disks"]):
            die("磁盘用量把存在的盘判成缺失: " + json.dumps(disk, ensure_ascii=False)[:250])
        _, disk2 = get("/api/vm/golden-domain/disk")
        if "cached" not in disk2:
            die("磁盘用量未走 30 秒缓存")
        r = post("/api/vms/action", {"names": ["golden-domain"], "action": "start", "async": True})
        if not r.get("ok") or not r.get("task"):
            die("批量异步任务未返回 task: " + json.dumps(r, ensure_ascii=False)[:200])
        st = {}
        for _ in range(40):
            _, st = get("/api/vms/action_status?task=" + r["task"])
            if st.get("done"):
                break
            time.sleep(0.2)
        if not st.get("done") or st.get("count") != 1 or st.get("failed"):
            die("批量任务进度异常: " + json.dumps(st, ensure_ascii=False)[:250])
        r = post("/api/vm/golden-domain/release", {})
        if not r.get("ok"):
            die("移出管理失败: " + json.dumps(r, ensure_ascii=False)[:200])
        _, vmman = get("/api/vms?filter=managed")
        if any(v["name"] == "golden-domain" for v in vmman["vms"]):
            die("移出后仍出现在管理清单")
        r = post("/api/vm/golden-domain/adopt", {})
        if not r.get("ok"):
            die("重新纳入管理失败: " + json.dumps(r, ensure_ascii=False)[:200])

        # --- 4a3. 0.7.0：快照空间 + 安全清理 + 体检 ---
        (tmp / "snaps-golden-domain").write_text("old1 30\nold2 20\nsnap1 10\n", encoding="utf-8")
        _, space = get("/api/vm/golden-domain/snapspace")
        if not space.get("ok") or space.get("count", 0) < 1 or not space.get("human_actual"):
            die("快照空间读取异常: " + json.dumps(space, ensure_ascii=False)[:250])
        if "reclaimable" not in space or not isinstance(space.get("disks"), list):
            die("快照空间缺少回收量/磁盘明细: " + json.dumps(space, ensure_ascii=False)[:250])
        inner = [x for d in space["disks"] for x in (d.get("internal") or [])]
        if not inner or inner[0].get("tag") != "snap1":
            die("qcow2 内部快照未解析: " + json.dumps(space, ensure_ascii=False)[:250])
        _, dg = get("/api/vm/golden-domain/diag")
        if not dg.get("ok") or dg.get("level") not in ("ok", "warn", "error") or not dg.get("checks"):
            die("单台体检异常: " + json.dumps(dg, ensure_ascii=False)[:250])
        ids = [c.get("id") for c in dg["checks"]]
        for need in ("block_error", "disk_missing", "fs_free", "snapshot_chain", "autostart"):
            if need not in ids:
                die("体检缺少检查项 " + need + ": " + json.dumps(ids, ensure_ascii=False)[:200])
        # 预演：keep=1 → 只留最新 snap1，old1/old2 进计划，且不真删
        r = post("/api/vm/golden-domain/snap-prune", {"keep": 1})
        if not r.get("ok") or not r.get("dry_run") or [p["name"] for p in r.get("plan") or []] != ["old1", "old2"]:
            die("快照清理预演异常: " + json.dumps(r, ensure_ascii=False)[:300])
        _, snaps_now = get("/api/vm/golden-domain/snapshots")
        if len(snaps_now.get("snapshots") or []) != 3:
            die("预演阶段不应真删快照")
        # keep 下限钳到 1
        r = post("/api/vm/golden-domain/snap-prune", {"keep": 0})
        if r.get("keep") != 1 or len(r.get("plan") or []) != 2:
            die("keep 下限未钳到 1: " + json.dumps(r, ensure_ascii=False)[:250])
        # 只删超过 25 天的：只剩 old1
        r = post("/api/vm/golden-domain/snap-prune", {"keep": 1, "older_days": 25})
        if [p["name"] for p in r.get("plan") or []] != ["old1"]:
            die("older_days 过滤异常: " + json.dumps(r, ensure_ascii=False)[:250])
        # 真删
        r = post("/api/vm/golden-domain/snap-prune", {"keep": 1, "dry_run": False})
        if not r.get("ok") or len(r.get("deleted") or []) != 2 or r.get("failed"):
            die("快照清理执行异常: " + json.dumps(r, ensure_ascii=False)[:300])
        _, snaps_left = get("/api/vm/golden-domain/snapshots")
        if [x["name"] for x in snaps_left.get("snapshots") or []] != ["snap1"]:
            die("清理后快照清单不对: " + json.dumps(snaps_left, ensure_ascii=False)[:250])
        # 批量体检
        r = post("/api/vms/diag", {"names": ["golden-domain", "win-domain"]})
        if not r.get("ok") or r.get("total") != 2 or "counts" not in r:
            die("批量体检异常: " + json.dumps(r, ensure_ascii=False)[:300])
        if any(it.get("level") not in ("ok", "warn", "error") for it in r.get("items") or []):
            die("批量体检结论非法")
        r = post("/api/vms/diag", {"names": []})
        if r.get("ok"):
            die("批量体检对空列表未报错")

        # --- 4a4. 0.7.1：自动巡检（配置 / 跑一轮 / 历史 / 阈值变化） ---
        _, dcfg = get("/api/diag")
        if not dcfg.get("ok") or not isinstance(dcfg.get("config"), dict):
            die("巡检配置读取异常: " + json.dumps(dcfg, ensure_ascii=False)[:250])
        r = post("/api/diag", {"enabled": True, "interval_min": 5, "fs_warn_pct": 20,
                               "fs_warn_gib": 0, "fs_err_gib": 0})
        if not r.get("ok") or r["config"]["interval_min"] != 5 or r["config"]["fs_warn_pct"] != 20:
            die("巡检配置保存异常: " + json.dumps(r, ensure_ascii=False)[:250])
        r = post("/api/diag", {"interval_min": 1})
        if not r.get("ok") or r["config"]["interval_min"] != 5:
            die("巡检间隔未按 5 分钟下限钳制: " + json.dumps(r, ensure_ascii=False)[:250])
        r = post("/api/diag", {"fs_warn_gib": 2, "fs_err_gib": 8})
        if not r.get("ok") or r["config"]["fs_err_gib"] > r["config"]["fs_warn_gib"]:
            die("err>warn 未拉平: " + json.dumps(r, ensure_ascii=False)[:250])
        # 阈值放宽到 99% → 仍算正常；收紧后被判警告
        r = post("/api/diag", {"fs_warn_pct": 20, "fs_warn_gib": 0, "fs_err_gib": 0})
        if not r.get("ok"):
            die("巡检阈值重置失败")
        rr = post("/api/diag/run", {"trigger": "selftest"})
        if not rr.get("ok") or not rr.get("task"):
            die("巡检任务未返回 task: " + json.dumps(rr, ensure_ascii=False)[:250])
        st = {}
        for _ in range(60):
            _, st = get("/api/diag/status")
            if not st.get("running"):
                break
            time.sleep(0.2)
        if st.get("running"):
            die("巡检任务没跑完: " + json.dumps(st, ensure_ascii=False)[:250])
        _, d1 = get("/api/diag")
        first = next((v for v in d1.get("vms") or [] if v["name"] == "golden-domain"), None)
        if not first or first.get("level") != "ok":
            die("阈值 20% 时不该报警告: " + json.dumps(d1, ensure_ascii=False)[:300])
        _, h1 = get("/api/diag/history?name=golden-domain")
        if len(h1.get("history") or []) != 1 or h1["history"][0].get("trigger") != "selftest":
            die("巡检历史未记录: " + json.dumps(h1, ensure_ascii=False)[:250])
        # 同结论再跑一次：不追加新纪录
        post("/api/diag/run", {"trigger": "selftest"})
        for _ in range(60):
            _, st = get("/api/diag/status")
            if not st.get("running"):
                break
            time.sleep(0.2)
        _, h2 = get("/api/diag/history?name=golden-domain")
        if len(h2.get("history") or []) != 1:
            die("同结论重复写入历史: " + json.dumps(h2, ensure_ascii=False)[:250])
        # 收紧阈值（要求余量 ≥ 12 GiB，实际只有 9.5 GiB）→ 结论变化，带 changed 标记
        post("/api/diag", {"fs_warn_pct": 20, "fs_warn_gib": 12, "fs_err_gib": 0})
        post("/api/diag/run", {"trigger": "selftest"})
        for _ in range(60):
            _, st = get("/api/diag/status")
            if not st.get("running"):
                break
            time.sleep(0.2)
        _, d2 = get("/api/diag")
        second = next((v for v in d2.get("vms") or [] if v["name"] == "golden-domain"), None)
        if not second or second.get("level") != "warn" or not second.get("changed") \
                or second.get("prev_level") != "ok":
            die("阈值收紧后结论/变化标记异常: " + json.dumps(d2, ensure_ascii=False)[:300])
        _, h3 = get("/api/diag/history?name=golden-domain")
        if len(h3.get("history") or []) != 2:
            die("结论变化未追加历史: " + json.dumps(h3, ensure_ascii=False)[:250])
        _, hall = get("/api/diag/history")
        if "golden-domain" not in (hall.get("history") or {}):
            die("全量历史缺少该域")
        # 关掉自动巡检：next_run 归零
        r = post("/api/diag", {"enabled": False})
        if not r.get("ok") or r.get("next_run"):
            die("关闭自动巡检后 next_run 未归零: " + json.dumps(r, ensure_ascii=False)[:250])
        post("/api/diag", {"enabled": True, "interval_min": 30, "fs_warn_pct": 10,
                           "fs_warn_gib": 10, "fs_err_gib": 1})

        # --- 4a5. 0.7.2：告警推送（渠道校验 / 测试 / 只推变化 / 去重 / 恢复 / 静默） ---
        _, nv = get("/api/notify")
        if not nv.get("ok") or len(nv.get("kinds") or []) != 4 or "config" not in nv:
            die("推送配置读取异常: " + json.dumps(nv, ensure_ascii=False)[:250])
        r = post("/api/notify", {"channels": [{"type": "ftp", "url": "http://x/y"},
                                              {"type": "webhook", "url": "不是地址"}]})
        if not r.get("ok") or r["config"]["channels"] or not r.get("dropped"):
            die("非法渠道未被过滤: " + json.dumps(r, ensure_ascii=False)[:250])
        r = post("/api/notify", {"quiet_from": "25:00", "quiet_to": "07:00"})
        if r.get("ok"):
            die("非法静默时段未被拦下: " + json.dumps(r, ensure_ascii=False)[:200])
        r = post("/api/notify", {"enabled": True, "notify_warn": True,
                                 "quiet_from": "", "quiet_to": "",
                                 "channels": [{"name": "selftest", "type": "webhook", "url": _hook}]})
        if not r.get("ok") or len(r["config"]["channels"]) != 1:
            die("合法渠道保存失败: " + json.dumps(r, ensure_ascii=False)[:250])
        r = post("/api/notify/test", {})
        if not r.get("ok") or not r.get("sent") or not _recv:
            die("测试消息没到收信端: " + json.dumps(r, ensure_ascii=False)[:250])
        if "fnvm" not in _recv[-1]["body"] or '"source": "fnvm"' not in _recv[-1]["body"]:
            die("webhook 报文格式不对: " + _recv[-1]["body"][:200])
        base = len(_recv)
        # 结论正常时不推
        post("/api/diag", {"fs_warn_pct": 20, "fs_warn_gib": 0, "fs_err_gib": 0})
        diag_round()
        if len(_recv) != base:
            die("正常结论不该推送（收到 %d 条）" % (len(_recv) - base))
        # 变坏成 warning：推一条
        post("/api/diag", {"fs_warn_pct": 20, "fs_warn_gib": 12, "fs_err_gib": 0})
        diag_round()
        if len(_recv) != base + 1:
            die("变坏后未推送警告（收到 %d 条）" % (len(_recv) - base))
        if "体检警告" not in _recv[-1]["body"]:
            die("警告报文标题不对: " + _recv[-1]["body"][:200])
        # 同结论再跑：不重复推
        diag_round()
        if len(_recv) != base + 1:
            die("同一结论被重复推送")
        # 恢复：推一条「已恢复」
        post("/api/diag", {"fs_warn_pct": 20, "fs_warn_gib": 0, "fs_err_gib": 0})
        diag_round()
        if len(_recv) != base + 2 or "已恢复" not in _recv[-1]["body"]:
            die("恢复通知缺失或标题不对: " + (("收到 %d 条" % (len(_recv) - base)) + (_recv[-1]["body"][:160] if _recv else "")))
        # 静默时段：warning 被压掉，error 仍然发
        now_h = time.localtime().tm_hour
        post("/api/notify", {"quiet_from": "%02d:00" % now_h,
                             "quiet_to": "%02d:00" % ((now_h + 2) % 24),
                             "allow_error_in_quiet": True, "notify_warn": True})
        _, nv2 = get("/api/notify")
        if not nv2.get("quiet_now"):
            die("静默时段判定异常: " + json.dumps(nv2.get("config"), ensure_ascii=False)[:200])
        mark = len(_recv)
        post("/api/diag", {"fs_warn_pct": 20, "fs_warn_gib": 12, "fs_err_gib": 0})
        diag_round()
        if len(_recv) != mark:
            die("静默时段内仍推了警告")
        post("/api/diag", {"fs_warn_pct": 20, "fs_warn_gib": 100, "fs_err_gib": 100})
        diag_round()
        if len(_recv) != mark + 1 or "体检异常" not in _recv[-1]["body"]:
            die("静默时段内 error 未推送: " + (("收到 %d 条" % (len(_recv) - mark))))
        _, nvh = get("/api/notify")
        if not nvh.get("log") or len(nvh["log"]) < 4:
            die("推送记录没留档: " + json.dumps(nvh.get("log"), ensure_ascii=False)[:200])
        # 收尾：关掉推送与静默，阈值回默认，避免影响后续用例
        post("/api/notify", {"enabled": False, "quiet_from": "", "quiet_to": "", "notify_warn": False})
        post("/api/diag", {"fs_warn_pct": 10, "fs_warn_gib": 10, "fs_err_gib": 1})

        # --- 4a6. 0.7.3：多台合并摘要 / 静默积压补发 / 失败重试 / 记录分页 ---
        # 摘要合并：用独立数据目录在进程内直接校验（不干扰上面的线上配置）
        nd = tmp / "nodetest"
        nd.mkdir()
        old_pv = server.PKG_VAR
        server.PKG_VAR = str(nd)
        try:
            r = server.notify_cfg_save({"enabled": True, "notify_warn": True, "quiet_digest": True,
                                        "quiet_from": "", "quiet_to": "",
                                        "channels": [{"name": "selftest", "type": "webhook",
                                                      "url": _hook}]})
            if not r.get("ok") or r["config"].get("quiet_digest") is not True:
                die("quiet_digest 保存失败: " + json.dumps(r, ensure_ascii=False)[:200])
            d_base = len(_recv)
            two = [{"name": "vm-alpha", "level": "error", "summary": "a", "issues": ["磁盘缺失"],
                    "check_ids": ["disk_missing", "fs_free"]},
                   {"name": "vm-beta", "level": "warn", "summary": "b", "issues": ["内存气球"],
                    "check_ids": ["balloon"]}]
            out = server.notify_evaluate(two)
            if len(_recv) != d_base + 1:
                die("多台同时异常未合并成一条（收到 %d 条）" % (len(_recv) - d_base))
            body = _recv[-1]["body"]
            if "巡检摘要" not in body or "vm-alpha" not in body or "vm-beta" not in body:
                die("摘要内容缺域或标题不对: " + body[:300])
            if "磁盘缺失" not in body or "1 台有问题" not in body:
                die("摘要没带问题细节或计数: " + body[:300])
            if not (out and out[0].get("digest") and out[0].get("count") == 2):
                die("摘要返回结构不对: " + json.dumps(out, ensure_ascii=False)[:250])
            server.notify_evaluate(two)
            if len(_recv) != d_base + 1:
                die("同一批摘要被重复推送")
            # 单台变化仍走原来的单条报文
            server.notify_evaluate([{"name": "vm-gamma", "level": "error", "summary": "c",
                                     "issues": ["仅剩 1 GB"], "check_ids": ["fs_free"]}])
            if len(_recv) != d_base + 2 or "体检异常" not in _recv[-1]["body"]:
                die("单台异常报文被摘要化: " + (_recv[-1]["body"][:200] if _recv else ""))
            # 静默积压补发：静默期内压住，退出后补一条，且只补一次
            now_q = time.localtime()
            server.notify_cfg_save({"quiet_from": "%02d:%02d" % (now_q.tm_hour, now_q.tm_min),
                                    "quiet_to": "%02d:%02d" % ((now_q.tm_hour + 2) % 24, now_q.tm_min),
                                    "quiet_digest": True})
            d_mark = len(_recv)
            server.notify_evaluate([{"name": "vm-delta", "level": "warn", "summary": "d",
                                     "issues": ["警告项"], "check_ids": ["warn_only"]}])
            if len(_recv) != d_mark:
                die("静默时段内仍推了警告")
            server.notify_cfg_save({"quiet_from": "", "quiet_to": ""})
            server.notify_evaluate([{"name": "vm-delta", "level": "warn", "summary": "d",
                                     "issues": ["警告项"], "check_ids": ["warn_only"]}])
            if len(_recv) != d_mark + 1 or "静默期积压" not in _recv[-1]["body"]:
                die("退出静默后未补发积压摘要: " + (("收到 %d 条 " % (len(_recv) - d_mark)) +
                                              (_recv[-1]["body"][:200] if _recv else "")))
            server.notify_evaluate([{"name": "vm-delta", "level": "warn", "summary": "d",
                                     "issues": ["警告项"], "check_ids": ["warn_only"]}])
            if len(_recv) != d_mark + 1:
                die("积压摘要被重复补发")
            # 分页查询直接读这个独立目录里的记录
            h1 = server.notify_history(2, 0)
            if h1.get("total", 0) < 3 or len(h1.get("items") or []) != 2:
                die("记录分页首页异常: " + json.dumps(h1, ensure_ascii=False)[:250])
            h2 = server.notify_history(2, 2)
            if not h2.get("items") or h2.get("offset") != 2:
                die("记录分页第二页异常: " + json.dumps(h2, ensure_ascii=False)[:250])
            h3 = server.notify_history(50, 0, "info")
            if any((i.get("level") != "info") for i in (h3.get("items") or [])):
                die("按级别过滤失效")
            h4 = server.notify_history(50, 0, "", "vm-delta")
            if not h4.get("items"):
                die("按域过滤没命中积压记录")
            if h4.get("max_log") != 200 or server.NOTIFY_LOG_MAX != 200:
                die("记录上限不是 200")
        finally:
            server.PKG_VAR = old_pv
        # 失败重试：不通的地址应打三次再放弃（走线上接口）
        r = post("/api/notify", {"enabled": True, "notify_warn": True, "quiet_from": "",
                                 "quiet_to": "", "channels": [{"name": "dead", "type": "webhook",
                                                               "url": "http://127.0.0.1:9/x"}]})
        if not r.get("ok"):
            die("死地址渠道保存失败: " + json.dumps(r, ensure_ascii=False)[:200])
        r = post("/api/notify/test", {})
        if r.get("ok") or not r.get("sent") or (r["sent"][0].get("attempts") or 0) != 3:
            die("失败重试次数不对: " + json.dumps(r, ensure_ascii=False)[:250])
        # 分页接口走 HTTP 也要通
        _, hh = get("/api/notify/history?limit=2&offset=0")
        if not hh.get("ok") or hh.get("limit") != 2 or len(hh.get("items") or []) > 2:
            die("HTTP 分页接口异常: " + json.dumps(hh, ensure_ascii=False)[:250])
        # 收尾：停推送、清渠道、阈值回默认
        post("/api/notify", {"enabled": False, "notify_warn": False, "quiet_from": "",
                             "quiet_to": "", "channels": []})
        post("/api/diag", {"fs_warn_pct": 10, "fs_warn_gib": 10, "fs_err_gib": 1})
        _hook_srv.shutdown()

        # --- 4a7. 0.7.4：导出 / 导入（拍平镜像、换名换设备、安全校验） ---
        def xwait(tid, limit=160):
            job = {}
            for _ in range(limit):
                _, job = get("/api/transfer/status?task=" + tid)
                if not job.get("running"):
                    return job
                time.sleep(0.25)
            return job

        _, ex0 = get("/api/exports")
        if not ex0.get("ok") or ex0.get("files"):
            die("导出目录初始状态异常: " + json.dumps(ex0, ensure_ascii=False)[:200])
        r = post("/api/exports/config", {"compress": True})
        if not r.get("ok") or r["config"].get("compress") is not True:
            die("导出配置保存失败: " + json.dumps(r, ensure_ascii=False)[:200])
        r = post("/api/exports/config", {"dir": "/etc/evil"})
        if r.get("ok"):
            die("导出目录越界未被拦下")
        leg_dir = str(tmp / "exports-dir")
        r = post("/api/exports/config", {"dir": leg_dir})
        if not r.get("ok") or r["config"].get("dir") != leg_dir:
            die("导出目录合法路径保存失败: " + json.dumps(r, ensure_ascii=False)[:200])
        _, ex1 = get("/api/exports")
        if ex1.get("config", {}).get("dir") != leg_dir:
            die("导出目录未持久化: " + json.dumps(ex1, ensure_ascii=False)[:200])
        # 运行中不许整机导出
        (tmp / "state-golden-domain").write_text("running", encoding="utf-8")
        r = post("/api/vm/golden-domain/export", {"mode": "full"})
        if r.get("ok"):
            die("运行中仍允许整机导出")
        (tmp / "state-golden-domain").write_text("shut off", encoding="utf-8")
        # 仅配置导出
        r = post("/api/vm/golden-domain/export", {"mode": "config"})
        if not r.get("ok") or not r.get("task"):
            die("配置导出未返回任务: " + json.dumps(r, ensure_ascii=False)[:200])
        j1 = xwait(r["task"])
        if j1.get("error") or not (j1.get("result") or {}).get("ok"):
            die("配置导出失败: " + json.dumps(j1, ensure_ascii=False)[:300])
        cfg_tar = j1["result"]["file"]
        if not cfg_tar.endswith(".tar.gz"):
            die("导出文件名不对: " + cfg_tar)
        _, ex1 = get("/api/exports")
        if len(ex1.get("files") or []) != 1:
            die("导出列表没看到包: " + json.dumps(ex1, ensure_ascii=False)[:250])
        man1 = (ex1["files"][0] or {}).get("manifest") or {}
        if man1.get("format") != "fnvm-export" or man1.get("domain") != "golden-domain" or man1.get("mode") != "config":
            die("清单内容不对: " + json.dumps(man1, ensure_ascii=False)[:250])
        # 整机导出（含盘，压缩）
        r = post("/api/vm/golden-domain/export", {"mode": "full", "compress": True})
        j2 = xwait(r["task"], 240)
        if j2.get("error") or not (j2.get("result") or {}).get("ok"):
            die("整机导出失败: " + json.dumps(j2, ensure_ascii=False)[:300])
        full_tar = j2["result"]["file"]
        if not j2["result"].get("disks"):
            die("整机导出没有盘: " + json.dumps(j2["result"], ensure_ascii=False)[:250])
        _, ex2 = get("/api/exports")
        if len(ex2.get("files") or []) != 2:
            die("整机导出没进列表")
        # 下载：gzip 魔数 + 路径穿越被拒
        dl = urllib.request.urlopen("http://127.0.0.1:%d/api/exports/download?file=%s" % (PORT, full_tar), timeout=20)
        head = dl.read(2)
        if head[:2] != b"\x1f\x8b":
            die("下载内容不是 gzip: %r" % head)
        dl.close()
        try:
            urllib.request.urlopen("http://127.0.0.1:%d/api/exports/download?file=../../etc/passwd" % PORT, timeout=5)
            die("下载路径穿越未被拒")
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                die("路径穿越返回码不是 404: %s" % exc.code)
        # 导入整机包
        rb = post("/api/vm/import", {"file": full_tar, "name": "macOS-impbad", "outdir": "/etc"})
        if rb.get("ok") or "数据卷" not in rb.get("error", ""):
            die("导入越界输出目录未被拒绝: " + json.dumps(rb, ensure_ascii=False)[:200])
        r = post("/api/vm/import", {"file": full_tar, "name": "macOS-imp1", "start": False, "outdir": str(outdir)})
        if not r.get("ok") or not r.get("task"):
            die("导入未返回任务: " + json.dumps(r, ensure_ascii=False)[:250])
        j3 = xwait(r["task"], 240)
        res3 = j3.get("result") or {}
        if j3.get("error") or not res3.get("ok"):
            die("导入失败: " + json.dumps(j3, ensure_ascii=False)[:350])
        if res3.get("vnc_port") in (5900,) or not res3.get("disks"):
            die("导入后端口/磁盘异常: " + json.dumps(res3, ensure_ascii=False)[:250])
        dx = tmp / "defined-macOS-imp1.xml"
        if not dx.is_file():
            die("导入后没有 define 记录")
        got = dx.read_text(encoding="utf-8")
        if "<name>macOS-imp1</name>" not in got:
            die("导入 XML 名称没换: " + got[:200])
        if any(("macOS-imp1-" in d) is False for d in res3["disks"]):
            die("导入磁盘没落到新名字下: " + json.dumps(res3["disks"], ensure_ascii=False)[:200])
        if not all(str(d).startswith(str(outdir)) for d in res3["disks"]):
            die("导入磁盘没落在输出目录: " + json.dumps(res3["disks"], ensure_ascii=False)[:200])
        mjson = json.loads((tmp / "pkgvar" / "managed.json").read_text(encoding="utf-8"))
        if "macOS-imp1" not in (mjson.get("domains") or {}):
            die("导入的域没登记进 managed.json")
        if (mjson.get("domains") or {}).get("macOS-imp1", {}).get("source") != "import":
            die("managed 来源标记不是 import")
        # 同名再来一次要被拒
        r = post("/api/vm/import", {"file": full_tar, "name": "macOS-imp1"})
        if r.get("ok"):
            die("同名重复导入未被拒")
        # 包内路径穿越：拒绝解包
        bad = tmp / "evil.tar.gz"
        with tarfile.open(bad, "w:gz") as tf:
            data = b"<!DOCTYPE html>"
            ti = tarfile.TarInfo("../evil.txt")
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
            man = json.dumps({"format": "fnvm-export", "v": 1, "files": [],
                              "domain": {"name": "x"}, "size": 0}).encode()
            ti2 = tarfile.TarInfo("fnvm-export.json")
            ti2.size = len(man)
            tf.addfile(ti2, io.BytesIO(man))
            dom = b"<domain><name>x</name></domain>"
            ti3 = tarfile.TarInfo("domain.xml")
            ti3.size = len(dom)
            tf.addfile(ti3, io.BytesIO(dom))
        r = post("/api/vm/import", {"file": str(bad), "name": "evil-imp"})
        if not r.get("ok"):
            die("安全包导入任务未启动:" + json.dumps(r, ensure_ascii=False)[:200])
        j4 = xwait(r["task"], 120)
        if "不安全" not in (j4.get("error") or ""):
            die("包内穿越路径未被拒: " + json.dumps(j4, ensure_ascii=False)[:250])
        # 删掉多余的导出包
        for f in (cfg_tar,):
            r = post("/api/exports/delete", {"file": f})
            if not r.get("ok"):
                die("删除导出包失败: " + json.dumps(r, ensure_ascii=False)[:200])
        (tmp / "state-golden-domain").unlink(missing_ok=True)

        # --- 4a8. 0.7.5：导入预览 / 覆盖同名域 / 定时导出 ---
        (tmp / "state-golden-domain").write_text("shut off", encoding="utf-8")
        r = post("/api/vm/golden-domain/export", {"mode": "full", "compress": True})
        if not r.get("ok"):
            die("4a8 整机导出没启动: " + json.dumps(r, ensure_ascii=False)[:200])
        j5 = xwait(r["task"], 180)
        if j5.get("error"):
            die("4a8 整机导出失败: " + json.dumps(j5, ensure_ascii=False)[:250])
        full2 = (j5.get("result") or {}).get("file") or ""
        if not full2:
            die("4a8 没拿到导出文件名")
        # 预览：清单/空间/冲突
        _h, pv = get("/api/exports/preview?file=" + urllib.parse.quote(full2) + "&name=macOS-imp1")
        if not pv.get("ok"):
            die("预览接口失败: " + json.dumps(pv, ensure_ascii=False)[:250])
        if pv.get("mode") != "full" or (pv.get("disk_count") or 0) < 1 or not pv.get("nvram"):
            die("预览清单不对: " + json.dumps({k: pv.get(k) for k in ("mode", "disk_count", "nvram")}, ensure_ascii=False))
        if not pv.get("exists"):
            die("预览没识别出同名域已存在")
        if not pv.get("space_ok"):
            die("预览空间判断不对: %r / %r" % (pv.get("need"), pv.get("free")))
        if not (pv.get("created_text") and pv.get("uuid")):
            die("预览缺导出时间/UUID")
        _h, pv2 = get("/api/exports/preview?file=" + urllib.parse.quote(full2) + "&name=macOS-fresh")
        if pv2.get("exists"):
            die("预览对新名字误报已存在")
        _h, _pv3 = get("/api/exports/preview?file=../../etc/passwd")
        if _pv3.get("ok"):
            die("预览接口没拦住路径穿越")
        # 绝对路径引用 NAS 上的备份包（下拉只列 exports 目录，另一来源可直接填卷内路径）
        abs_tar = str(outdir / full2)
        shutil.copy(os.path.join(server.export_dir(), full2), abs_tar)
        _h, pv_abs = get("/api/exports/preview?file=" + urllib.parse.quote(abs_tar) + "&name=macOS-fresh")
        if not pv_abs.get("ok"):
            die("绝对路径预览失败: " + json.dumps(pv_abs, ensure_ascii=False)[:250])
        if (pv_abs.get("disk_count") or 0) < 1:
            die("绝对路径预览清单不对: " + json.dumps(pv_abs, ensure_ascii=False)[:250])
        # 飞牛系统目录用 @ 前缀（@appdata/@appcenter），绝对路径来源也要能读这类目录下的包
        at_dir = tmp / "vol3" / "@appdata" / "FNVMac" / "exports"
        at_dir.mkdir(parents=True, exist_ok=True)
        at_tar = str(at_dir / full2)
        shutil.copy(os.path.join(server.export_dir(), full2), at_tar)
        _h, pv_at = get("/api/exports/preview?file=" + urllib.parse.quote(at_tar) + "&name=macOS-fresh")
        if not pv_at.get("ok"):
            die("@ 目录绝对路径预览失败: " + json.dumps(pv_at, ensure_ascii=False)[:250])
        if (pv_at.get("disk_count") or 0) < 1:
            die("@ 目录绝对路径预览清单不对: " + json.dumps(pv_at, ensure_ascii=False)[:250])
        # 浏览选择器：卷根可开、目录只列 .tar.gz、拒穿越与白名单外路径
        _h, br = get("/api/exports/browse")
        if not br.get("ok"):
            die("浏览卷根失败: " + json.dumps(br, ensure_ascii=False)[:200])
        _h, br_o = get("/api/exports/browse?dir=" + urllib.parse.quote(str(outdir)))
        if not br_o.get("ok"):
            die("浏览目录失败: " + json.dumps(br_o, ensure_ascii=False)[:200])
        if not any(f["path"].endswith(full2) for f in br_o.get("files", [])):
            die("浏览没列出备份包: " + json.dumps(br_o, ensure_ascii=False)[:200])
        _h, br_at = get("/api/exports/browse?dir=" + urllib.parse.quote(str(at_dir)))
        if not br_at.get("ok") or not any(f["path"].endswith(full2) for f in br_at.get("files", [])):
            die("@ 目录浏览没列出备份包: " + json.dumps(br_at, ensure_ascii=False)[:200])
        _h, br_x = get("/api/exports/browse?dir=../../etc/passwd")
        if br_x.get("ok"):
            die("浏览没拦住路径穿越")
        _h, br_e = get("/api/exports/browse?dir=" + urllib.parse.quote("/etc/hostname"))
        if br_e.get("ok"):
            die("浏览没拦住白名单外路径")
        # 覆盖同名域导入：旧定义要留备份
        r = post("/api/vm/import", {"file": full2, "name": "macOS-imp1", "replace": True, "outdir": str(outdir)})
        if not r.get("ok"):
            die("覆盖导入没启动: " + json.dumps(r, ensure_ascii=False)[:250])
        if not r.get("replaced") or not r.get("backup") or not os.path.isfile(r["backup"]):
            die("覆盖导入没有备份旧 XML: " + json.dumps(r, ensure_ascii=False)[:250])
        j6 = xwait(r["task"], 180)
        if j6.get("error") or not (j6.get("result") or {}).get("ok"):
            die("覆盖导入失败: " + json.dumps(j6, ensure_ascii=False)[:300])
        # 定时导出：配置保存 + 立刻跑一轮 + 保留份数清理
        r = post("/api/export/schedule", {"enabled": True, "hours": 6, "mode": "config",
                                          "keep": 1, "compress": True,
                                          "names": ["golden-domain"]})
        if not r.get("ok") or (r.get("config") or {}).get("hours") != 6:
            die("定时导出配置没存上: " + json.dumps(r, ensure_ascii=False)[:250])
        if not post("/api/export/schedule", {"hours": 0}).get("ok") is False:
            die("定时导出小时数越界没被拦")
        if not post("/api/export/schedule", {"keep": 99}).get("ok") is False:
            die("定时导出保留份数越界没被拦")
        _h, st = get("/api/export/schedule")
        if not st.get("ok") or not st.get("config", {}).get("enabled"):
            die("定时导出状态读不回来: " + json.dumps(st, ensure_ascii=False)[:250])
        if not (st.get("next") or 0) > 0:
            die("定时导出没有下次执行时间")
        if (st.get("targets") or []) != ["golden-domain"]:
            die("定时导出目标域不对（names 生效但多了别的域）: " + json.dumps(st.get("targets"), ensure_ascii=False)[:200])
        if not post("/api/export/schedule", {"names": ["../evil"]}).get("ok") is False:
            die("定时导出非法域名没被拦")
        r = post("/api/export/schedule/run", {})
        if not r.get("ok"):
            die("立即执行定时导出失败: " + json.dumps(r, ensure_ascii=False)[:250])
        sched_files = []
        for _ in range(120):
            time.sleep(1)
            _h, _ex = get("/api/exports")
            sched_files = [f["file"] for f in (_ex.get("files") or [])
                           if (f.get("manifest") or {}).get("auto")]
            _h, st2 = get("/api/export/schedule")
            if sched_files and not st2.get("running") and st2.get("result"):
                break
        if not sched_files:
            die("定时导出没产出带 auto 标记的包")
        if "golden-domain" not in (st2.get("result") or ""):
            die("定时导出结果没写域: " + (st2.get("result") or "")[:200])
        # 再跑一轮，keep=1 应把上一轮的旧包清掉
        sched_before = set(sched_files)
        post("/api/export/schedule/run", {})
        kept = []
        for _ in range(120):
            time.sleep(1)
            _h, _ex2 = get("/api/exports")
            kept = [f["file"] for f in (_ex2.get("files") or [])
                    if (f.get("manifest") or {}).get("auto")]
            _h, st3 = get("/api/export/schedule")
            if len(kept) <= 1 and not st3.get("running"):
                break
        if len(kept) > 1:
            die("保留份数没生效，还剩 %d 个: %s" % (len(kept), kept))
        if not (set(kept) - sched_before):
            die("第二轮定时导出没产出新包")
        post("/api/export/schedule", {"enabled": False})
        (tmp / "state-golden-domain").unlink(missing_ok=True)

        # --- 4b. 删除域定义（POST /api/vm/<name>/undefine，0.5.4） ---
        r = post("/api/vm/golden-domain/undefine", {})
        if r.get("ok") or "运行" not in (r.get("error") or ""):
            die("运行中的域删除未被拒绝: " + json.dumps(r, ensure_ascii=False)[:200])
        (tmp / "state-fn-os").write_text("shut off", encoding="utf-8")
        r = post("/api/vm/fn-os/undefine", {})
        if not r.get("ok"):
            die("关机域的删除失败: " + json.dumps(r, ensure_ascii=False)[:200])
        for op in ("create", "revert", "delete"):
            r = post("/api/vm/golden-domain/snapshot", {"op": op, "name": "snap2"})
            if not r.get("ok") or r.get("op") != op:
                die("快照动作异常 " + op + ": " + json.dumps(r, ensure_ascii=False)[:200])
        # 内部快照只对 qcow2 盘：raw 盘必须显式 snapshot=no，否则 libvirt 报 nothing selected
        snap_args = (tmp / "snap-args.txt").read_text(encoding="utf-8")
        if "sda,snapshot=no" not in snap_args or "sdc,snapshot=internal" not in snap_args:
            die("快照 diskspec 未按磁盘类型生成: " + snap_args[:200])
        with urllib.request.urlopen("http://127.0.0.1:%d/api/vm/golden-domain/preview" % PORT, timeout=20) as r:
            if "image/png" not in (r.headers.get("Content-Type") or ""):
                die("预览 Content-Type 异常")
            if not r.read().startswith(b"\x89PNG"):
                die("预览返回的不是 PNG")
        with urllib.request.urlopen("http://127.0.0.1:%d/api/vm/golden-domain/xml" % PORT, timeout=5) as r:
            xml_text = r.read().decode("utf-8")
        if "<domain" not in xml_text or "<name>golden-domain</name>" not in xml_text:
            die("GET 域 XML 内容异常")
        r = post("/api/vm/golden-domain/xml", {"xml": xml_text})
        if not r.get("ok"):
            die("保存域 XML 失败: " + json.dumps(r, ensure_ascii=False)[:200])
        if not (tmp / "pkgvar" / "golden-domain-before-edit.xml").is_file():
            die("编辑前备份未生成")
        r = post("/api/vm/golden-domain/xml", {"xml": "<domain><name>other</name></domain>"})
        if r.get("ok"):
            die("XML 名称一致性校验失效")

        # --- 5. console.html / noVNC 静态资源 ---
        with urllib.request.urlopen("http://127.0.0.1:%d/console.html" % PORT, timeout=5) as r:
            cpage = r.read().decode("utf-8")
        if "novnc-bundle.js" not in cpage or "FNVMac" not in cpage or "let RFB = window.FNVM_RFB" not in cpage:
            die("console.html 内容异常")
        if '<script type="module"' in cpage:
            die("console.html 不应依赖 ES module")
        if 'id="vk"' not in cpage or '虚拟键盘' not in cpage or 'vkPress' not in cpage:
            die("console.html 缺少虚拟键盘")
        with urllib.request.urlopen("http://127.0.0.1:%d/novnc-bundle.js" % PORT, timeout=5) as r:
            if "javascript" not in (r.headers.get("Content-Type") or ""):
                die("noVNC 经典脚本 MIME 异常")
            bjs = r.read().decode("utf-8", "replace")
            if "FNVM_RFB" not in bjs or "import " in bjs[:200]:
                die("noVNC 经典脚本内容异常")
        with urllib.request.urlopen("http://127.0.0.1:%d/novnc/core/rfb.js" % PORT, timeout=5) as r:
            if "javascript" not in (r.headers.get("Content-Type") or ""):
                die("noVNC JS MIME 异常")
            r.read()
        with urllib.request.urlopen("http://127.0.0.1:%d/novnc/vendor/pako/lib/zlib/inflate.js" % PORT, timeout=5) as r:
            r.read()

        # --- 6. WebSocket → VNC 代理（本地 mock VNC TCP） ---
        vport = 5993
        srcfile = tmp / "source.xml"
        orig_xml = srcfile.read_text(encoding="utf-8")
        srcfile.write_text(orig_xml.replace("port='5900'", "port='%d'" % vport), encoding="utf-8")
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", vport))
        listener.listen(1)
        listener.settimeout(10)
        def mock_vnc():
            try:
                c, _ = listener.accept()
                c.settimeout(10)
                c.sendall(b"RFB 003.008\n")
                data = c.recv(4096)
                if data:
                    c.sendall(b"ECHO:" + data)
                c.close()
            except Exception:
                pass
        threading.Thread(target=mock_vnc, daemon=True).start()
        try:
            ws = socket.create_connection(("127.0.0.1", PORT), timeout=5)
            ws.settimeout(10)
            key = base64.b64encode(os.urandom(16)).decode()
            req = ("GET /console?name=golden-domain HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                   "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\n"
                   "Sec-WebSocket-Version: 13\r\n\r\n" % key)
            ws.sendall(req.encode())
            resp = b""
            while b"\r\n\r\n" not in resp:
                resp += ws.recv(4096)
            head, leftover = resp.split(b"\r\n\r\n", 1)
            if b"101" not in head or b"Sec-WebSocket-Accept" not in head:
                die("WebSocket 升级失败: " + head.decode("utf-8", "replace")[:200])
            class Buf:
                def __init__(self, s, buf):
                    self.s, self.buf = s, buf
                def recv(self, n):
                    while len(self.buf) < n:
                        self.buf += self.s.recv(4096)
                    out, self.buf = self.buf[:n], self.buf[n:]
                    return out
            sock = Buf(ws, leftover)
            def recv_frame(s):
                h = s.recv(2)
                if len(h) < 2:
                    return None, b""
                n = h[1] & 0x7F
                if n == 126:
                    n = struct.unpack("!H", s.recv(2))[0]
                elif n == 127:
                    n = struct.unpack("!Q", s.recv(8))[0]
                data = b""
                while len(data) < n:
                    data += s.recv(n - len(data))
                return h[0] & 0x0F, data
            op, banner = recv_frame(sock)
            if op != 2 or b"RFB 003.008" not in banner:
                die("VNC banner 未通过 WS 转发: op=%s data=%r" % (op, banner[:80]))
            payload = b"HELLO"
            mask = os.urandom(4)
            masked = bytes(c ^ mask[i % 4] for i, c in enumerate(payload))
            ws.sendall(bytes([0x81, 0x80 | len(payload)]) + mask + masked)
            op, echo = recv_frame(sock)
            if op != 2 or echo != b"ECHO:HELLO":
                die("WS→VNC→WS 双向转发异常: op=%s data=%r" % (op, echo[:80]))
            ws.close()
        finally:
            srcfile.write_text(orig_xml, encoding="utf-8")
            listener.close()
        # --- 7. 飞牛官方工作站风格：VNC 挂在 unix socket 上（0.5.3） ---
        sockdir = tmp / "run" / "vms"
        sockdir.mkdir(parents=True, exist_ok=True)
        vsock = str(sockdir / "fn-os.vnc.sock")
        (tmp / "socket.xml").write_text(
            "<domain type='kvm'><name>fn-os</name><uuid>11111111-1111-1111-1111-111111111111</uuid>"
            "<title>win</title><memory unit='KiB'>4194304</memory><vcpu>4</vcpu><devices>"
            "<graphics type='vnc' socket='%s' powerControl='yes'>"
            "<listen type='socket' socket='%s'/></graphics>"
            "<serial type='tcp'><source mode='bind' host='0.0.0.0' service='4555'/></serial>"
            "</devices></domain>" % (vsock, vsock), encoding="utf-8")
        _, sdet = get("/api/vm/fn-os/detail")
        if not sdet.get("ok") or sdet.get("vnc_socket") != vsock or sdet.get("vnc_port") is not None:
            die("socket 型 VNC 详情解析异常: " + json.dumps(sdet, ensure_ascii=False)[:220])
        if sdet.get("title") != "win":
            die("<title> 别名解析异常: " + json.dumps(sdet, ensure_ascii=False)[:160])
        try:
            os.unlink(vsock)
        except OSError:
            pass
        ulisten = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        ulisten.bind(vsock)
        ulisten.listen(1)
        ulisten.settimeout(10)
        def mock_unix_vnc():
            try:
                c, _ = ulisten.accept()
                c.settimeout(10)
                c.sendall(b"RFB 003.008\n")
                data = c.recv(4096)
                if data:
                    c.sendall(b"UNIX:" + data)
                c.close()
            except Exception:
                pass
        threading.Thread(target=mock_unix_vnc, daemon=True).start()
        try:
            ws2 = socket.create_connection(("127.0.0.1", PORT), timeout=5)
            ws2.settimeout(10)
            key = base64.b64encode(os.urandom(16)).decode()
            ws2.sendall(("GET /console?name=fn-os HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                         "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\n"
                         "Sec-WebSocket-Version: 13\r\n\r\n" % key).encode())
            resp = b""
            while b"\r\n\r\n" not in resp:
                resp += ws2.recv(4096)
            head, leftover = resp.split(b"\r\n\r\n", 1)
            if b"101" not in head:
                die("socket 域 WebSocket 升级失败: " + head.decode("utf-8", "replace")[:200])
            buf = {"data": leftover}
            def u_read(n):
                while len(buf["data"]) < n:
                    buf["data"] += ws2.recv(4096)
                out, buf["data"] = buf["data"][:n], buf["data"][n:]
                return out
            def u_frame():
                h = u_read(2)
                n = h[1] & 0x7F
                if n == 126:
                    n = struct.unpack("!H", u_read(2))[0]
                elif n == 127:
                    n = struct.unpack("!Q", u_read(8))[0]
                return h[0] & 0x0F, u_read(n)
            op, banner = u_frame()
            if op != 2 or b"RFB 003.008" not in banner:
                die("unix socket VNC banner 未转发: op=%s data=%r" % (op, banner[:80]))
            payload = b"HELLO"
            mask = os.urandom(4)
            masked = bytes(c ^ mask[i % 4] for i, c in enumerate(payload))
            ws2.sendall(bytes([0x81, 0x80 | len(payload)]) + mask + masked)
            op, echo = u_frame()
            if op != 2 or echo != b"UNIX:HELLO":
                die("unix socket 双向转发异常: op=%s data=%r" % (op, echo[:80]))
            ws2.close()
        finally:
            ulisten.close()
            try:
                os.unlink(vsock)
            except OSError:
                pass
        # --- 8. 对外 TCP VNC 端口（0.5.5） ---
        try:
            os.unlink(vsock)
        except OSError:
            pass
        rlisten = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        rlisten.bind(vsock)
        rlisten.listen(4)
        rlisten.settimeout(2)
        rstop = threading.Event()
        def relay_upstream():
            while not rstop.is_set():
                try:
                    c, _ = rlisten.accept()
                except socket.timeout:
                    continue
                except Exception:
                    break
                try:
                    c.settimeout(10)
                    c.sendall(b"RFB 003.008\n")
                    d = c.recv(4096)
                    if d:
                        c.sendall(b"RELAY:" + d)
                    c.close()
                except Exception:
                    pass
        threading.Thread(target=relay_upstream, daemon=True).start()
        rport = 5961
        r = post("/api/vm/fn-os/vnc-tcp", {"port": rport})
        if not r.get("ok") or r.get("port") != rport:
            die("开启对外端口失败: " + json.dumps(r, ensure_ascii=False)[:200])
        _, rl = get("/api/relays")
        if not rl.get("ok") or rl["relays"].get("fn-os", {}).get("port") != rport:
            die("/api/relays 未登记: " + json.dumps(rl, ensure_ascii=False)[:200])
        ext = socket.create_connection(("127.0.0.1", rport), timeout=8)
        ext.settimeout(8)
        banner = ext.recv(4096)
        if b"RFB 003.008" not in banner:
            die("对外端口未转发 VNC banner: %r" % banner[:80])
        ext.sendall(b"HELLO")
        echo = ext.recv(4096)
        if b"RELAY:HELLO" not in echo:
            die("对外端口回程异常: %r" % echo[:80])
        ext.close()
        r = post("/api/vm/fn-os/vnc-tcp", {"port": 0})
        if not r.get("ok") or not r.get("disabled"):
            die("关闭对外端口失败: " + json.dumps(r, ensure_ascii=False)[:200])
        _, rl2 = get("/api/relays")
        if "fn-os" in rl2.get("relays", {}):
            die("关闭后仍登记在 /api/relays")
        print("  [ok] 对外 TCP VNC 端口（%d）双向转发正常" % rport)
        rstop.set()
        rlisten.close()

        # --- 9. 彻底删除（0.5.6） ---
        # 9a. 磁盘仍被别的域引用（派生自同一份 XML 的场景）必须全部跳过
        (tmp / "state-purge-shared").write_text("shut off", encoding="utf-8")
        r = post("/api/vm/purge-shared/purge", {"confirm": "purge-shared"})
        if not r.get("ok") or r.get("deleted"):
            die("共用盘未被拦住: " + json.dumps(r, ensure_ascii=False)[:300])
        if golden.read_bytes() != before:
            die("黄金镜像被误删")
        # 9b. 自己的盘：确认名不匹配要拒绝，确认后连盘带 NVRAM 一起删
        pdir = tmp / "vol3" / "vm" / "macos" / "overlay"
        pfiles = [pdir / "purge-ok-esp6.img", pdir / "purge-ok-ins4g.img",
                  pdir / "purge-ok-overlay.qcow2", tmp / "vol3" / "vm" / "macos" / "purge-ok-VARS.fd"]
        for f in pfiles:
            f.write_bytes(b"X" * 11)
        (tmp / "xml-purge-ok.xml").write_text(
            "<domain type='kvm'><name>purge-ok</name><uuid>22222222-2222-2222-2222-222222222222</uuid>"
            "<os><nvram>%s</nvram></os><devices>"
            "<disk type='file' device='disk'><source file='%s'/></disk>"
            "<disk type='file' device='disk'><source file='%s'/></disk>"
            "<disk type='file' device='disk'><source file='%s'/></disk>"
            "<disk type='file' device='cdrom'><source file='%s'/></disk>"
            "</devices></domain>" % (pfiles[3], pfiles[0], pfiles[1], pfiles[2], golden),
            encoding="utf-8")
        (tmp / "state-purge-ok").write_text("shut off", encoding="utf-8")
        iso = tmp / "vol3" / "vm" / "macos" / "keep-me.iso"
        iso.write_bytes(b"ISO")
        r = post("/api/vm/purge-ok/purge", {"confirm": "wrong-name"})
        if r.get("ok") or "确认名" not in (r.get("error") or ""):
            die("确认名不匹配未拒绝: " + json.dumps(r, ensure_ascii=False)[:200])
        if not all(f.exists() for f in pfiles):
            die("确认失败时不应删除任何文件")
        ghost = tmp / "pkgvar" / "purge-ok-preview.png"
        ghost.write_bytes(b"PNG")
        r = post("/api/vm/purge-ok/purge", {"confirm": "purge-ok"})
        if not r.get("ok") or not r.get("undefined"):
            die("彻底删除失败: " + json.dumps(r, ensure_ascii=False)[:300])
        left = [str(f.name) for f in pfiles if f.exists()]
        if left:
            die("磁盘未删干净: " + ",".join(left))
        if golden.read_bytes() != before or not iso.exists():
            die("彻底删除越界：黄金镜像或只读介质被删")
        if ghost.exists():
            die("应用侧预览图未清理")
        if r.get("freed", 0) < 44:
            die("释放字节数异常: " + json.dumps(r, ensure_ascii=False)[:200])
        print("  [ok] 彻底删除：只删本域磁盘与 NVRAM，共用盘/CDROM 保留")

        # --- 10. 临时文件清理（0.5.6） ---
        old_cmd = tmp / "pkgvar" / "DIAG_zombie.txt"  # 用诊断标记，避开 watchdog 消费 CMD_*.json
        old_cmd.write_text('{"op":"x"}', encoding="utf-8")
        os.utime(old_cmd, (time.time() - 7200, time.time() - 7200))
        (tmp / "pkgvar" / "ghostvm-preview.png").write_bytes(b"P")
        keep = tmp / "pkgvar" / "golden-domain-preview.png"
        keep.write_bytes(b"P")
        _, scan = get("/api/cleanup")
        names = sorted(i["name"] for i in scan.get("items", []))
        if "DIAG_zombie.txt" not in names or "ghostvm-preview.png" not in names:
            die("清理扫描漏项: " + json.dumps(scan, ensure_ascii=False)[:300])
        if "golden-domain-preview.png" in names:
            die("清理扫描把存活域的预览图算进去了")
        r = post("/api/cleanup", {"apply": True})
        if not r.get("ok") or r.get("count", 0) < 2:
            die("清理执行失败: " + json.dumps(r, ensure_ascii=False)[:200])
        if old_cmd.exists() or (tmp / "pkgvar" / "ghostvm-preview.png").exists():
            die("残留文件未删除")
        if not keep.exists():
            die("存活域的预览图被误删")
        print("  [ok] 临时文件清理：只清残留，存活域文件保留")

        # --- 11. 列表只显示本应用创建的域（0.5.7） ---
        # 引导阶段已把 golden-domain 纳入（macOS- 前缀或挂黄金镜像），win-domain 属外部域。
        _, l1 = get("/api/vms")
        if not l1.get("ok"):
            die("列表读取失败: " + json.dumps(l1, ensure_ascii=False)[:200])
        names = [v["name"] for v in l1["vms"]]
        if names != ["golden-domain"]:
            die("默认列表未按管理清单过滤: " + json.dumps(names, ensure_ascii=False))
        if l1.get("hidden") != 1 or not all(v.get("managed") for v in l1["vms"]):
            die("默认列表缺少 hidden/managed 标记: " + json.dumps(l1, ensure_ascii=False)[:300])
        _, l2 = get("/api/vms?all=1")
        names2 = sorted(v["name"] for v in l2["vms"])
        if names2 != ["golden-domain", "win-domain"]:
            die("显示全部模式结果不对: " + json.dumps(names2, ensure_ascii=False))
        ext = [v for v in l2["vms"] if v["name"] == "win-domain"]
        if not ext or ext[0].get("managed"):
            die("外部域被错误标记为受管")
        r = post("/api/vm/win-domain/adopt", {})
        if not r.get("ok"):
            die("纳入管理失败: " + json.dumps(r, ensure_ascii=False)[:200])
        _, l3 = get("/api/vms")
        if [v["name"] for v in l3["vms"]] != ["golden-domain", "win-domain"] or l3.get("hidden"):
            die("纳入后默认列表未包含该域: " + json.dumps(l3, ensure_ascii=False)[:300])
        r = post("/api/vm/win-domain/release", {})
        if not r.get("ok"):
            die("移出管理失败: " + json.dumps(r, ensure_ascii=False)[:200])
        _, l4 = get("/api/vms")
        if [v["name"] for v in l4["vms"]] != ["golden-domain"]:
            die("移出后默认列表未恢复: " + json.dumps(l4, ensure_ascii=False)[:300])
        print("  [ok] 列表只显示本应用创建的域，外部域可纳入/移出管理")

        # --- 12. 三态筛选 + 批量纳管（0.5.8） ---
        _, e1 = get("/api/vms?filter=external")
        if [v["name"] for v in e1.get("vms", [])] != ["win-domain"] or e1.get("mode") != "external":
            die("仅外部视图不对: " + json.dumps(e1, ensure_ascii=False)[:300])
        if e1.get("managed_count") != 1 or e1.get("external_count") != 1 or e1.get("total") != 2:
            die("计数字段不对: " + json.dumps(e1, ensure_ascii=False)[:300])
        _, m1 = get("/api/vms")
        if m1.get("mode") != "managed" or m1.get("hidden") != 1:
            die("默认视图标记不对: " + json.dumps(m1, ensure_ascii=False)[:300])
        r = post("/api/vm/adopt", {"names": ["win-domain", "no-such-domain"]})
        if not r.get("ok") or r.get("adopted") != ["win-domain"] or len(r.get("failed", [])) != 1:
            die("批量纳管结果不对: " + json.dumps(r, ensure_ascii=False)[:300])
        _, m2 = get("/api/vms?filter=all")
        if [v["name"] for v in m2["vms"]] != ["golden-domain", "win-domain"]:
            die("批量纳管后全量视图不对: " + json.dumps(m2, ensure_ascii=False)[:300])
        if any(not v["managed"] for v in m2["vms"]):
            die("批量纳管后仍有未托管域")
        post("/api/vm/win-domain/release", {})
        r = post("/api/vm/adopt", {"names": []})
        if r.get("ok"):
            die("空名字列表不应成功")
        print("  [ok] 三态筛选与批量纳管：managed/all/external + 部分失败可用")

        # 0.8.0：一眼看懂 + 修复记录
        ins = get("/api/insight")[1]
        if not ins.get("ok") or len(ins.get("lines") or []) != 4:
            die("insight 应返回四条结论：%r" % (ins,))
        keys = [l.get("key") for l in ins["lines"]]
        if keys != ["health", "boot", "net", "disk"]:
            die("insight 结论顺序不对：%r" % (keys,))
        if not all(l.get("verdict") for l in ins["lines"]):
            die("每条结论都要有人话结论句")
        # v1.3.3：磁盘余量不足 60 GiB 时「一眼看懂」磁盘结论追加 macOS 预留提示，与体检同口径
        _orig_free = server._free_disk
        try:
            server._free_disk = lambda: {"base": "/vol1", "free": 20 * (1024 ** 3),
                                         "total": 100 * (1024 ** 3), "pct": 20.0}
            _dl = [l for l in server.vm_insight()["lines"] if l["key"] == "disk"][0]
            if "60 GiB" not in _dl.get("detail", ""):
                die("磁盘余量 <60 GiB 时应提示 macOS 预留 60 GiB：%r" % _dl)
            server._free_disk = lambda: {"base": "/vol1", "free": 200 * (1024 ** 3),
                                         "total": 500 * (1024 ** 3), "pct": 40.0}
            _dl2 = [l for l in server.vm_insight()["lines"] if l["key"] == "disk"][0]
            if "60 GiB" in _dl2.get("detail", ""):
                die("磁盘余量充足时不应提示 60 GiB：%r" % _dl2)
        finally:
            server._free_disk = _orig_free
        fx = post("/api/vm/macOS-test1/fix", {})
        if not isinstance(fx, dict) or "steps" not in fx:
            die("一键修复应回报 steps：%r" % (fx,))
        fh = get("/api/fix/history?limit=5")[1]
        if not fh.get("ok"):
            die("修复记录读不出来：%r" % (fh,))
        print("  [ok] 一眼看懂四条结论 + 修复记录可读")

        # 0.9.0：自愈配置 + 修复成功率
        sh = get("/api/selfheal")[1]
        if not sh.get("ok") or "cfg" not in sh or "stats" not in sh:
            die("自愈状态接口不对：%r" % (sh,))
        if sh["cfg"].get("enabled") is not False:
            die("自愈默认必须关闭")
        saved = post("/api/selfheal", {"enabled": True, "interval_min": 7,
                                       "max_per_round": 9, "vms": "macOS-test1, bad name, witches"})
        if not saved.get("ok"):
            die("自愈配置保存失败：%r" % (saved,))
        cfg = saved["cfg"]
        if cfg["interval_min"] != 7 or cfg["max_per_round"] != 5:
            die("自愈数值应被钳制到 5..1440 与 1..5：%r" % (cfg,))
        if "bad name" in cfg["vms"] or cfg["vms"][0] != "macOS-test1":
            die("自愈白名单应只收合法域名：%r" % (cfg["vms"],))
        post("/api/selfheal", {"enabled": False, "vms": []})
        st = get("/api/fix/stats?days=30")[1]
        if not st.get("ok") or "ok_count" not in st:
            die("修复统计字段不对：%r" % (st,))
        if st["total"] < 1:
            die("刚修过却统计为 0 次：%r" % (st,))
        print("  [ok] 自愈配置可存可钳制 + 修复成功率统计")

        # 0.9.1：冷却配置 + 14 天趋势 + HTML 报告
        saved2 = post("/api/selfheal", {"cooldown_min": 999, "notify": False})
        if saved2.get("cfg", {}).get("cooldown_min") != 180:
            die("冷却分钟应钳制到 0..180：%r" % (saved2.get("cfg"),))
        if saved2["cfg"].get("notify") is not False:
            die("通知开关没存下")
        post("/api/selfheal", {"cooldown_min": 30, "notify": True})
        st2 = get("/api/fix/stats?days=30")[1]
        if len(st2.get("daily") or []) != 14:
            die("趋势必须给满 14 天：%r" % (len(st2.get("daily") or []),))
        rh = urllib.request.urlopen("http://127.0.0.1:%d/api/report.html" % PORT, timeout=8)
        html = rh.read().decode("utf-8")
        if "text/html" not in (rh.headers.get("Content-Type") or ""):
            die("报告应以 text/html 返回")
        for need in ("FNVMac 体检报告", "一眼看懂", "修复成功率", "近 14 天趋势", "每台稳定性"):
            if need not in html:
                die("报告缺少段落：%s" % need)
        if "__TIME__" in html or "__ROWS__" in html:
            die("报告里有没替换的占位符")
        print("  [ok] 自愈冷却钳制 + 14 天趋势 + HTML 报告")

        # 0.9.2：冷却表可见 + 通知去重配置 + 报告存盘与对比
        sh2 = get("/api/selfheal")[1]
        if "cooldown" not in sh2 or not isinstance(sh2["cooldown"], dict):
            die("自愈状态应带冷却表：%r" % (sh2,))
        if sh2["cfg"].get("notify_dedupe_min") != 10:
            die("通知去重默认应为 10 分钟：%r" % (sh2["cfg"],))
        sv = post("/api/selfheal", {"notify_dedupe_min": 999})
        if sv["cfg"]["notify_dedupe_min"] != 120:
            die("去重分钟应钳制到 0..120：%r" % (sv["cfg"],))
        post("/api/selfheal", {"notify_dedupe_min": 10})
        ins2 = get("/api/insight")[1]
        if "cooldown" not in ins2:
            die("insight 应带冷却表给列表打标")
        rs = post("/api/report/save", {})
        if not rs.get("ok") or not os.path.isfile(rs.get("path") or ""):
            die("报告应能写进导出目录：%r" % (rs,))
        if not rs.get("file", "").startswith("fnvm-report-"):
            die("报告文件名不对：%r" % (rs.get("file"),))
        html2 = urllib.request.urlopen(
            "http://127.0.0.1:%d/api/report.html" % PORT, timeout=8).read().decode("utf-8")
        if not any(k in html2 for k in ("比上次", "和上次", "这是第一份报告")):
            die("报告应带「比上次 / 和上次 / 首份」对比句")
        print("  [ok] 冷却表可见 + 去重钳制 + 报告存盘与对比")

        # 0.9.3：计划表 / 磁盘守夜 / 报告快照列表 / CSV / 装机前体检
        pf = get("/api/preflight")[1]
        if not pf.get("ok") or not pf.get("checks"):
            die("装机前体检应有检查项：%r" % (pf,))
        keys = [c["key"] for c in pf["checks"]]
        for need in ("libvirt", "virsh", "qemu-img", "kvm", "bridge", "storage", "disk", "memory", "novnc", "notify"):
            if need not in keys:
                die("体检缺 %s 项：%r" % (need, keys))
        bmap = {c["key"]: c for c in pf["checks"]}
        if bmap["bridge"]["level"] != "ok" or "br-test" not in bmap["bridge"]["detail"]:
            die("网桥项应识别到自测网桥 br-test：%r" % bmap["bridge"])
        if pf.get("level") not in ("ok", "warn", "err"):
            die("体检总结等级不对：%r" % (pf.get("level"),))

        # 0.12.31：macOS 专属能力项随能力自检缓存变化
        def _pf_map():
            res = server.preflight()
            return res, {c["key"]: c for c in res["checks"]}

        server._save_cap_cache({"ok": True, "macos_ready": True, "applesmc_ok": True,
                                "e1000_ok": True, "penryn_ok": True, "ovmf_ok": True,
                                "text": ""})
        pf, kmap = _pf_map()
        for k in ("applesmc", "ovmf", "e1000", "penryn"):
            if k not in kmap:
                die("体检缺 macOS 项 %s：%r" % (k, list(kmap)))
        if kmap["applesmc"]["level"] != "ok":
            die("applesmc 就绪应为 ok：%r" % kmap["applesmc"])

        server._save_cap_cache({"ok": True, "macos_ready": False, "applesmc_ok": False,
                                "e1000_ok": False, "penryn_ok": False, "ovmf_ok": False,
                                "text": ""})
        pf, kmap = _pf_map()
        if kmap["applesmc"]["level"] != "err":
            die("缺 applesmc 应为 err：%r" % kmap["applesmc"])
        if pf["level"] != "err":
            die("缺 applesmc 总结等级应为 err：%r" % pf["level"])

        if cpath.is_file():
            cpath.unlink()
        pf, kmap = _pf_map()
        if "macos" not in kmap:
            die("无自检缓存时应有未运行提醒项：%r" % list(kmap))

        pl = post("/api/selfheal/policy", {"vm": "golden-domain", "on": True,
                                           "cool": 5, "quiet_from": "00:00", "quiet_to": "08:00"})
        if not pl.get("ok") or (pl.get("policy") or {}).get("golden-domain", {}).get("cool") != 5:
            die("计划表没存进去：%r" % (pl,))
        pbad = post("/api/selfheal/policy", {"vm": "golden-domain", "quiet_from": "99:99"})
        if pbad.get("ok"):
            die("非法免打扰时间应拒绝")
        sh3 = get("/api/selfheal")[1]
        if "policy" not in sh3 or "vms" not in sh3 or "disk" not in sh3:
            die("自愈状态应带 计划表 / 机器列表 / 磁盘守夜")
        # 计划表要真的作用到自愈轮次里（夜里免打扰 → quiet），不能只是存着
        now_hm = time.localtime()
        q_from = "%02d:%02d" % (now_hm.tm_hour, now_hm.tm_min)
        q_to = "%02d:%02d" % ((now_hm.tm_hour + 2) % 24, now_hm.tm_min)
        post("/api/selfheal/policy", {"vm": "golden-domain", "on": True,
                                      "quiet_from": q_from, "quiet_to": q_to})
        run = post("/api/selfheal/run", {})
        if not run.get("ok"):
            die("自愈轮次跑不起来：%r" % (run,))
        acts = {it["vm"]: it.get("action") for it in (run.get("items") or [])}
        if acts.get("golden-domain") not in ("quiet", None):
            die("计划表里的免打扰没生效：%r" % (acts,))
        post("/api/selfheal/policy", {"vm": "golden-domain", "clear": True})

        dg = post("/api/disk/guard", {"force": True})
        if not dg.get("ok") or dg.get("action") not in ("none", "clean", "wait"):
            die("磁盘守夜应返回结论：%r" % (dg,))

        sn = get("/api/report/snapshots?limit=5")[1]
        if not sn.get("ok") or not isinstance(sn.get("rows"), list):
            die("报告快照列表不对：%r" % (sn,))
        csv_raw = urllib.request.urlopen(
            "http://127.0.0.1:%d/api/export/fix-history.csv" % PORT, timeout=8).read().decode("utf-8-sig")
        if not csv_raw.lstrip("\ufeff").startswith("时间,虚拟机,来源"):
            die("CSV 表头不对：%r" % (csv_raw[:40],))
        html3 = urllib.request.urlopen(
            "http://127.0.0.1:%d/api/report.html" % PORT, timeout=8).read().decode("utf-8")
        if "最近几份报告" not in html3:
            die("报告应带「最近几份报告」对比表")
        print("  [ok] 计划表可存可拒 + 磁盘守夜 + 快照列表 + CSV + 装机前体检")

        # 0.9.4：大屏 / 批量计划 / 渠道分级 / 域状态快照与回滚
        wall_html = urllib.request.urlopen(
            "http://127.0.0.1:%d/wall" % PORT, timeout=8).read().decode("utf-8")
        if "总览大屏" not in wall_html:
            die("大屏页没出来")
        wd = get("/api/wall")[1]
        if not wd.get("ok") or "counts" not in wd or "selfheal" not in wd:
            die("大屏数据不对：%r" % (wd,))
        bulk = post("/api/selfheal/policy/bulk",
                    {"all": True, "on": True, "cool": 7,
                     "quiet_from": "01:00", "quiet_to": "06:00"})
        if not bulk.get("ok") or not bulk.get("count"):
            die("批量套用没生效：%r" % (bulk,))
        pol2 = get("/api/selfheal")[1].get("policy") or {}
        if not pol2 or any(v.get("cool") != 7 for v in pol2.values()):
            die("批量套用后的计划表不对：%r" % (pol2,))
        post("/api/selfheal/policy/bulk", {"all": True, "on": True, "cool": "",
                                           "quiet_from": "", "quiet_to": ""})

        # 修复会先留一张 before-fix 快照
        post("/api/vm/golden-domain/fix", {})
        sn0 = get("/api/snapshots?vm=golden-domain&limit=5")[1]
        if not sn0.get("ok") or not sn0.get("rows"):
            die("修复前没留下快照：%r" % (sn0,))
        rb = post("/api/rollback", {"vm": "golden-domain", "index": 0})
        if not rb.get("ok") and not rb.get("need_shutdown"):
            die("回滚结论异常：%r" % (rb,))
        bad_rb = post("/api/rollback", {"vm": "golden-domain", "index": 999})
        if bad_rb.get("ok"):
            die("不存在的快照不该回滚成功")

        # 0.9.5：人话说明 / 快照差异对比 / 自愈日报 / 大屏告警流
        if "登录界面" not in server.stage_explain("loginwindow"):
            die("故障人话说明缺失")
        if not server.stage_explain("no-such-stage"):
            die("未知阶段兜底说明缺失")
        fa = server._xml_fields("<domain><memory unit='KiB'>8388608</memory><vcpu>4</vcpu></domain>")
        fb = server._xml_fields("<domain><memory unit='KiB'>4194304</memory><vcpu>2</vcpu></domain>")
        if fa["memory"] != "8388608" or fb["vcpu"] != "2":
            die("快照 XML 字段抽取不对：%r %r" % (fa, fb))
        # manifest domain 兼容：现行 dict（{name,uuid}）、旧版字符串、空、None
        if server._man_domain_name({"domain": {"name": "abc-1", "uuid": "u"}}) != "abc-1":
            die("domain dict 取名失败")
        if server._man_domain_name({"domain": "old-name"}) != "old-name":
            die("domain 字符串兼容失败")
        if server._man_domain_name({"domain": ""}) or server._man_domain_name({}):
            die("domain 空值应回落空串")
        if server.snap_diff("golden-domain", 0, 99).get("ok"):
            die("越界快照对比不该成功")
        rep = server.daily_report_once(True)
        if not rep.get("ok") or not rep.get("text"):
            die("日报没攒出来：%r" % (rep,))
        wd2 = get("/api/wall")[1]
        if "alerts" not in wd2:
            die("大屏告警流缺失：%r" % (wd2,))
        print("  [ok] 大屏 + 批量计划 + 快照回滚 + 人话 + 对比 + 日报 + 告警流")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        out = proc.stdout.read() if proc.stdout else ""
        if "READY" not in out:
            print("[selftest] server log: " + out[-600:])

    print("KS_SELFTEST_OK " + json.dumps({
        "direct_clone": checks, "cmd_channel": len(parts),
        "http_api": ["version", "config", "clone-overlay", "index-no-store", "capability-cache",
                      "vms-managed", "vms-filter", "adopt-many", "cleanup",
                      "insight", "fix-history", "selfheal", "fix-stats", "report", "report-save", "preflight",
                                   "report-snapshots", "fix-history-csv", "selfheal-policy", "disk-guard",
                                   "wall", "wall-html", "snapshots", "rollback", "policy-bulk",
                      "stage-explain", "snapshots-diff", "daily-report", "wall-alerts"],
        "golden_untouched": golden.read_bytes() == before,
        "tmp": str(tmp),
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
