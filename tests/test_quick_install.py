#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""一键安装 macOS 后端自测：mock virsh/qemu-img + 临时 /volN 白名单。"""
import json
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "fn-vm-manager" / "app" / "server"
MOCKBIN = ROOT / "tests" / "mockbin"


def setup_env():
    tmp = Path(tempfile.mkdtemp(prefix="fnvm-quick-"))
    vol = tmp / "vol3" / "vm"
    vol.mkdir(parents=True)
    (tmp / "pkgvar").mkdir()
    (vol / "golden.qcow2").write_bytes(b"MOCK-GOLDEN")
    (vol / "esp6.img").write_bytes(b"MOCK-ESP")
    (tmp / "br" / "br-test").mkdir(parents=True)
    (tmp / "br" / "br-test" / "bridge").write_text("", encoding="utf-8")
    (tmp / "OVMF_CODE.fd").write_bytes(b"CODE")
    (tmp / "OVMF_VARS.fd").write_bytes(b"VARS" * 64)
    env = dict(os.environ)
    env.update({
        "MOCK_DIR": str(tmp),
        "FNVM_VIRSH": str(MOCKBIN / "virsh"),
        "FNVM_QEMU_IMG": str(MOCKBIN / "qemu-img"),
        "FNVM_PVE_CONF": str(tmp / "pve"),
        "FNVM_BRIDGE_DIR": str(tmp / "br"),
        "FNVM_SAFE_PATH": r"^%s/[A-Za-z0-9_\-./@ ]{1,240}$" % re.escape(str(tmp)),
        "FNVM_OVMF_CODE": str(tmp / "OVMF_CODE.fd"),
        "FNVM_OVMF_VARS": str(tmp / "OVMF_VARS.fd"),
        "wizard_storage": str(vol),
        "wizard_bridge": "br-test",
    })
    return tmp, env


def wait_task(server, tid, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        st = server.transfer_status(tid)
        if st.get("ok") and not st.get("running"):
            return st
        time.sleep(0.1)
    raise AssertionError("task timeout")


def main():
    tmp, env = setup_env()
    os.environ.clear()
    os.environ.update(env)
    sys.path.insert(0, str(SRC))
    import server
    server.PKG_VAR = str(tmp / "pkgvar")
    server.DEFAULTS["storage"] = str(tmp / "vol3" / "vm")
    server.DEFAULTS["bridge"] = "br-test"
    server.host_limits = lambda: {"memory_mb": 32768, "usable_memory_mb": 30000, "cpus": 8}

    # 1.8.0 架构分流：x86_64 可用 macOS 26，arm64 当前拦截并指向 macOS 27/vmapple
    orig_machine = server._host_platform.machine
    try:
        server._host_platform.machine = lambda: "x86_64"
        assert server.host_arch() == "x86_64"
        sup_x = server.macos_host_support()
        assert sup_x["supported"] and sup_x["version"] == "26" and "Tahoe" in sup_x["name"]
        server._host_platform.machine = lambda: "aarch64"
        assert server.host_arch() == "arm64"
        sup_a = server.macos_host_support()
        assert not sup_a["supported"] and sup_a["version"] == "27" and "vmapple" in sup_a["reason"]
        r = server.quick_install({"name": "arm0", "storage_dir": str(tmp / "vol3" / "vm"),
                                  "mode": "recovery", "memory_mb": 8192})
        assert not r["ok"] and "vmapple" in r["error"], r
        print("  [ok] 宿主架构分流（x86_64=macOS 26；arm64=macOS 27 待开放拦截）")
    finally:
        server._host_platform.machine = orig_machine

    # 解析直通设备
    hw, err = server._parse_hostdevs([
        {"type": "pci", "address": "0000:01:00.0"},
        {"type": "usb", "vendor": "0x0781", "product": "0x5567"},
        "pci:0000:02:00.0", "usb:1234:5678",
    ])
    assert not err and len(hw) == 4, (hw, err)
    xml = server._inject_hostdevs("<devices>\n<!--FNVM-HOSTDEVS-->\n</devices>", hw)
    assert xml.count("<hostdev") == 4 and "type='usb'" in xml and "type='pci'" in xml
    bad, err = server._parse_hostdevs([{"type": "pci", "address": "not-a-bdf"}])
    assert bad is None and err
    print("  [ok] 直通设备解析与 hostdev 注入")

    # 枚举 /sys 假目录
    sroot = tmp / "sys"
    pci = sroot / "pci" / "0000:01:00.0"
    pci.mkdir(parents=True)
    (pci / "vendor").write_text("0x1002\n")
    (pci / "device").write_text("0x73bf\n")
    (pci / "class").write_text("0x030000\n")
    group = sroot / "groups" / "7"
    (group / "devices").mkdir(parents=True)
    os.symlink(str(group), str(pci / "iommu_group"))
    usb = sroot / "usb" / "1-2"
    usb.mkdir(parents=True)
    for k, v in {"idVendor": "0781", "idProduct": "5567", "product": "Cruzer", "manufacturer": "SanDisk", "bDeviceClass": "00"}.items():
        (usb / k).write_text(v + "\n")
    os.environ["FNVM_SYSFS_PCI"] = str(sroot / "pci")
    os.environ["FNVM_SYSFS_USB"] = str(sroot / "usb")
    os.environ["FNVM_IOMMU_GROUPS"] = str(sroot / "groups")
    hv = server.hardware_devices()
    assert hv["ok"] and len(hv["pci"]) == 1 and hv["pci"][0]["address"] == "0000:01:00.0"
    assert hv["pci"][0]["iommu_group"] == "7" and "AMD" not in hv["pci"][0]["label"]
    assert len(hv["usb"]) == 1 and hv["usb"][0]["vendor"] == "0781"
    print("  [ok] 宿主 PCI/USB 硬件枚举")

    # 参数校验：越界路径 / 非法直通
    tpl = (SRC / "TEMPLATES" if hasattr(server, "TEMPLATES") else SRC / "templates") / "macOS-golden.xml"
    tpl_text = tpl.read_text(encoding="utf-8")
    assert "{{BRIDGE}}" not in tpl_text and "type='user'" in tpl_text and "slot='0x03'" in tpl_text
    r = server.quick_install({"name": "bad0", "storage_dir": str(tmp / "vol3" / "vm"), "mode": "recovery", "memory_mb": 4096})
    assert not r["ok"] and "8192" in r["error"]
    r = server.quick_install({"name": "bad1", "storage_dir": "/etc/x", "mode": "recovery"})
    assert not r["ok"] and "存储目录" in r["error"]
    r = server.quick_install({"name": "bad2", "storage_dir": str(tmp / "vol3" / "vm"),
                              "mode": "recovery", "passthrough": ["usb:not"]})
    assert not r["ok"] and "USB" in r["error"]
    r = server.quick_install({"name": "bad3", "storage_dir": str(tmp / "vol3" / "vm"),
                              "mode": "recovery", "disk_size": "20G"})
    assert not r["ok"] and "40" in r["error"]
    print("  [ok] 一键安装参数校验")

    # recovery 模式：mock 苹果下载结果，验证 XML 只读安装盘 + 多 hostdev + 回滚清理
    fake_base = tmp / "fake-BaseSystem.img"
    fake_base.write_bytes(b"BASE" * 100)
    orig_prepare = server.macos_recovery.prepare_recovery_image
    orig_vga_menu = server._vga_is_oc_menu
    server.macos_recovery.prepare_recovery_image = lambda *a, **kw: {"img": str(fake_base), "product": "fake", "cached": True}
    sel_calls = {"n": 0}
    def fake_menu(n):
        sel_calls["n"] += 1
        return sel_calls["n"] == 1
    server._vga_is_oc_menu = fake_menu
    try:
        (tmp / "state-macOS-quick1").write_text("running\n", encoding="utf-8")
        res = server.quick_install({
            "name": "macOS-quick1", "mode": "recovery", "memory_mb": 8192, "cores": 2,
            "disk_size": "80G", "storage_dir": str(tmp / "vol3" / "vm"),
            "bridge": "br-test", "passthrough": [
                {"type": "pci", "address": "0000:01:00.0"},
                {"type": "usb", "vendor": "0781", "product": "5567"}],
        })
        assert res["ok"], res
        st = wait_task(server, res["task"])
        assert st["result"]["ok"], st
        rr = st["result"]
        xml2 = Path(rr["xml"]).read_text(encoding="utf-8")
        assert "<vcpu placement='static'>2</vcpu>" in xml2
        assert "<memory unit='KiB'>8388608</memory>" in xml2
        assert xml2.count("<hostdev") == 2 and "type='usb'" in xml2
        # 网络固定为已验证的 user + legacy virtio（PCI 总线 0 slot 3），不依赖网桥
        assert "<interface type='user'>" in xml2 and "<model type='virtio'/>" in xml2, xml2
        assert "bus='0x00' slot='0x03'" in xml2 and "e1000" not in xml2 and "{{BRIDGE}}" not in xml2, xml2
        assert "bridge='" not in xml2, xml2
        # 安装盘为 qcow2 overlay（SATA 不支持 readonly，backing 由 QEMU 只读打开）
        m = re.search(r"<disk\b[^>]*>(?:(?!</disk>).)*?macOS-quick1-install\.qcow2(?:(?!</disk>).)*?</disk>", xml2, re.S)
        assert m and "type='qcow2'" in m.group(0) and "<readonly" not in m.group(0), xml2
        calls0 = (tmp / "calls.log").read_text(encoding="utf-8")
        assert "qemu-img create -f qcow2 -F raw -b" in calls0
        assert Path(rr["esp"]).is_file() and Path(rr["disk"]).is_file()
        assert (tmp / "vol3" / "vm" / "macOS-quick1" / "macOS-quick1_VARS.fd").is_file()
        assert (tmp / "vol3" / "vm" / "macOS-quick1" / "macOS-quick1.qcow2").is_file()
        assert rr.get("recovery_selected") is True, rr
        calls_sel = (tmp / "calls.log").read_text(encoding="utf-8")
        assert "virsh send-key macOS-quick1 --codeset linux KEY_DOWN" in calls_sel
        assert "virsh send-key macOS-quick1 --codeset linux KEY_ENTER" in calls_sel
        print("  [ok] recovery 模式创建（ESP/磁盘/NVRAM/安装盘overlay/多直通/自动选 Base System）")
    finally:
        server.macos_recovery.prepare_recovery_image = orig_prepare
        server._vga_is_oc_menu = orig_vga_menu

    # golden 模式：overlay backing + 复制现有 ESP + 不挂安装盘
    res = server.quick_install({
        "name": "macOS-quick2", "mode": "golden", "memory_mb": 8192, "cores": 2,
        "disk_size": "120G", "storage_dir": str(tmp / "vol3" / "vm"),
        "bridge": "br-test", "golden": str(tmp / "vol3" / "vm" / "golden.qcow2"),
    })
    assert res["ok"], res
    st = wait_task(server, res["task"])
    assert st["result"]["ok"], st
    rr = st["result"]
    xml3 = Path(rr["xml"]).read_text(encoding="utf-8")
    assert "<hostdev" not in xml3
    assert ("<source file=\"" + str(tmp / "vol3" / "vm" / "golden.qcow2")) not in xml3  # 不直接挂黄金镜像
    assert "__fnvm_no_install_disk__" not in "\n".join(l for l in xml3.splitlines() if "<source " in l)
    assert xml3.count("<disk ") == 2, xml3
    calls = (tmp / "calls.log").read_text(encoding="utf-8")
    assert "qemu-img create -f qcow2 -F qcow2 -b" in calls
    print("  [ok] golden 模式 overlay 派生与安装盘剔除")

    # 失败回滚：start 失败时仅清理本次文件，不删黄金镜像
    orig_virsh = server.virsh
    server.virsh = lambda args, timeout=20: (1, "", "mock start failure") if args[:1] == ["start"] else orig_virsh(args, timeout)
    try:
        res = server.quick_install({
            "name": "macOS-fail", "mode": "golden", "memory_mb": 8192, "cores": 2,
            "disk_size": "80G", "storage_dir": str(tmp / "vol3" / "vm"),
            "bridge": "br-test", "golden": str(tmp / "vol3" / "vm" / "golden.qcow2"),
        })
        assert res["ok"], res
        st = wait_task(server, res["task"])
        assert not st["result"]["ok"] and "start" in st["result"]["error"].lower()
        assert not (tmp / "vol3" / "vm" / "macOS-fail").exists()
        assert (tmp / "vol3" / "vm" / "golden.qcow2").is_file()
        print("  [ok] 启动失败回滚本次目录且保留黄金镜像")
    finally:
        server.virsh = orig_virsh

    shutil.rmtree(tmp, ignore_errors=True)
    print("QUICK_SELFTEST_OK")


if __name__ == "__main__":
    main()
