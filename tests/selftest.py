#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fnvm 0.4.3 端到端自测：mock virsh / qemu-img，不接触真机 NAS。

覆盖：
  1. clone_overlay 直接调用（overlay 派生、XML 改写、define/start、幂等）
  2. CMD watchdog 的 overlay op（R_* base64 分块回传）
  3. HTTP API（/api/version、/api/config、/api/vm/clone-overlay、缓存头）
"""
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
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
    env.update({
        "MOCK_DIR": str(tmp),
        "FNVM_VIRSH": str(MOCKBIN / "virsh"),
        "FNVM_QEMU_IMG": str(MOCKBIN / "qemu-img"),
        "FNVM_SAFE_PATH": r"^%s/[A-Za-z0-9_\-./ ]{1,240}$" % re.escape(str(tmp)),
        "wizard_golden": str(golden),
        "wizard_overlay_dir": str(outdir),
        "wizard_source": "golden-domain",
        "wizard_vnc": "5901",
        "wizard_serial": "4556",
    })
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
        "vnc": "port='5901'" in xml,
        "serial": "service='4556'" in xml,
        "nvram": res["nvram"] in xml,
        "mac_new": "BC:24:11:00:00:01" not in xml,
        "applesmc_kept": "isa-applesmc" in xml,
        "namespace_kept": "xmlns:qemu=" in xml,
        "serial_console": "service='4555'" not in xml and xml.count("service='4556'") >= 2,
        "seclabel_dac": "<label>+0:+0</label>" in xml and "relabel='no'" in xml and "+64055:+64055" not in xml,
        "seclabel_apparmor": "<seclabel type='none' model='apparmor'/>" in xml and "libvirt-5f3c9a1e" not in xml,
        "copies": all(Path(p).is_file() for p in res["copied_disks"]),
    }
    bad = [k for k, v in checks.items() if not v]
    if bad:
        die("XML 改写检查失败: " + ",".join(bad))
    calls = (tmp / "calls.log").read_text()
    if "virsh define" not in calls or "virsh start macOS-test1" not in calls:
        die("define/start 未被调用")
    if "qemu-img create -f qcow2 -F qcow2 -b" not in calls:
        die("qemu-img backing 参数不正确")

    # 幂等：同名再次派生必须拒绝
    res2 = server.clone_overlay({"name": "macOS-test1"})
    if res2.get("ok") or "已存在" not in res2.get("error", ""):
        die("幂等保护失效: " + json.dumps(res2, ensure_ascii=False))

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
        if v.get("version") != "0.4.3" or "no-store" not in (h.get("Cache-Control") or ""):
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
        t1 = time.time()
        _, cap3 = get("/api/capability?refresh=1")
        if time.time() - t1 > 5 or not cap3.get("ok"):
            die("capability 强制刷新阻塞或异常")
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
        "http_api": ["version", "config", "clone-overlay", "index-no-store", "capability-cache"],
        "golden_untouched": golden.read_bytes() == before,
        "tmp": str(tmp),
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
