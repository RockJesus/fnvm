#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
FNVMac backend — 以 root 运行的轻量 HTTP 服务，封装 virsh/libvirt 管理虚拟机。
仅依赖 Python 标准库，避免 NAS 上 pip 依赖不可控。

同时监听：
  - TCP 端口（局域网直连 + 健康检查）
  - Unix socket（飞牛统一网关，app.sock）

安全约定：
  - 所有 virsh 调用使用参数列表（shell=False），并对域名/VMID 做白名单校验，杜绝命令注入。
  - 网关（Unix socket）入口校验 X-Trim-* 身份头：无用户身份拒绝访问，写/管理操作要求管理员。
  - 独立 TCP 端口按 FNVM_TCP_POLICY 收口：默认仅本机可达（loopback），可选 lan/open；
    监听默认绑 127.0.0.1，可用 FNVM_BIND_ADDR 放开。
"""

import argparse
import base64
import calendar
import datetime
import hashlib
import hmac
import json
import mimetypes
import os
import platform as _host_platform
import re
import shutil
import shlex
import secrets
import socket
import socketserver
import struct
import tarfile
import tempfile
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, quote_plus, unquote, urlencode

import macos_bootkit
import macos_recovery

# ---------- 常量与白名单 ----------
SAFE_NAME = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")   # VM 名/VMID 允许字符集
# 只允许数据卷路径（FNVM_SAFE_PATH 仅供本地自测注入，生产环境不设置）
SAFE_PATH = re.compile(os.environ.get("FNVM_SAFE_PATH", r"^/vol[1-9][0-9]*/[A-Za-z0-9_\-./@ ]{1,240}$"))
# PCI BDF：域:总线:槽位.功能，如 0000:00:14.0（USB/PCI 直通地址）
_BDF_RE = re.compile(r"^([0-9a-fA-F]{4}):([0-9a-fA-F]{2}):([0-9a-fA-F]{2})\.([0-9a-fA-F])$")
_MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _usb_hostdev(bdf):
    """把 PCI BDF 转成 libvirt hostdev 片段；格式非法返回 None。"""
    m = _BDF_RE.match(str(bdf or "").strip())
    if not m:
        return None
    dom, bus, slot, fn = m.groups()
    return ("<hostdev mode='subsystem' type='pci' managed='yes'>"
            "<source><address domain='0x%s' bus='0x%s' slot='0x%s' function='0x%s'/></source>"
            "</hostdev>" % (dom, bus, slot, fn))
def _usb_device_hostdev(vendor, product):
    """USB vendor/product -> libvirt hostdev 片段；格式非法返回 None。"""
    def hex4(v):
        t = str(v or "").strip().lower()
        if t.startswith("0x"):
            t = t[2:]
        if not re.fullmatch(r"[0-9a-f]{1,4}", t):
            return None
        return "0x" + t.zfill(4)
    v, pr = hex4(vendor), hex4(product)
    if not v or not pr:
        return None
    return ("<hostdev mode='subsystem' type='usb' managed='yes'>"
            "<source><vendor id='%s'/><product id='%s'/></source>"
            "</hostdev>" % (v, pr))


def _hostdevs_xml(items):
    """把规范化后的直通设备列表转成多个 hostdev XML 片段。"""
    chunks = []
    for item in items or []:
        if item.get("type") == "usb":
            x = _usb_device_hostdev(item.get("vendor"), item.get("product"))
        else:
            x = _usb_hostdev(item.get("address"))
        if x:
            chunks.append(x)
    if not chunks:
        return ""
    return "\n    " + "\n    ".join(chunks) + "\n  "


def _inject_hostdevs(xml, items):
    block = _hostdevs_xml(items)
    if "<!--FNVM-HOSTDEVS-->" in xml:
        return xml.replace("<!--FNVM-HOSTDEVS-->", block)
    if block and "</devices>" in xml:
        return xml.replace("</devices>", block + "</devices>", 1)
    return xml


def _parse_hostdevs(raw):
    """解析前端/API 传来的直通列表，返回 (list, error)。

    支持：
      ["pci:0000:01:00.0", "usb:1234:5678"]
      [{"type": "pci", "address": "0000:01:00.0"}, {"type": "usb", "vendor": "0x1234", "product": "0x5678"}]
    """
    if raw in (None, "", [], {}):
        return [], ""
    if isinstance(raw, str):
        entries = [x.strip() for x in re.split(r"[\n,;]+", raw) if x.strip()]
    elif isinstance(raw, list):
        entries = raw
    else:
        return None, "直通硬件列表格式不正确"
    out, seen = [], set()
    for ent in entries:
        if isinstance(ent, str):
            text = ent.strip()
            low = text.lower()
            if low.startswith("usb:"):
                parts = text[4:].split(":")
                if len(parts) != 2:
                    return None, "USB 直通写法应为 usb:VENDOR:PRODUCT，如 usb:1234:5678"
                ent = {"type": "usb", "vendor": parts[0], "product": parts[1]}
            elif low.startswith("pci:") or low.startswith("gpu:"):
                ent = {"type": "pci", "address": text.split(":", 1)[1]}
            else:
                ent = {"type": "pci", "address": text}
        if not isinstance(ent, dict):
            return None, "直通硬件条目格式不正确"
        typ = str(ent.get("type") or "pci").strip().lower()
        if typ in ("pci", "gpu", "hostdev"):
            bdf = str(ent.get("address") or ent.get("bdf") or "").strip()
            m = _BDF_RE.match(bdf)
            if not m:
                return None, "PCI 直通地址应为 BDF 格式，如 0000:01:00.0"
            bdf = "%s:%s:%s.%s" % tuple(x.lower() for x in m.groups())
            key = ("pci", bdf)
            if key not in seen:
                seen.add(key)
                out.append({"type": "pci", "address": bdf})
        elif typ == "usb":
            def norm_hex(v, label):
                t = str(v or "").strip().lower()
                if t.startswith("0x"):
                    t = t[2:]
                if not re.fullmatch(r"[0-9a-f]{1,4}", t):
                    return None, "%s应为 4 位十六进制，如 1234" % label
                return t.zfill(4), ""
            v, e1 = norm_hex(ent.get("vendor") or ent.get("vid"), "USB vendor")
            if e1:
                return None, e1
            pr, e2 = norm_hex(ent.get("product") or ent.get("pid"), "USB product")
            if e2:
                return None, e2
            key = ("usb", v, pr)
            if key not in seen:
                seen.add(key)
                out.append({"type": "usb", "vendor": v, "product": pr})
        else:
            return None, "不支持的直通类型: " + typ
    return out, ""


VIRSH = os.environ.get("FNVM_VIRSH", "virsh")
QEMU_IMG = os.environ.get("FNVM_QEMU_IMG", "qemu-img")
PVE_CONF_DIR = os.environ.get("FNVM_PVE_CONF", "/etc/pve/qemu-server")
CAP_SCRIPT = "verify_macos_support.sh"
VERSION = "1.9.3"
# 监听网卡：默认绑 127.0.0.1（仅本机）。主入口走飞牛网关 unix socket，网页控制台经
# 网关同源 wss；9012 与 VNC relay 的 TCP 兜底端口默认不对外暴露。需要局域网直连兜底时
# 可用 FNVM_BIND_ADDR=0.0.0.0 放开监听。
# 访问策略 FNVM_TCP_POLICY：loopback 默认仅本机，lan 放行私网/回环，open 不限。
BIND_ADDR = os.environ.get("FNVM_BIND_ADDR", "127.0.0.1")
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
VNC_PORT_MIN, VNC_PORT_MAX = 5900, 5999
XML_MAX_BYTES = 512 * 1024

# 0.4.3：自检脚本在真机约需 60s，结果落盘缓存，GET 只做秒回/后台刷新
CAP_CACHE_TTL = int(os.environ.get("FNVM_CAP_TTL", "21600"))  # 默认 6 小时
CAP_CACHE_NAME = "capability_cache.json"
_cap_lock = threading.Lock()
_cap_running = False

# 运行时由命令行注入，用于结果标记文件落盘
PKG_VAR = ""

# ---------- 运行时路径（由 cmd/main 注入） ----------
SERVER_DIR = os.path.dirname(os.path.abspath(__file__))
APPDEST = SERVER_DIR
TEMPLATE_DIR = os.path.join(SERVER_DIR, "templates")

# ---------- 向导配置默认值（由 wizard/config 注入同名环境变量） ----------
def _env(name, default):
    return os.environ.get(name, default)

DEFAULTS = {
    # 存储目录/存储名是机器相关项：不写死默认值（原 PVE 示例 local-lvm 在本机不存在），
    # 留空由创建页填写，缺失时后端逐项中文校验，避免指向不存在的镜像路径。
    "storage":  _env("wizard_storage",  ""),
    "memory":   _env("wizard_memory",   "8192"),
    "cores":    _env("wizard_cores",    "4"),
    "disksize": _env("wizard_disksize", "120G"),
    "bridge":   _env("wizard_bridge",   ""),
    # 以下为机器相关项：不写死默认路径/设备，留空由创建/派生页填写，
    # 缺失时后端会逐项校验并返回中文提示，避免换台机器指向不存在的镜像。
    "usb":      _env("wizard_usb",      ""),
    "golden":   _env("wizard_golden",   ""),
    "overlay_dir": _env("wizard_overlay_dir", ""),
    "source":   _env("wizard_source",   ""),
    "vnc_port": _env("wizard_vnc",      ""),
    "serial_port": _env("wizard_serial", ""),
}
# 保持与向导注入的全局值一致
GOLDEN_IMAGE = DEFAULTS["golden"]


def log(msg):
    print(f"[fnvm] {msg}", flush=True)


def _is_private_ip(ip):
    """判断是否为回环或私网/链路本地地址；空串按本机通道处理。"""
    if not ip or ip in ("127.0.0.1", "::1", "localhost"):
        return True
    if ":" in ip:
        # IPv6 回环 / 链路本地 / 唯一本地
        return ip in ("::1",) or ip.startswith(("fe80:", "fd", "fc"))
    if ip.startswith(("127.", "10.", "192.168.", "169.254.")):
        return True
    if ip.startswith("172."):
        try:
            second = int(ip.split(".")[1])
            return 16 <= second <= 31
        except (ValueError, IndexError):
            return False
    return False


def _tcp_policy():
    return os.environ.get("FNVM_TCP_POLICY", "loopback").lower()


def _policy_allows(ip, policy=None):
    """独立 TCP 端口访问收口：open 不限 / loopback 仅本机 / lan 私网回环放行。

    供主 API 与 VNC relay 共用同一套来源策略。
    """
    if policy is None:
        policy = _tcp_policy()
    if policy == "open":
        return True
    if policy == "loopback":
        return ip in ("127.0.0.1", "::1", "")
    return _is_private_ip(ip)


# ---------- 1.5.6 访问口令门（仅 TCP 直连/反代入口；飞牛网关入口由网关登录态校验） ----------
PASSCODE_CFG_NAME = "access_passcode.json"
PASSCODE_MIN_LEN = 6
PASSCODE_ITER = 200000
_SESSION_TTL = 7 * 86400
_SESSIONS = {}
_LOGIN_FAIL = {}
_LOGIN_LOCK = threading.Lock()
_LOGIN_WINDOW = 60
_LOGIN_MAX_FAIL = 8


def _passcode_path():
    base = PKG_VAR or APPDEST
    return os.path.join(base, PASSCODE_CFG_NAME) if base else ""


def passcode_cfg_load():
    path = _passcode_path()
    if path and os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def passcode_enabled():
    cfg = passcode_cfg_load()
    return bool(cfg.get("hash") and cfg.get("salt"))


def passcode_verify(p):
    cfg = passcode_cfg_load()
    if not cfg.get("hash") or not cfg.get("salt"):
        return False
    try:
        salt = bytes.fromhex(cfg["salt"])
        want = bytes.fromhex(cfg["hash"])
        it = int(cfg.get("iter") or PASSCODE_ITER)
        got = hashlib.pbkdf2_hmac("sha256", str(p or "").encode("utf-8"), salt, it)
        return hmac.compare_digest(got, want)
    except Exception:
        return False


def passcode_set(p):
    p = str(p or "")
    if len(p) < PASSCODE_MIN_LEN:
        return {"ok": False, "error": "口令至少 %d 位" % PASSCODE_MIN_LEN}
    if len(p) > 128:
        return {"ok": False, "error": "口令过长（最多 128 位）"}
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", p.encode("utf-8"), salt, PASSCODE_ITER)
    path = _passcode_path()
    if not path:
        return {"ok": False, "error": "应用数据目录不可用"}
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"v": 1, "salt": salt.hex(), "hash": dk.hex(),
                       "iter": PASSCODE_ITER, "updated": int(time.time())}, f)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
    except Exception as exc:
        return {"ok": False, "error": "保存口令失败: " + str(exc)[:120]}
    _SESSIONS.clear()
    return {"ok": True}


def passcode_clear():
    path = _passcode_path()
    try:
        if path and os.path.exists(path):
            os.remove(path)
    except Exception as exc:
        return {"ok": False, "error": "清除口令失败: " + str(exc)[:120]}
    _SESSIONS.clear()
    return {"ok": True}


def _session_new():
    tok = secrets.token_urlsafe(32)
    now = time.time()
    for k, exp in list(_SESSIONS.items()):
        if exp < now:
            _SESSIONS.pop(k, None)
    _SESSIONS[tok] = now + _SESSION_TTL
    return tok


def _session_ok(tok):
    if not tok:
        return False
    exp = _SESSIONS.get(tok)
    if not exp:
        return False
    if exp < time.time():
        _SESSIONS.pop(tok, None)
        return False
    return True


def _login_rate_ok(ip):
    now = time.time()
    with _LOGIN_LOCK:
        arr = [t for t in _LOGIN_FAIL.get(ip, []) if now - t < _LOGIN_WINDOW]
        if arr:
            _LOGIN_FAIL[ip] = arr
        else:
            _LOGIN_FAIL.pop(ip, None)
        return len(arr) < _LOGIN_MAX_FAIL


def _login_fail_add(ip):
    now = time.time()
    with _LOGIN_LOCK:
        arr = [t for t in _LOGIN_FAIL.get(ip, []) if now - t < _LOGIN_WINDOW]
        arr.append(now)
        _LOGIN_FAIL[ip] = arr


LOGIN_PAGE = r"""<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FNVMac 访问口令</title>
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:22px;
  font:14px/1.6 -apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",system-ui,sans-serif;color:#e9edf6;
  background:radial-gradient(900px 520px at 10% -10%,rgba(91,140,255,.40),transparent 60%),
  radial-gradient(800px 480px at 95% 0%,rgba(167,139,250,.32),transparent 60%),
  linear-gradient(180deg,#0a0e18,#05070d)}
.box{width:min(390px,94vw);padding:26px 24px;border-radius:20px;background:rgba(38,50,72,.82);
  border:1px solid rgba(255,255,255,.12);box-shadow:0 28px 70px -36px rgba(0,0,0,.95);backdrop-filter:blur(16px)}
h1{margin:0 0 6px;font-size:20px}
.sub{margin:0 0 18px;color:#8b97ad;font-size:12.5px}
label{display:block;font-size:12px;color:#8b97ad;margin:0 0 6px}
input{width:100%;padding:11px 13px;border-radius:12px;border:1px solid rgba(255,255,255,.17);
  background:rgba(5,8,15,.55);color:#e9edf6;font-size:15px;outline:none}
input:focus{border-color:#5b8cff;box-shadow:0 0 0 3px rgba(91,140,255,.22)}
button{width:100%;margin-top:14px;padding:11px 14px;border-radius:12px;border:0;cursor:pointer;
  color:#fff;font-size:14px;font-weight:650;background:linear-gradient(135deg,#5b8cff,#a78bfa)}
button:disabled{opacity:.55;cursor:wait}
.msg{min-height:20px;margin:10px 0 0;font-size:12.5px;color:#fb7185}
.msg.ok{color:#34d399}
.tip{margin:14px 0 0;font-size:11.5px;color:#66708a;line-height:1.55}
</style></head><body>
<div class="box">
  <h1>🔒 FNVMac</h1>
  <p class="sub">该入口开启了访问口令保护，请输入口令后进入。</p>
  <label for="p">访问口令</label>
  <input id="p" type="password" autocomplete="current-password" autofocus placeholder="请输入访问口令">
  <button id="go" type="button">进入管理台</button>
  <p id="msg" class="msg"></p>
  <p class="tip">这是应用自带的直连口令门；通过 fnOS 应用中心/统一网关入口访问时由网关账号登录校验。会话保持 7 天。</p>
</div>
<script>
var BASE=__BASE__;
var inp=document.getElementById("p"), btn=document.getElementById("go"), msg=document.getElementById("msg");
function submit(){
  var v=inp.value||"";
  if(!v){msg.textContent="请输入访问口令";return}
  btn.disabled=true; msg.className="msg"; msg.textContent="验证中…";
  fetch(BASE+"/api/auth/login",{method:"POST",headers:{"Content-Type":"application/json"},
    credentials:"same-origin",body:JSON.stringify({passcode:v})}).then(function(r){return r.json()}).then(function(d){
    if(d&&d.ok){msg.className="msg ok";msg.textContent="口令正确，正在进入…";location.reload();return}
    msg.className="msg";msg.textContent=(d&&d.error)||"口令不正确";btn.disabled=false;inp.select();
  }).catch(function(){msg.className="msg";msg.textContent="网络错误，请重试";btn.disabled=false});
}
btn.onclick=submit;
inp.addEventListener("keydown",function(e){if(e.key==="Enter")submit();});
</script>
</body></html>"""


# 对端断开 / fd 关闭 / 不可达等正常收尾 errno，不按错误刷日志
_CLOSE_ERRNOS = {9, 32, 104, 110, 113}  # EBADF EPIPE ECONNRESET ETIMEDOUT EHOSTUNREACH


def _quiet_conn(exc):
    """判定为连接正常结束（断开/复位/管道破损/不可达），无需记录为错误。"""
    if isinstance(exc, (ConnectionError, BrokenPipeError, TimeoutError)):
        return True
    return getattr(exc, "errno", None) in _CLOSE_ERRNOS


# ---------- virsh 封装 ----------
def run_cmd(argv, timeout=20):
    """执行命令，返回 (rc, stdout, stderr)。始终 shell=False。"""
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except FileNotFoundError:
        return 127, "", f"command not found: {argv[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"command timeout: {' '.join(argv)}"


def virsh(args, timeout=20):
    return run_cmd([VIRSH] + args, timeout=timeout)


def check_virsh():
    rc, out, err = virsh(["--version"])
    if rc != 0:
        return False, f"virsh 不可用: {err or out}"
    return True, out.splitlines()[0] if out else out


# ---------- 0.5.7：应用自己的虚拟机清单（managed.json） ----------
# 飞牛官方「虚拟机工作站」也会在同一个 libvirt 里建域，点名是随机串。
# 只靠 virsh list 无法区分归属，所以本应用维护一份清单：
#   自己创建的域 → 纳入；其它域默认不显示，用户可显式「纳入管理」。
MANAGED_NAME = "managed.json"
_managed_lock = threading.Lock()


def _managed_path():
    return os.path.join(PKG_VAR, MANAGED_NAME) if PKG_VAR else ""


def managed_load():
    p = _managed_path()
    if not p or not os.path.isfile(p):
        return {}
    try:
        data = json.loads(Path(p).read_text(encoding="utf-8"))
    except Exception as exc:
        log("managed_load failed: " + str(exc))
        return {}
    doms = data.get("domains") if isinstance(data, dict) else None
    return doms if isinstance(doms, dict) else {}


def managed_save(doms):
    p = _managed_path()
    if not p:
        return False
    try:
        os.makedirs(os.path.dirname(p), exist_ok=True)
        tmp = p + ".tmp"
        Path(tmp).write_text(json.dumps({"domains": doms}, ensure_ascii=False, indent=1,
                                        sort_keys=True), encoding="utf-8")
        os.replace(tmp, p)
        return True
    except Exception as exc:
        log("managed_save failed: " + str(exc))
        return False


def managed_mark(name, source="created"):
    """把域纳入管理（source: created / clone / adopted / migrated）。"""
    if not SAFE_NAME.match(name or ""):
        return False
    with _managed_lock:
        doms = managed_load()
        doms[name] = {"source": source, "at": int(time.time())}
        return managed_save(doms)


def managed_unmark(name):
    with _managed_lock:
        doms = managed_load()
        if name in doms:
            doms.pop(name, None)
            managed_save(doms)


def managed_is(name):
    return name in managed_load()


def _managed_patch(name, **fields):
    """合并写入托管记录的附加字段（autostart/persistent/synced 等），不动 source。"""
    if not SAFE_NAME.match(name or ""):
        return False
    with _managed_lock:
        doms = managed_load()
        rec = doms.setdefault(name, {"source": "unknown", "at": int(time.time())})
        rec.update(fields)
        return managed_save(doms)


def reconcile_managed():
    """开机对账：把托管域的自启/持久化状态写回清单。

    - 临时域（persistent=no）用当前 dumpxml 重新 define 固化，不重启客机；
    - 清单里之前期望自启、当前却被关掉的，补回自启；
    - 只动托管域，外部域不碰。
    """
    doms = managed_load()
    for name in list(doms.keys()):
        if not SAFE_NAME.match(name):
            continue
        info = _dominfo_map(name)
        if info is None:
            continue
        autostart = (info.get("Autostart") or "").strip().lower().startswith("enable")
        persistent = (info.get("Persistent state") or "").strip().lower().startswith("yes")
        rec = doms[name]

        if not persistent:
            xml = vm_xml(name)
            if xml and PKG_VAR:
                tmp = os.path.join(PKG_VAR, "R_def-%s.xml" % uuid.uuid4().hex[:8])
                try:
                    with open(tmp, "w", encoding="utf-8") as fh:
                        fh.write(xml)
                    rc, _, _ = virsh(["define", tmp], timeout=40)
                    persistent = rc == 0
                except Exception as exc:
                    log("reconcile define %s failed: %s" % (name, exc))
                finally:
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass

        want_auto = bool(rec.get("autostart"))
        if want_auto and not autostart:
            rc, _, _ = virsh(["autostart", name], timeout=20)
            autostart = rc == 0

        _managed_patch(name, autostart=autostart, persistent=persistent,
                       synced=int(time.time()))


def managed_bootstrap():
    """首次运行（还没有 managed.json）时，把既有的、明显由本应用产生的域一次性纳入。

    判定只看两件事，都不改域 XML：域名以 macOS- 开头（本应用的命名约定），
    或该域直接挂着黄金镜像（黄金基础域）。之后完全以清单为准。
    """
    if not PKG_VAR:
        return
    # 用独立标记文件记录「迁移已做过」，只跑一次；清单本身可能已被 clone/创建先写入
    marker = os.path.join(PKG_VAR, ".managed-migrated")
    if os.path.isfile(marker):
        return
    doms = managed_load()
    now = int(time.time())
    for name in domain_names():
        if name in doms:
            continue
        src = ""
        if name.startswith("macOS-"):
            src = "migrated"
        else:
            xml = vm_xml(name)
            if xml and GOLDEN_IMAGE and GOLDEN_IMAGE in xml:
                src = "migrated-golden"
        if src:
            doms[name] = {"source": src, "at": now}
    if doms:
        managed_save(doms)
    try:
        Path(marker).write_text(str(now), encoding="utf-8")
    except Exception:
        pass
    if doms:
        log("managed bootstrap: " + ", ".join(sorted(doms)))


def list_vms(show_all=False, mode=""):
    """从 virsh list --all 解析出 VM 列表。

    0.5.7：默认只返回「本应用管理」的域（应用自己创建/派生，或用户手动纳入），
    飞牛官方虚拟机工作站创建的域不再混进来。
    0.5.8：把「是否全量」升级成三态筛选，mode 取 managed（默认）/ all / external；
    show_all=True 仍等价于 mode=all，兼容老调用与 ?all=1。
    """
    mode = (mode or "").strip().lower()
    if mode not in ("managed", "all", "external"):
        mode = "all" if show_all else "managed"
    rc, out, err = virsh(["list", "--all"])
    if rc != 0:
        return {"ok": False, "error": err or out, "vms": []}
    doms = managed_load()
    rows = []
    lines = out.splitlines()
    for line in lines[2:]:
        parts = line.split(None, 2)
        if len(parts) >= 3:
            vmid, name, state = parts[0], parts[1], parts[2].strip()
            rows.append({"id": vmid, "name": name, "state": state, "managed": name in doms})
    total_managed = sum(1 for r in rows if r["managed"])
    total_external = len(rows) - total_managed
    if mode == "managed":
        vms = [r for r in rows if r["managed"]]
    elif mode == "external":
        vms = [r for r in rows if not r["managed"]]
    else:
        vms = list(rows)
        # 全量视图里托管的排前面，同组内保持 virsh 原有顺序
        vms.sort(key=lambda v: 0 if v["managed"] else 1)
    return {"ok": True, "vms": vms, "mode": mode, "hidden": len(rows) - len(vms),
            "managed_count": total_managed, "external_count": total_external,
            "total": len(rows), "show_all": mode == "all"}


def vm_info(name):
    if not SAFE_NAME.match(name or ""):
        return {"ok": False, "error": "非法虚拟机名称"}
    rc, out, err = virsh(["dominfo", name])
    if rc != 0:
        return {"ok": False, "error": err or out}
    info = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            info[k.strip()] = v.strip()
    return {"ok": True, "info": info}


def _dominfo_map(name):
    """dominfo 输出转字典；Autostart / Persistent state 这些只能从这里读到。"""
    rc, out, err = virsh(["dominfo", name], timeout=20)
    if rc != 0:
        return None
    info = {}
    for line in (out or "").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            info[k.strip()] = v.strip()
    return info


def vm_autostart(name, enable=None):
    """0.6.8：开机自启开关（virsh autostart）。enable 不传就按当前状态取反。"""
    if not SAFE_NAME.match(name or ""):
        return {"ok": False, "error": "非法虚拟机名称"}
    info = _dominfo_map(name)
    if info is None:
        return {"ok": False, "error": "域不存在：%s" % name}
    cur = (info.get("Autostart") or "").strip().lower().startswith("enable")
    if enable is None:
        enable = not cur
    args = ["autostart", name] if enable else ["autostart", "--disable", name]
    rc, out, err = virsh(args, timeout=20)
    if rc != 0:
        return {"ok": False, "name": name, "autostart": cur, "error": err or out}
    _managed_patch(name, autostart=bool(enable))
    return {"ok": True, "name": name, "autostart": bool(enable),
            "hint": "已开启开机自启：宿主机开机时这台会自动启动" if enable else "已关闭开机自启"}


BULK_ACTIONS = ("start", "shutdown", "suspend", "resume", "reboot")


def vm_action_many(names, action):
    """0.6.8：批量生命周期操作。逐台执行，单台失败不影响其它台。"""
    action = (action or "").strip()
    if action not in BULK_ACTIONS:
        return {"ok": False, "error": "不支持的批量操作：%s" % (action or "空")}
    names = [n for n in (names or []) if isinstance(n, str) and SAFE_NAME.match(n)][:50]
    if not names:
        return {"ok": False, "error": "没有选中可操作的虚拟机"}
    done, failed = [], []
    for n in names:
        r = vm_action(n, action)
        if r.get("ok"):
            done.append(n)
        else:
            failed.append({"name": n, "error": (r.get("error") or r.get("output") or "").strip()[:160]})
    return {"ok": not failed, "action": action, "count": len(done),
            "done": done, "failed": failed, "total": len(names)}


_BATCH_TASKS = {}
_BATCH_LOCK = threading.Lock()
_BATCH_TTL = 1800


def vm_action_many_async(names, action):
    """0.6.9：批量操作放后台跑，页面拿 task 轮询进度，勾 10 台也不会卡住界面。"""
    action = (action or "").strip()
    if action not in BULK_ACTIONS:
        return {"ok": False, "error": "不支持的批量操作：%s" % (action or "空")}
    names = [n for n in (names or []) if isinstance(n, str) and SAFE_NAME.match(n)][:50]
    if not names:
        return {"ok": False, "error": "没有选中可操作的虚拟机"}
    with _BATCH_LOCK:
        for tid in [k for k, v in _BATCH_TASKS.items() if time.time() - v["started"] > _BATCH_TTL]:
            _BATCH_TASKS.pop(tid, None)
        tid = uuid.uuid4().hex[:12]
        task = {"id": tid, "action": action, "started": time.time(), "total": len(names),
                "index": 0, "current": "", "done": False, "steps": [],
                "done_list": [], "failed": []}
        _BATCH_TASKS[tid] = task

    def worker():
        try:
            for i, n in enumerate(names, 1):
                task["index"] = i
                task["current"] = n
                r = vm_action(n, action)
                if r.get("ok"):
                    task["done_list"].append(n)
                    task["steps"].append("%s %s：OK" % (action, n))
                else:
                    err = (r.get("error") or r.get("output") or "").strip()[:120]
                    task["failed"].append({"name": n, "error": err})
                    task["steps"].append("%s %s：失败 %s" % (action, n, err))
        except Exception as e:
            task["failed"].append({"name": "-", "error": "批量执行异常：%s" % e})
        finally:
            task["done"] = True
            task["current"] = ""
            task["elapsed"] = int(time.time() - task["started"])

    threading.Thread(target=worker, daemon=True).start()
    return {"ok": True, "async": True, "task": tid, "action": action, "total": len(names)}


def vm_action_status(tid=""):
    with _BATCH_LOCK:
        task = _BATCH_TASKS.get(tid or "")
        if not task:
            cand = list(_BATCH_TASKS.values())
            task = max(cand, key=lambda v: v["started"]) if cand else None
        if not task:
            return {"ok": False, "error": "没有找到批量任务"}
        return {"ok": True, "task": task["id"], "action": task["action"], "done": task["done"],
                "total": task["total"], "index": task["index"], "current": task["current"],
                "count": len(task["done_list"]), "done_list": list(task["done_list"]),
                "failed": list(task["failed"]), "steps": list(task["steps"]),
                "elapsed": int(time.time() - task["started"])}


def _pick_host_bridge():
    """选一个真正能用的宿主机网桥：优先 br*/en* 物理桥，排除 docker0 / virbr*。"""
    names = _bridge_names()
    def _bad(n):
        return (n == "docker0" or n.startswith("virbr") or n.startswith("br-")
                or n.startswith("veth") or n.startswith("docker") or n == "lo")
    good = [n for n in names if not _bad(n)]
    cand = good or names
    return cand[0] if cand else ""


def _repair_interface_xml(xml):
    """1.5.11：开机前修正网络接口里空/不存在的网桥。
    返回 (new_xml, changes)。找不到可用网桥时退到 libvirt default NAT，再不行退 user 模式，
    保证「Cannot get interface MTU on '': No such device」不会把机器卡死在开机。"""
    bridges = _bridge_names()
    br = _pick_host_bridge()
    rc, nout, _ = virsh(["net-list", "--name", "--active"], timeout=15)
    nets = [x.strip() for x in (nout or "").splitlines() if x.strip()] if rc == 0 else []
    changes = []

    def fix(m):
        block = m.group(0)
        tm = re.search(r"<interface\b[^>]*\btype\s*=\s*(['\"])([^'\"]*)\1", block)
        typ = tm.group(2) if tm else ""
        if typ == "bridge":
            sm = re.search(r"<source\b[^>]*\bbridge\s*=\s*(['\"])([^'\"]*)\1", block)
            cur = sm.group(2) if sm else ""
            bad = (not cur) or (bool(bridges) and cur not in bridges) or (not bridges)
            if not bad:
                return block
            if br:
                if sm:
                    nb = re.sub(r"(<source\b[^>]*?\bbridge\s*=\s*)(['\"])[^'\"]*\2",
                                lambda x: x.group(1) + x.group(2) + br + x.group(2), block, count=1)
                else:
                    nb = re.sub(r"(<interface\b[^>]*>)", r"\1\n      <source bridge='%s'/>" % br, block, count=1)
                changes.append("网桥为空/不存在（%s），已改为 %s" % (cur or "空", br))
                return nb
            if "default" in nets:
                nb = re.sub(r"type\s*=\s*(['\"])bridge\1", r"type='network'", block, count=1)
                if sm:
                    nb = re.sub(r"(<source\b[^>]*?)\bbridge\b(\s*=)", r"\1network\2", nb, count=1)
                    nb = re.sub(r"(<source\b[^>]*?\bnetwork\s*=\s*)(['\"])[^'\"]*\2",
                                lambda x: x.group(1) + x.group(2) + "default" + x.group(2), nb, count=1)
                else:
                    nb = re.sub(r"(<interface\b[^>]*>)", r"\1\n      <source network='default'/>", nb, count=1)
                changes.append("没有可用网桥，已改用 libvirt 默认 NAT 网络 default")
                return nb
            # 没有网桥也没有 default 网络：退 usermode（NAT 由 QEMU 提供，至少能开机）
            nb = re.sub(r"type\s*=\s*(['\"])bridge\1", r"type='user'", block, count=1)
            nb = re.sub(r"<source\b[^>]*/>\s*", "", nb, count=1)
            changes.append("没有可用网桥/默认网络，已改为 user 模式网卡")
            return nb
        if typ == "network":
            sm = re.search(r"<source\b[^>]*\bnetwork\s*=\s*(['\"])([^'\"]*)\1", block)
            cur = sm.group(2) if sm else ""
            if cur and cur in nets:
                return block
            if "default" in nets:
                if sm:
                    nb = re.sub(r"(<source\b[^>]*?\bnetwork\s*=\s*)(['\"])[^'\"]*\2",
                                lambda x: x.group(1) + x.group(2) + "default" + x.group(2), block, count=1)
                else:
                    nb = re.sub(r"(<interface\b[^>]*>)", r"\1\n      <source network='default'/>", block, count=1)
                changes.append("网络为空/未激活（%s），已改为 default" % (cur or "空"))
                return nb
            nb = re.sub(r"type\s*=\s*(['\"])network\1", r"type='user'", block, count=1)
            nb = re.sub(r"<source\b[^>]*/>\s*", "", nb, count=1)
            changes.append("网络不可用（%s），已改为 user 模式网卡" % (cur or "空"))
            return nb
        if typ == "direct":
            sm = re.search(r"<source\b[^>]*\bdev\s*=\s*(['\"])([^'\"]*)\1", block)
            cur = sm.group(2) if sm else ""
            if cur and (not bridges or cur in bridges):
                return block
            if br:
                nb = block.replace("type='direct'", "type='bridge'").replace('type="direct"', 'type="bridge"')
                if sm:
                    nb = re.sub(r"(<source\b[^>]*?\bdev\s*=\s*)(['\"])[^'\"]*\2",
                                lambda x: x.group(1) + x.group(2) + br + x.group(2), nb, count=1)
                else:
                    nb = re.sub(r"(<interface\b[^>]*>)", r"\1\n      <source bridge='%s'/>" % br, nb, count=1)
                changes.append("直通网卡为空/不存在，已改为网桥 %s" % br)
                return nb
            nb = re.sub(r"type\s*=\s*(['\"])direct\1", r"type='user'", block, count=1)
            nb = re.sub(r"<source\b[^>]*/>\s*", "", nb, count=1)
            changes.append("直通网卡不可用，已改为 user 模式网卡")
            return nb
        return block

    nb = re.sub(r"<interface\b[^>]*>.*?</interface>", fix, xml, flags=re.S)
    return nb, changes


def _repair_domain_network(name):
    """开机前自动修域 XML 的网卡配置；改了才 define。返回 (changed, message)。"""
    if not SAFE_NAME.match(name or ""):
        return False, ""
    rc, out, err = virsh(["dumpxml", name], timeout=25)
    if rc != 0 or not out:
        return False, ""
    try:
        new_xml, changes = _repair_interface_xml(out)
    except Exception as e:
        return False, "网络配置检查失败：%s" % e
    if not changes or new_xml == out:
        return False, ""
    tmp = os.path.join(tempfile.gettempdir(), "fnvm-netfix-%s.xml" % SAFE_NAME.sub("", name))
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(new_xml)
        rc2, o2, e2 = virsh(["define", tmp], timeout=40)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    if rc2 != 0:
        return False, "网络配置自动修复失败：%s" % ((e2 or o2 or "").strip()[:200])
    return True, "；".join(changes)


_QEMU_NS = "http://libvirt.org/schemas/domain/qemu/1.0"
_MACOS_APPLESMC = "isa-applesmc,osk=ourhardworkbythesewordsguardedpleasedontsteal(c)AppleComputerInc"


def _ensure_macos_usb_tablet(xml):
    """v1.9.3：修复 USB 平板链路，让控制台触屏/鼠标点击真正可用。

    libvirt 默认把 qemu-xhci 塞到 pcie-root-port 下，但 macOS 不映射 root-port
    后面的 PCI BAR（info pci 里 USB 控制器 BAR0 not mapped），usb-tablet 虽能被
    QEMU 枚举，guest 却收不到点击；把 xHCI 显式挂到 pcie.0 根总线空闲槽位后，
    USB 平板的光标移动与左右键点击都正常。旧版注入的 virtio-tablet-pci 只能移动
    光标、按键无效，这里一并移除。
    返回 (new_xml, notes)。
    """
    if not xml:
        return xml, []
    out = xml
    notes = []
    ctrl_re = re.compile(
        r"<controller\b(?=[^>]*\btype=['\"]usb['\"])(?=[^>]*\bmodel=['\"]qemu-xhci['\"])"
        r"[^>]*(?:/>|>.*?</controller>)", re.S)
    cm = ctrl_re.search(out)
    if cm:
        blk = cm.group(0)
        rest = out[:cm.start()] + out[cm.end():]
        used = set()
        for am in re.finditer(r"<address\b[^>]*\btype=['\"]pci['\"][^>]*>", rest):
            tag = am.group(0)
            if re.search(r"\bbus\s*=\s*['\"]0x0+['\"]", tag):
                sm = re.search(r"\bslot\s*=\s*['\"]0x([0-9a-fA-F]+)['\"]", tag)
                if sm:
                    try:
                        used.add(int(sm.group(1), 16))
                    except ValueError:
                        pass
        slot = None
        for cand in [0x0e] + list(range(0x05, 0x1f)):
            if cand not in used:
                slot = cand
                break
        if slot is not None:
            addr = ("<address type='pci' domain='0x0000' bus='0x00' "
                    "slot='0x%02x' function='0x0'/>" % slot)
            if blk.endswith("/>"):
                newblk = (blk[:-2] + ">\n      " + addr + "\n    </controller>")
            else:
                am = re.search(r"<address\b[^>]*\btype=['\"]pci['\"][^>]*/>", blk)
                if am:
                    newblk = blk[:am.start()] + addr + blk[am.end():]
                else:
                    newblk = blk.replace("</controller>", "  " + addr + "\n    </controller>")
            if newblk != blk:
                out = out[:cm.start()] + newblk + out[cm.end():]
                notes.append("USB 控制器改挂 pcie.0 根总线（修复 macOS 下 USB 平板无法点击）")
    # 清掉旧版注入的 virtio-tablet-pci（只能动光标，无法点击）
    vt_re = re.compile(
        r"[ \t]*<qemu:arg value=['\"]-device['\"]/>[ \t]*\n?[ \t]*"
        r"<qemu:arg value=['\"]virtio-tablet-pci[^'\"]*['\"]/>[ \t]*\n?")
    if vt_re.search(out):
        out = vt_re.sub("", out)
        notes.append("移除只能移动光标、无法点击的 virtio-tablet 平板")
        # 兜底：单独残留的 virtio-tablet 参数行也删掉
        out = re.sub(r"[ \t]*<qemu:arg value=['\"]virtio-tablet-pci[^'\"]*['\"]/>[ \t]*\n?", "", out)
    # 确保有 USB 平板输入设备
    tab_re = re.compile(
        r"<input\b(?=[^>]*\btype=['\"]tablet['\"])(?=[^>]*\bbus=['\"]usb['\"])"
        r"[^>]*(?:/>|>.*?</input>)", re.S)
    if not tab_re.search(out):
        if "</devices>" in out:
            out = out.replace("</devices>", "    <input type='tablet' bus='usb'/>\n  </devices>", 1)
            notes.append("添加 USB 平板（触屏/鼠标点击可用）")
    return out, notes


def _ensure_macos_boot_args(xml):
    """1.6.1：补齐 macOS 必需的 QEMU 启动参数，并确保显卡为 vga。

    旧模板把 xmlns:qemu 写在 <qemu:commandline> 子节点上，而且把 qemu:commandline
    放在 <devices> 里；libvirt define 时会把整段 qemu:arg 丢掉，QEMU 实际没拿到
    isa-applesmc，OpenCore 能出菜单、选完 Macintosh 后 macOS 内核随即 panic 重启。
    这里把 namespace 提到根 <domain>、补参数并把命令块挪到 </devices> 之后的根层；
    CPU 从 Penryn 换成 host-passthrough，避免 macOS 26 因缺 AVX2/SSE4.2 卡死；
    同时旧模板没有 <video> 时 libvirt 会默认塞 cirrus，Tahoe 需换成 vga(64MB)。
    返回 (new_xml, notes)。
    """
    if not xml or "<domain" not in xml:
        return xml, []
    out = xml
    notes = []
    # v1.6.1：Penryn 缺 AVX2/SSE4.2，macOS 26 载入 launchd 前会一直自旋卡死。
    # 改用宿主直通 CPU，既保留宿主 vmx，又让 boot.efi / launchd 拿到现代指令集。
    cpum = re.search(r"[ \t]*<cpu\b[^>]*/>[ \t]*\n?|[ \t]*<cpu\b[^>]*>.*?</cpu>[ \t]*\n?",
                     out, flags=re.S)
    host_cpu = cputag = False
    if cpum:
        cputag = re.search(r"\bmode\s*=\s*(['\"])host-passthrough\1", cpum.group(0)) is not None
        host_cpu = cputag
    if cpum and not host_cpu:
        out = out[:cpum.start()] + "  <cpu mode='host-passthrough' check='none'/>\n" + out[cpum.end():]
        notes.append("CPU 改为 host-passthrough（原 Penryn 缺 AVX2，macOS 26 无法进入系统）")
    elif not cpum:
        cpu_line = "  <cpu mode='host-passthrough' check='none'/>\n"
        m_clock = re.search(r"[ \t]*<clock\b", out)
        m_dev = re.search(r"[ \t]*<devices\b", out)
        if m_clock:
            out = out[:m_clock.start()] + cpu_line + out[m_clock.start():]
        elif m_dev:
            out = out[:m_dev.start()] + cpu_line + out[m_dev.start():]
        else:
            out = out.replace("</domain>", cpu_line + "</domain>", 1)
        notes.append("补上 host-passthrough CPU")
    dm = re.search(r"<domain\b[^>]*>", out, flags=re.S)
    if dm:
        head = dm.group(0)
        if "xmlns:qemu" not in head:
            new_head = re.sub(r"^<domain\b", "<domain xmlns:qemu='%s'" % _QEMU_NS, head, count=1)
            out = out.replace(head, new_head, 1)
            notes.append("补上 qemu 命名空间声明")
    # v1.9.3：修复 USB 控制器挂载位置并启用 USB 平板；旧 virtio-tablet 点击无效会被移除。
    out, usb_notes = _ensure_macos_usb_tablet(out)
    notes.extend(usb_notes)
    # qemu:commandline 必须是 <domain> 直接子节点（</devices> 之后），放进 <devices> 会被
    # libvirt 在 define 时整段丢弃，所以这里既补参数也负责把它挪到正确层级。
    cm = re.search(r"[ \t]*<qemu:commandline\b.*?</qemu:commandline>[ \t]*\n?", out, flags=re.S)
    cm_ok = False
    if cm:
        cm_start, cm_end = cm.span()
        dev_end = out.find("</devices>")
        dom_end = out.rfind("</domain>")
        pos_ok = dev_end != -1 and cm_start > dev_end and cm_end <= dom_end
        has_args = all(x in cm.group(0) for x in ("isa-applesmc", "-smbios"))
        has_cpu_override = ("<qemu:arg value='-cpu'/>" in cm.group(0) or "Penryn,kvm=on" in cm.group(0))
        cm_ok = pos_ok and has_args and not has_cpu_override
    if not cm_ok:
        moved = bool(cm) and not pos_ok
        had_cpu_override = bool(cm) and ("<qemu:arg value='-cpu'/>" in cm.group(0) or "Penryn,kvm=on" in cm.group(0))
        if cm:
            out = out[:cm_start] + out[cm_end:]
        # 不再追加 -cpu：libvirt 已按域 XML 的 <cpu mode='host-passthrough'> 生成宿主 CPU
        # （含 vmx/AVX2/SSE4.2），命令行再给 -cpu Penryn 会覆盖它并丢掉 vmx/AVX2，
        # 导致开机报 missing features: vmx，或 macOS 26 卡在启动早期。
        args = [
            ("-device", _MACOS_APPLESMC),
            ("-smbios", "type=2"),
        ]
        markup = "".join("    <qemu:arg value='%s'/>\n" % str(v).replace("'", "&apos;")
                         for pair in args for v in pair)
        block = "  <qemu:commandline>\n" + markup + "  </qemu:commandline>\n"
        if "</devices>" in out:
            out = out.replace("</devices>", "</devices>\n" + block, 1)
        else:
            out = out.replace("</domain>", block + "</domain>", 1)
        if moved:
            notes.append("把 qemu 启动参数移到 domain 根下（devices 外）")
        if had_cpu_override:
            notes.append("去掉与域内 CPU 定义冲突的 -cpu 参数（保留宿主直通 CPU+vmx）")
        if "isa-applesmc" not in (cm.group(0) if cm else ""):
            notes.append("补回 AppleSMC(OSK) 与 smbios type=2 启动参数")
        elif not cm_ok and not moved and not had_cpu_override:
            notes.append("补齐 AppleSMC(OSK)/smbios 启动参数")
    vm = re.search(r"<video\b.*?</video>", out, flags=re.S)
    if vm:
        blk = vm.group(0)
        mm = re.search(r"<model\b([^>]*)/?>", blk)
        typ = ""
        vram = ""
        if mm:
            tm = re.search(r"\btype\s*=\s*(['\"])([^'\"]*)\1", mm.group(1))
            vmch = re.search(r"\bvram\s*=\s*(['\"])(\d+)\1", mm.group(1))
            typ = tm.group(2).lower() if tm else ""
            vram = int(vmch.group(2)) if vmch else 0
        if typ != "vga" or vram < 65536:
            out = _set_video_model(out, "vga", "65536")
            notes.append("显卡改为 vga(64MB)")
    elif "</devices>" in out:
        vid = ("    <video>\n"
               "      <model type='vga' vram='65536' heads='1' primary='yes'/>\n"
               "    </video>\n")
        out = out.replace("</devices>", vid + "  </devices>", 1)
        notes.append("补上 vga(64MB) 显卡")
    return out, notes


def _refresh_domain_esp(name, xml):
    """旧的 OpenCore 引导盘升级到当前 bootkit（保留 SMBIOS），修复装完系统后找不到系统卷。"""
    if not managed_is(name):
        return False, ""
    for blk in re.findall(r"<disk\b.*?</disk>", xml or "", re.S):
        if "dev='sda'" not in blk:
            continue
        m = re.search(r"<source file='([^']+)'", blk)
        if not m:
            return False, ""
        esp = m.group(1)
        if not esp.startswith("/vol") or not esp.lower().endswith(".img") or not os.path.isfile(esp):
            return False, ""
        try:
            cfg = macos_bootkit.read_esp_config(esp)
        except Exception:
            return False, ""
        boot = ((cfg.get("Misc") or {}).get("Boot") or {})
        if boot.get("Timeout") == 10:
            return False, ""
        try:
            macos_bootkit.build_esp(esp, smbios=macos_bootkit.esp_smbios(cfg), verbose=False)
        except Exception as exc:
            return False, "刷新 OpenCore 引导盘失败：%s" % exc
        return True, "已用新版 OpenCore 刷新引导盘并保留原 SMBIOS"
    return False, ""


def _repair_domain_macos_args(name):
    """开机前自动补齐 macOS 域 XML 缺失的 AppleSMC/显卡参数；改了才 define。"""
    if not SAFE_NAME.match(name or ""):
        return False, ""
    rc, out, err = virsh(["dumpxml", name], timeout=25)
    if rc != 0 or not out:
        return False, ""
    try:
        new_xml, xml_notes = _ensure_macos_boot_args(out)
    except Exception as e:
        return False, "macOS 启动参数检查失败：%s" % e
    notes = list(xml_notes or [])
    esp_changed = False
    try:
        esp_changed, esp_note = _refresh_domain_esp(name, out)
        if esp_note:
            notes.append(esp_note)
    except Exception as e:
        notes.append("OpenCore 引导盘检查跳过：%s" % e)
    xml_changed = bool(xml_notes) and new_xml != out
    if not notes or (not xml_changed and not esp_changed):
        return False, ""
    if xml_changed:
        tmp = os.path.join(tempfile.gettempdir(), "fnvm-macfix-%s.xml" % SAFE_NAME.sub("", name))
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(new_xml)
            rc2, o2, e2 = virsh(["define", tmp], timeout=40)
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        if rc2 != 0:
            return False, "macOS 启动参数自动修复失败：%s" % ((e2 or o2 or "").strip()[:200])
    return True, "；".join(notes)


def vm_action(name, action):
    """action: start / shutdown / destroy / reboot / suspend / resume"""
    if not SAFE_NAME.match(name or ""):
        return {"ok": False, "error": "非法虚拟机名称"}
    allowed = {"start", "shutdown", "destroy", "reboot", "suspend", "resume"}
    if action not in allowed:
        return {"ok": False, "error": "非法操作"}
    net_note = ""
    boot_note = ""
    if action == "start":
        # 1.5.11：开机前先检查网卡，网桥为空/不存在时自动修正，避免 MTU on '' 报错
        try:
            changed, net_note = _repair_domain_network(name)
            if changed:
                net_note = "已自动修复网络配置：" + net_note
        except Exception as e:
            net_note = "网络配置检查跳过：%s" % e
        # 1.6.1：补回被旧模板弄丢的 AppleSMC/OSK 启动参数，避免 macOS 一启动就 panic
        try:
            bchanged, boot_note = _repair_domain_macos_args(name)
            if bchanged:
                boot_note = "已自动修复 macOS 启动配置：" + boot_note
        except Exception as e:
            boot_note = "macOS 启动配置检查跳过：%s" % e
    rc, out, err = virsh([action, name])
    if action == "start" and rc != 0 and re.search(r"interface MTU|No such device", err or out or ""):
        # 定义修改后仍失败时兜底一次
        try:
            changed2, note2 = _repair_domain_network(name)
            if changed2:
                net_note = "已自动修复网络配置：" + note2
                rc, out, err = virsh([action, name])
        except Exception:
            pass
    res = {"ok": rc == 0, "action": action, "vm": name, "output": out or err}
    if net_note:
        res["network_note"] = net_note
        if rc == 0:
            res["output"] = net_note
    if boot_note:
        res["boot_note"] = boot_note
        if rc == 0 and not net_note:
            res["output"] = boot_note
    return res


def vm_fix(name):
    """0.7.9 一键修复：把一台虚拟机拉回能用的状态，尽量不让人判断。

    关机 → 直接开机并等到 running；暂停 → resume；运行中 → 查客机会话：
    停在登录界面 / OpenCore 菜单说明要重启，返回 recboot 提示由前端接着跑恢复流程；
    正常就只回报状态。全部步骤都写进 steps，前端原样展示。
    """
    steps = []
    if not SAFE_NAME.match(name or ""):
        return {"ok": False, "error": "非法虚拟机名称"}
    rc, out, err = virsh(["domstate", name], timeout=20)
    if rc != 0:
        return {"ok": False, "error": (err or out or "域不存在").strip(), "steps": steps}
    state = (out or "").strip().lower()
    steps.append("当前状态：%s" % (out or "").strip())
    # 0.9.4：动手前先留一张配置快照，越修越乱时能一键退回
    try:
        snap_domain(name, "before-fix")
    except Exception:
        pass

    if "paused" in state or "暂停" in state:
        rc, o, e = virsh(["resume", name])
        steps.append("已恢复运行" if rc == 0 else ("恢复失败：" + (e or o or "").strip()))
        return {"ok": rc == 0, "vm": name, "stage": "resumed",
                "steps": steps, "message": "已从暂停里恢复运行"}

    if "shut off" in state or "关闭" in state or "crashed" in state:
        net_note = ""
        try:
            changed, net_note = _repair_domain_network(name)
            if changed:
                steps.append("已自动修复网络配置：" + net_note)
        except Exception:
            pass
        try:
            bchanged, boot_note = _repair_domain_macos_args(name)
            if bchanged:
                steps.append("已自动修复 macOS 启动配置：" + boot_note)
        except Exception:
            pass
        rc, o, e = virsh(["start", name])
        if rc != 0 and re.search(r"interface MTU|No such device", e or o or ""):
            try:
                changed2, note2 = _repair_domain_network(name)
                if changed2:
                    steps.append("已自动修复网络配置：" + note2)
                    rc, o, e = virsh(["start", name])
            except Exception:
                pass
        if rc != 0:
            return {"ok": False, "vm": name, "stage": "start_failed", "steps": steps,
                    "error": (e or o or "开机失败").strip()}
        # 不在请求里死等：开机指令发出就返回，状态交给列表刷新去看
        steps.append("已发送开机指令")
        return {"ok": True, "vm": name, "stage": "starting", "steps": steps,
                "message": "已开机，正在进入系统（列表会自动刷新状态）"}

    # 运行中：看客机停在哪一步（客机 SSH 可能很慢，最多等 20 秒，超时就当看不出来）
    box = {}
    def _probe():
        try:
            box["sess"] = guest_session(name, "fix")
        except Exception as exc:  # noqa: BLE001 - 体检失败不该阻断修复
            box["err"] = str(exc)
    th = threading.Thread(target=_probe, daemon=True)
    th.start()
    th.join(20)
    if th.is_alive():
        sess = {"stage": "unknown", "error": "体检超时（客机 20 秒没回应）"}
    else:
        sess = box.get("sess") or {"stage": "unknown", "error": box.get("err", "")}
    stage = sess.get("stage") or "unknown"
    steps.append("客机阶段：%s" % _STAGE_TEXT.get(stage, stage))
    if stage in ("loginwindow", "bootmenu"):
        steps.append("需要重启进桌面（交给恢复流程）")
        return {"ok": False, "vm": name, "stage": stage, "steps": steps, "needs": "recboot",
                "message": "客机停在%s，接着做一键恢复" % _STAGE_TEXT.get(stage, stage),
                "explain": stage_explain(stage)}
    if stage in ("booting",):
        return {"ok": True, "vm": name, "stage": stage, "steps": steps,
                "message": "正在启动中，稍等一下再看", "explain": stage_explain(stage)}
    return {"ok": True, "vm": name, "stage": stage, "steps": steps,
            "message": "看起来正常，无需修复", "explain": stage_explain(stage)}


# ==== 0.8.0：一眼看懂 + 修复记录 + 卡点提示 ==========================
FIX_HIST_NAME = "fix-history.jsonl"
FIX_STATE_NAME = "fix-state.json"
FIX_HIST_MAX = 256 * 1024


def _fix_state_load():
    path = _diag_path(FIX_STATE_NAME)
    if path and os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def _fix_state_save(state):
    path = _diag_path(FIX_STATE_NAME)
    if not path:
        return
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception:
        pass


def fix_hist_note(name, result, trigger="manual"):
    """每次一键修复落一行记录，并维护「这台机器反复卡住」的计数。

    卡点判定：结果需要接管恢复（needs）或直接失败，就 +1；修好了就清零。
    计数只用来提示「它又卡了」，不替用户做决定。
    """
    ok = bool(result.get("ok"))
    stage = str(result.get("stage") or "")
    rec = {
        "ts": int(time.time()),
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "vm": name,
        "ok": ok,
        "stage": stage,
        "needs": str(result.get("needs") or ""),
        "message": str(result.get("message") or result.get("error") or ""),
        "steps": [str(x) for x in (result.get("steps") or [])],
        "trigger": trigger,
    }
    path = _diag_path(FIX_HIST_NAME)
    if path:
        try:
            if os.path.isfile(path) and os.path.getsize(path) > FIX_HIST_MAX:
                with open(path, encoding="utf-8") as f:
                    lines = f.readlines()
                keep = lines[len(lines) // 2:]
                with open(path, "w", encoding="utf-8") as f:
                    f.writelines(keep)
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except Exception:
            pass
    try:
        st = _fix_state_load()
        ent = st.get(name) if isinstance(st.get(name), dict) else {}
        if ok and not rec["needs"]:
            st.pop(name, None)
        else:
            ent["stuck"] = int(ent.get("stuck") or 0) + 1
            ent["stage"] = stage
            ent["needs"] = rec["needs"]
            ent["time"] = rec["time"]
            ent["message"] = rec["message"]
            st[name] = ent
        _fix_state_save(st)
    except Exception:
        pass


def fix_history(limit=20, name=""):
    """最近的修复记录，新的在前；可按虚拟机过滤。"""
    try:
        limit = max(1, min(200, int(limit)))
    except Exception:
        limit = 20
    path = _diag_path(FIX_HIST_NAME)
    rows = []
    if path and os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    if name and rec.get("vm") != name:
                        continue
                    rows.append(rec)
        except Exception:
            pass
    rows.reverse()
    return {"ok": True, "rows": rows[:limit], "total": len(rows)}


# ---------- 0.9.0：定时自愈 + 修复成功率 ----------
SELF_CFG_NAME = "selfheal.json"
SELF_DEFAULT = {"enabled": False, "interval_min": 15, "vms": [], "max_per_round": 2,
                "cooldown_min": 30, "notify": True, "notify_dedupe_min": 10,
                # 0.9.3：磁盘守夜——低于阈值自动清残留，清完还不够就提前告警
                "disk_guard": True, "disk_min_gb": 10, "disk_clean_every_min": 120,
                "daily_report": False, "daily_at": "21:00"}
_SELF_LOCK = threading.Lock()
_SELF_NEXT = {"at": 0.0}
_SELF_STATE = {"running": False, "rounds": 0, "last": None, "last_at": ""}


def _probe_session(name, timeout=20):
    """带超时的客机会话探测，超时按 unknown 处理，别把后台线程卡死。"""
    box = {}

    def _run():
        try:
            box["sess"] = guest_session(name, "auto")
        except Exception as exc:  # noqa: BLE001
            box["err"] = str(exc)

    th = threading.Thread(target=_run, daemon=True)
    th.start()
    th.join(timeout)
    if th.is_alive():
        return {"stage": "unknown", "error": "探测超时"}
    return box.get("sess") or {"stage": "unknown", "error": box.get("err", "")}


def self_cfg_load():
    cfg = dict(SELF_DEFAULT)
    path = _diag_path(SELF_CFG_NAME)
    if path and os.path.isfile(path):
        try:
            data = json.load(open(path, encoding="utf-8"))
            if isinstance(data, dict):
                for k in SELF_DEFAULT:
                    if k in data:
                        cfg[k] = data[k]
        except Exception:
            pass
    if not isinstance(cfg.get("vms"), list):
        cfg["vms"] = []
    return cfg


def self_cfg_save(payload):
    """自愈默认关；白名单留空表示「本应用管理的、正在运行的机器都算」。"""
    cfg = self_cfg_load()
    if "enabled" in payload:
        cfg["enabled"] = bool(payload.get("enabled"))
    if "interval_min" in payload:
        cfg["interval_min"] = int(_diag_num(payload.get("interval_min"), 5, 1440, 15))
    if "max_per_round" in payload:
        cfg["max_per_round"] = int(_diag_num(payload.get("max_per_round"), 1, 5, 2))
    if "cooldown_min" in payload:
        cfg["cooldown_min"] = int(_diag_num(payload.get("cooldown_min"), 0, 180, 30))
    if "notify" in payload:
        cfg["notify"] = bool(payload.get("notify"))
    if "notify_dedupe_min" in payload:
        cfg["notify_dedupe_min"] = int(_diag_num(payload.get("notify_dedupe_min"), 0, 120, 10))
    if "disk_guard" in payload:
        cfg["disk_guard"] = bool(payload.get("disk_guard"))
    if "disk_min_gb" in payload:
        cfg["disk_min_gb"] = int(_diag_num(payload.get("disk_min_gb"), 1, 2048, 10))
    if "daily_report" in payload:
        cfg["daily_report"] = bool(payload.get("daily_report"))
    if "daily_at" in payload:
        val = str(payload.get("daily_at") or "").strip()
        if val and not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", val):
            val = "21:00"
        cfg["daily_at"] = val or "21:00"
    if "disk_clean_every_min" in payload:
        cfg["disk_clean_every_min"] = int(
            _diag_num(payload.get("disk_clean_every_min"), 10, 1440, 120))
    if "vms" in payload:
        raw = payload.get("vms")
        if isinstance(raw, str):
            raw = [x.strip() for x in raw.replace("，", ",").split(",")]
        names = []
        for n in (raw or []):
            n = str(n).strip()
            if n and SAFE_NAME.match(n) and n not in names:
                names.append(n)
        cfg["vms"] = names
    path = _diag_path(SELF_CFG_NAME)
    if path:
        try:
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(cfg, f, ensure_ascii=False)
            os.replace(tmp, path)
        except Exception:
            pass
    with _SELF_LOCK:
        _SELF_NEXT["at"] = 0.0   # 改完立刻按新间隔重排
    return {"ok": True, "cfg": cfg}


def _fix_daily(days=14):
    """近 N 天每天的修复次数与成功数，给趋势条用。"""
    path = _diag_path(FIX_HIST_NAME)
    today = datetime.date.today()
    buckets = {}
    for i in range(days - 1, -1, -1):
        d = (today - datetime.timedelta(days=i)).isoformat()
        buckets[d] = {"date": d, "total": 0, "ok": 0}
    if path and os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    d = str(rec.get("time") or "")[:10]
                    if d in buckets:
                        buckets[d]["total"] += 1
                        if bool(rec.get("ok")) and not rec.get("needs"):
                            buckets[d]["ok"] += 1
        except Exception:
            pass
    return list(buckets.values())


REPORT_SNAP = "report-snapshots.json"


def _report_snap_prev():
    """上一份报告的摘要，用来做「比上次」对比。"""
    path = _diag_path(REPORT_SNAP)
    if path and os.path.isfile(path):
        try:
            data = json.load(open(path, encoding="utf-8"))
            if isinstance(data, list) and data:
                return data[-1]
        except Exception:
            pass
    return None


def _report_snap_push(cur):
    path = _diag_path(REPORT_SNAP)
    if not path:
        return
    data = []
    if os.path.isfile(path):
        try:
            old = json.load(open(path, encoding="utf-8"))
            if isinstance(old, list):
                data = old
        except Exception:
            data = []
    data.append(cur)
    data = data[-30:]
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception:
        pass


def report_summary():
    """当前这份报告的关键数字，用来做快照与对比。"""
    stats = fix_stats(30)
    unstable = [v for v in (stats.get("vms") or [])
                if int(v.get("total") or 0) >= 2 and float(v.get("rate") or 0) < 100]
    return {"at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "total": stats.get("total") or 0, "ok": stats.get("ok_count") or 0,
            "rate": stats.get("rate"), "unstable": len(unstable)}


def _report_delta(cur, prev):
    """把两份摘要的差异说成一句人话。"""
    if not prev:
        return "这是第一份报告，之后每次都会和上一份比"
    bits = []
    if cur.get("rate") is not None and prev.get("rate") is not None:
        d = round(float(cur["rate"]) - float(prev["rate"]), 1)
        if d:
            bits.append("成功率 %s%.1f%%" % ("+" if d > 0 else "", d))
    d2 = int(cur.get("unstable") or 0) - int(prev.get("unstable") or 0)
    if d2:
        bits.append("不稳定机器 %s%d 台" % ("+" if d2 > 0 else "", d2))
    d3 = int(cur.get("total") or 0) - int(prev.get("total") or 0)
    if d3:
        bits.append("修复次数 %s%d" % ("+" if d3 > 0 else "", d3))
    if not bits:
        return "和上次（%s）一样" % (prev.get("at") or "上一份")
    return "比上次（%s）：%s" % (prev.get("at") or "上一份", "，".join(bits))


def build_report_html():
    """把首屏结论 + 成功率 + 不稳定机器 + 近 14 天趋势 + 最近修复压成一页 HTML。"""
    def esc(v):
        return (str(v or "").replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace('"', "&quot;"))

    ins = vm_insight()
    stats = fix_stats(30)
    hist = fix_history(10).get("rows") or []
    daily = stats.get("daily") or []
    peak = max([d["total"] for d in daily] or [1]) or 1
    lvl_color = {"ok": "#2dce96", "warn": "#ffb62e", "err": "#ff5d6c"}
    lines_html = "".join(
        '<div class="ln"><i style="background:%s"></i><div><b>%s · %s</b><span>%s</span></div></div>'
        % (lvl_color.get(l.get("level"), "#2dce96"), esc(l.get("title")), esc(l.get("verdict")),
           esc(l.get("detail")))
        for l in (ins.get("lines") or []))
    bars = ""
    for d in daily:
        h = int(100.0 * d["total"] / peak)
        okh = int(100.0 * d["ok"] / peak)
        bars += ('<div class="bar" title="%s 修了 %d 次成 %d 次">'
                 '<i style="height:%d%%"></i><b style="height:%d%%"></b></div>'
                 % (esc(d["date"]), d["total"], d["ok"], max(h, 2 if d["total"] else 0), okh))
    rows = "".join('<tr><td>%s</td><td>%s</td><td>%s/%s</td><td>%s%%</td><td>%s</td></tr>'
                   % (esc(v["vm"]), esc(v["total"]), esc(v["ok"]), esc(v["total"]),
                      esc(v["rate"]), esc(v.get("last")))
                   for v in stats.get("vms") or []) or '<tr><td colspan="5">近 30 天没有修复记录</td></tr>'
    cur_snap = report_summary()
    delta_txt = _report_delta(cur_snap, _report_snap_prev())
    snaps = report_snap_list(5).get("rows") or []
    snap_rows = "".join('<tr><td>%s</td><td>%s</td><td>%s</td><td>%s%%</td><td>%s</td><td>%s</td></tr>'
                        % (esc(s.get("at")), esc(s.get("total")), esc(s.get("ok")),
                           esc(s.get("rate")), esc(s.get("unstable")), esc(s.get("delta")))
                        for s in snaps) or '<tr><td colspan="6">还没有存过报告，点「存到导出目录」就会留一份</td></tr>'
    hist_rows = "".join('<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>'
                        % (esc(r.get("time")), esc(r.get("vm")),
                           "自动" if r.get("trigger") == "auto" else "手动",
                           esc(r.get("message") or r.get("stage")))
                        for r in hist) or '<tr><td colspan="4">还没有修复记录</td></tr>'
    tpl = """<!doctype html><meta charset="utf-8"><title>FNVMac 体检报告</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{margin:0;background:#05070d;color:#e8eefc;font:14px/1.6 -apple-system,"PingFang SC",system-ui,sans-serif;padding:34px 26px 60px}
.wrap{max-width:900px;margin:0 auto}
h1{font-size:22px;margin:0 0 4px}h2{font-size:15px;margin:26px 0 10px;color:#aab6cf}
.sub{color:#7f8ba6;font-size:12px;margin-bottom:20px}
.ln{display:flex;gap:12px;align-items:flex-start;padding:11px 14px;border-radius:13px;
 background:rgba(38,50,72,.72);border:1px solid rgba(255,255,255,.09);margin-bottom:8px}
.ln i{width:9px;height:9px;border-radius:50%;margin-top:7px;flex:0 0 auto}
.ln b{display:block;font-size:13.5px}.ln span{display:block;font-size:12px;color:#93a1b9}
.kpi{display:flex;gap:12px;flex-wrap:wrap}
.kpi div{flex:1 1 160px;background:rgba(38,50,72,.72);border:1px solid rgba(255,255,255,.09);
 border-radius:13px;padding:13px 15px}
.kpi b{display:block;font-size:22px}.kpi span{font-size:11.5px;color:#93a1b9}
.bars{display:flex;align-items:flex-end;justify-content:space-between;gap:4px;height:120px;padding:12px 14px;
 border-radius:13px;background:rgba(38,50,72,.72);border:1px solid rgba(255,255,255,.09)}
.bar{flex:0 0 18px;display:flex;flex-direction:column;justify-content:flex-end;height:100%;position:relative}
.bar::after{content:"";position:absolute;left:0;right:0;bottom:0;height:2px;background:rgba(255,255,255,.08)}
.bar i{display:block;background:linear-gradient(180deg,#5b8cff,#7d5bff);border-radius:5px 5px 0 0;opacity:.85}
.bar b{display:block;background:#2dce96;border-radius:0 0 5px 5px}
table{width:100%;border-collapse:collapse;font-size:12.5px;background:rgba(38,50,72,.72);
 border:1px solid rgba(255,255,255,.09);border-radius:13px;overflow:hidden}
th,td{padding:8px 11px;text-align:left;border-bottom:1px solid rgba(255,255,255,.06)}
th{color:#93a1b9;font-weight:600;font-size:11.5px}
tr:last-child td{border-bottom:0}
</style><div class="wrap">
<h1>FNVMac 体检报告</h1>
<div class="sub">生成于 __TIME__ · 版本 __VER__ · 飞牛 NAS<br>__DELTA__</div>
<h2>一眼看懂</h2>__LINES__
<h2>修复成功率（近 30 天）</h2>
<div class="kpi"><div><b>__TOTAL__</b><span>总修复次数</span></div>
<div><b>__OKC__</b><span>成功次数</span></div>
<div><b>__RATE__</b><span>成功率</span></div></div>
<h2>近 14 天趋势</h2><div class="bars">__BARS__</div>
<h2>每台稳定性</h2><table><tr><th>虚拟机</th><th>次数</th><th>成功</th><th>成功率</th><th>最近一次</th></tr>__ROWS__</table>
<h2>最近修复</h2><table><tr><th>时间</th><th>虚拟机</th><th>来源</th><th>结果</th></tr>__HIST__</table>
<h2>最近几份报告</h2><table><tr><th>时间</th><th>次数</th><th>成功</th><th>成功率</th><th>不稳定</th><th>与上一份比</th></tr>__SNAPS__</table>
</div>"""
    for tok, val in (("__TIME__", time.strftime("%Y-%m-%d %H:%M:%S")),
                     ("__VER__", VERSION),
                     ("__LINES__", lines_html),
                     ("__TOTAL__", str(stats.get("total") if stats.get("total") is not None else 0)),
                     ("__OKC__", str(stats.get("ok_count") or 0)),
                     ("__RATE__", (str(stats.get("rate")) + "%") if stats.get("rate") is not None else "—"),
                     ("__BARS__", bars),
                     ("__ROWS__", rows),
                     ("__HIST__", hist_rows),
                     ("__DELTA__", delta_txt),
                     ("__SNAPS__", snap_rows)):
        tpl = tpl.replace(tok, val)
    return tpl


def report_save():
    """把当前报告写进导出目录，跟域导出包放一起，方便一次性拷走。"""
    d = export_dir()
    if not d:
        return {"ok": False, "error": "没有可用的导出目录"}
    try:
        os.makedirs(d, exist_ok=True)
        name = "fnvm-report-%s.html" % time.strftime("%Y%m%d-%H%M%S")
        full = os.path.join(d, name)
        with open(full, "w", encoding="utf-8") as f:
            f.write(build_report_html())
        _report_snap_push(report_summary())
        return {"ok": True, "file": name, "path": full,
                "size": os.path.getsize(full), "dir": d}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}


def fix_stats(days=30):
    """按机器汇总修复成功率：这台到底稳不稳，看数字比看回忆准。"""
    since = time.time() - days * 86400
    path = _diag_path(FIX_HIST_NAME)
    per = {}
    total = ok_n = 0
    if path and os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    if int(rec.get("ts") or 0) < since:
                        continue
                    name = str(rec.get("vm") or "")
                    if not name:
                        continue
                    ent = per.setdefault(name, {"vm": name, "total": 0, "ok": 0,
                                                "auto": 0, "last": ""})
                    ent["total"] += 1
                    total += 1
                    good = bool(rec.get("ok")) and not rec.get("needs")
                    if good:
                        ent["ok"] += 1
                        ok_n += 1
                    if rec.get("trigger") == "auto":
                        ent["auto"] += 1
                    ent["last"] = rec.get("time") or ent["last"]
        except Exception:
            pass
    rows = []
    for ent in per.values():
        ent["rate"] = round(100.0 * ent["ok"] / ent["total"], 0) if ent["total"] else 0
        rows.append(ent)
    rows.sort(key=lambda r: (r["rate"], -r["total"]))
    return {"ok": True, "days": days, "total": total, "ok_count": ok_n,
            "rate": round(100.0 * ok_n / total, 0) if total else None,
            "vms": rows, "daily": _fix_daily(14)}


SELF_COOL_NAME = "selfheal-cooldown.json"


def _cool_load():
    path = _diag_path(SELF_COOL_NAME)
    data = {}
    if path and os.path.isfile(path):
        try:
            data = json.load(open(path, encoding="utf-8"))
        except Exception:
            data = {}
    return data if isinstance(data, dict) else {}


def _cool_save(data):
    path = _diag_path(SELF_COOL_NAME)
    if not path:
        return
    try:
        now = time.time()
        data = {k: v for k, v in data.items() if int(v or 0) > now}
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception:
        pass


SELF_NOTIFY_STATE = "selfheal-notify.json"


def _notify_dedupe_ok(key, minutes):
    """同一台同一句话在 N 分钟内只推一次，免得钉钉刷屏。"""
    if minutes <= 0:
        return True
    path = _diag_path(SELF_NOTIFY_STATE)
    data = {}
    if path and os.path.isfile(path):
        try:
            data = json.load(open(path, encoding="utf-8"))
        except Exception:
            data = {}
    if not isinstance(data, dict):
        data = {}
    now = time.time()
    last = float(data.get(key) or 0)
    data = {k: v for k, v in data.items() if now - float(v or 0) < 24 * 3600}
    if now - last < minutes * 60:
        return False
    data[key] = now
    if path:
        try:
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False)
            os.replace(tmp, path)
        except Exception:
            pass
    return True


def selfheal_once(reason="auto"):
    """跑一轮自愈：只看运行中的机器，停在登录界面/引导菜单才动手，其余不碰。"""
    cfg = self_cfg_load()
    lv = list_vms(show_all=False)
    if not lv.get("ok"):
        return {"ok": False, "error": lv.get("error") or "读不到虚拟机列表", "items": []}
    running = [v["name"] for v in (lv.get("vms") or [])
               if "run" in (v.get("state") or "").lower()]
    want = cfg.get("vms") or []
    if want:
        running = [n for n in running if n in want]
    limit = int(cfg.get("max_per_round") or 2)
    cool = _cool_load()
    now_ts = time.time()
    cool_min = int(cfg.get("cooldown_min") or 0)
    pol = policy_load()
    items = []
    for name in running[:limit]:
        cool_min = int(cfg.get("cooldown_min") or 0)   # 每台自己算，别被上一台的计划表带跑
        one = pol.get(name) or {}
        if one and one.get("on") is False:
            items.append({"vm": name, "stage": "policy", "action": "skip", "ok": True,
                          "message": "计划表里把这台的自愈关掉了"})
            continue
        if one.get("quiet_from") and one.get("quiet_to") and _plan_quiet(one["quiet_from"], one["quiet_to"]):
            items.append({"vm": name, "stage": "quiet", "action": "quiet", "ok": True,
                          "message": "夜间免打扰（%s–%s），只记账不动手"
                                     % (one["quiet_from"], one["quiet_to"])})
            continue
        if one.get("cool") is not None:
            cool_min = int(one.get("cool") or 0)
        if int(cool.get(name) or 0) > now_ts:
            items.append({"vm": name, "stage": "cooldown", "action": "skip", "ok": True,
                          "message": "刚修过没成，冷却到 " +
                                     time.strftime("%H:%M", time.localtime(cool[name]))})
            continue
        sess = _probe_session(name, 20)
        stage = (sess or {}).get("stage") or "unknown"
        if stage in ("loginwindow", "bootmenu"):
            res = vm_fix(name)
            fix_hist_note(name, res, "auto")
            entry = {"vm": name, "stage": stage, "action": "fix",
                     "ok": bool(res.get("ok")), "message": res.get("message") or res.get("error") or ""}
            if res.get("needs") == "recboot":
                rb = recboot_start(name)
                entry["action"] = "recboot"
                entry["ok"] = bool(rb.get("ok"))
                entry["message"] = "自动接管恢复：" + (rb.get("error") or "已提交")
                entry["task"] = rb.get("task") or ""
            if not entry["ok"] and cool_min > 0:
                cool[name] = now_ts + cool_min * 60
                entry["message"] += "（%d 分钟内不再自动动它）" % cool_min
            items.append(entry)
        else:
            items.append({"vm": name, "stage": stage, "action": "none", "ok": True,
                          "message": _STAGE_TEXT.get(stage, stage)})
    _cool_save(cool)
    report = {"ok": True, "reason": reason, "at": time.strftime("%Y-%m-%d %H:%M:%S"),
              "checked": len(running[:limit]), "items": items}
    moved = [x for x in items if x.get("action") in ("fix", "recboot")]
    if moved and cfg.get("notify", True):
        try:
            fresh = [x for x in moved
                     if _notify_dedupe_ok("%s|%s" % (x["vm"], (x.get("message") or "")[:24]),
                                          int(cfg.get("notify_dedupe_min") or 0))]
            if fresh:
                head = "FNVMac 自愈：" + ("动了 %d 台" % len(fresh))
                body = "\n".join("%s — %s %s" % (x["vm"], x.get("action"), x.get("message") or "")
                                  for x in fresh)
                notify_send(body, title=head, level="warn", vm_name=fresh[0]["vm"])
        except Exception:
            pass
    with _SELF_LOCK:
        _SELF_STATE["rounds"] += 1
        _SELF_STATE["last"] = report
        _SELF_STATE["last_at"] = report["at"]
        _SELF_NEXT["at"] = time.time() + int(cfg.get("interval_min") or 15) * 60
    return report


def selfheal_status():
    cfg = self_cfg_load()
    with _SELF_LOCK:
        st = dict(_SELF_STATE)
        nxt = _SELF_NEXT["at"]
    cool = _cool_load()
    now = time.time()
    cool_map = {}
    for k, v in cool.items():
        try:
            if int(v or 0) > now:
                cool_map[k] = time.strftime("%H:%M", time.localtime(int(v)))
        except Exception:
            continue
    # 0.9.3：把计划表、可计划的机器和磁盘守夜状态一起给前端，省一次请求
    try:
        lv = list_vms(show_all=False)
        cand = [{"name": v.get("name"), "state": v.get("state")}
                for v in (lv.get("vms") or [])]
    except Exception:
        cand = []
    with _DISK_LOCK:
        dstate = dict(_DISK_STATE)
    return {"ok": True, "cfg": cfg, "state": st, "cooldown": cool_map,
            "policy": policy_load(), "vms": cand, "disk": dstate,
            "next_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(nxt)) if nxt else "",
            "stats": fix_stats(30)}


def selfheal_loop():
    while True:
        try:
            time.sleep(20)
            cfg = self_cfg_load()
            # 0.9.5：日报独立于自愈开关，到点就攒一份推出去
            if cfg.get("daily_report"):
                now = time.localtime()
                hm = "%02d:%02d" % (now.tm_hour, now.tm_min)
                if hm == (cfg.get("daily_at") or "21:00"):
                    daily_report_once()
            if not cfg.get("enabled"):
                with _SELF_LOCK:
                    _SELF_NEXT["at"] = 0.0
                continue
            with _SELF_LOCK:
                due = _SELF_NEXT["at"] or 0
                busy = _SELF_STATE["running"]
            if busy or time.time() < due:
                continue
            with _SELF_LOCK:
                _SELF_STATE["running"] = True
            try:
                selfheal_once("auto")
            finally:
                with _SELF_LOCK:
                    _SELF_STATE["running"] = False
        except Exception:
            time.sleep(30)


def selfheal_start():
    threading.Thread(target=selfheal_loop, name="fnvm-selfheal", daemon=True).start()
    return True


# ---------- 0.9.3：自愈计划表 / 磁盘守夜 / 报告对比历史 / 装机前体检 ----------
SELF_POLICY_NAME = "selfheal-policy.json"
_DISK_STATE = {"at": "", "free_gib": None, "action": "", "message": "", "clean_at": 0.0}
_DISK_LOCK = threading.Lock()


def _hm_ok(v):
    return bool(re.match(r"^([01]\d|2[0-3]):[0-5]\d$", str(v or "").strip()))


def _minutes_hm(v):
    try:
        h, m = str(v).strip().split(":")
        return int(h) * 60 + int(m)
    except Exception:
        return None


def _plan_quiet(qf, qt, now=None):
    """夜间免打扰：支持跨零点（22:00–08:00 也算）。"""
    a, b = _minutes_hm(qf), _minutes_hm(qt)
    if a is None or b is None or a == b:
        return False
    t = now if now is not None else time.localtime()
    cur = t.tm_hour * 60 + t.tm_min
    if a < b:
        return a <= cur < b
    return cur >= a or cur < b


def policy_load():
    """每台机器自己的自愈计划：开不开、冷却几分钟、几点到几点别动手。"""
    path = _diag_path(SELF_POLICY_NAME)
    data = {}
    if path and os.path.isfile(path):
        try:
            data = json.load(open(path, encoding="utf-8"))
        except Exception:
            data = {}
    out = {}
    if isinstance(data, dict):
        for k, v in data.items():
            k = str(k or "")
            if not SAFE_NAME.match(k) or not isinstance(v, dict):
                continue
            cool = v.get("cool")
            out[k] = {"on": bool(v.get("on", True)),
                      "cool": (None if cool in (None, "") else
                               int(_diag_num(cool, 0, 180, 30))),
                      "quiet_from": str(v.get("quiet_from") or "") if _hm_ok(v.get("quiet_from")) else "",
                      "quiet_to": str(v.get("quiet_to") or "") if _hm_ok(v.get("quiet_to")) else ""}
    return out


def policy_set(payload):
    """改一台的计划；quiet 传空即关闭免打扰，clear=1 恢复默认。"""
    vm = str(payload.get("vm") or "").strip()
    if not SAFE_NAME.match(vm):
        return {"ok": False, "error": "非法虚拟机名称"}
    data = policy_load()
    if payload.get("clear"):
        data.pop(vm, None)
    else:
        ent = data.get(vm) or {"on": True, "cool": None, "quiet_from": "", "quiet_to": ""}
        if "on" in payload:
            ent["on"] = bool(payload.get("on"))
        if "cool" in payload:
            raw = payload.get("cool")
            ent["cool"] = None if raw in (None, "") else int(_diag_num(raw, 0, 180, 30))
        qf = str(payload.get("quiet_from") or "").strip()
        qt = str(payload.get("quiet_to") or "").strip()
        if qf or qt:
            if not (_hm_ok(qf) and _hm_ok(qt)):
                return {"ok": False, "error": "免打扰时间要写成 HH:MM"}
            ent["quiet_from"], ent["quiet_to"] = qf, qt
        else:
            ent["quiet_from"], ent["quiet_to"] = "", ""
        data[vm] = ent
    path = _diag_path(SELF_POLICY_NAME)
    if path:
        try:
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False)
            os.replace(tmp, path)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": "写入计划表失败: %s" % exc}
    return {"ok": True, "policy": policy_load()}


def disk_guard_once(force=False):
    """磁盘守夜：低于阈值自动清残留；清完还低就推一条告警，别等爆盘。"""
    cfg = self_cfg_load()
    du = _free_disk()
    if not du:
        return {"ok": False, "error": "读不到磁盘余量"}
    gib = du["free"] / float(1024 ** 3)
    thr = float(cfg.get("disk_min_gb") or 10)
    every = int(cfg.get("disk_clean_every_min") or 120)
    now = time.time()
    with _DISK_LOCK:
        last_clean = float(_DISK_STATE.get("clean_at") or 0)
    if gib >= thr:
        res = {"ok": True, "action": "none", "free_gib": round(gib, 1), "threshold": thr,
               "message": "%s 还剩 %.1f GiB，够用" % (du["base"], gib)}
    elif not force and last_clean and now - last_clean < every * 60:
        res = {"ok": True, "action": "wait", "free_gib": round(gib, 1), "threshold": thr,
               "message": "只剩 %.1f GiB，%.0f 分钟前刚清过，等下次再清"
                          % (gib, (now - last_clean) / 60.0)}
    else:
        cl = cleanup_apply()
        freed = int(cl.get("freed") or 0)
        du2 = _free_disk()
        gib2 = (du2["free"] / float(1024 ** 3)) if du2 else gib
        res = {"ok": True, "action": "clean", "free_gib": round(gib2, 1),
               "before_gib": round(gib, 1), "threshold": thr, "freed": freed,
               "count": cl.get("count") or 0,
               "message": "低于 %.0f GiB，清掉 %d 个残留文件腾出 %s，现在 %.1f GiB"
                          % (thr, cl.get("count") or 0, cl.get("freed_text") or "0 B", gib2)}
        with _DISK_LOCK:
            _DISK_STATE["clean_at"] = now
        err = float((diag_cfg_load() or {}).get("fs_err_gib") or 2)
        if gib2 < err:
            res["level"] = "err"
            res["message"] += "；仍低于 %.0f GiB，建议删旧快照或换存储卷" % err
        if cfg.get("notify", True):
            try:
                key = "disk|%s" % res["message"][:24]
                if _notify_dedupe_ok(key, int(cfg.get("notify_dedupe_min") or 0)):
                    notify_send(res["message"], title="FNVMac 磁盘守夜",
                                level="warn" if res.get("level") != "err" else "error")
            except Exception:
                pass
    with _DISK_LOCK:
        _DISK_STATE.update({"at": time.strftime("%Y-%m-%d %H:%M:%S"),
                            "free_gib": res.get("free_gib"),
                            "action": res.get("action"), "message": res.get("message")})
    return res


def disk_guard_loop():
    while True:
        try:
            time.sleep(60)
            cfg = self_cfg_load()
            if not cfg.get("disk_guard"):
                continue
            du = _free_disk()
            if not du:
                continue
            if du["free"] / float(1024 ** 3) < float(cfg.get("disk_min_gb") or 10):
                disk_guard_once(False)
        except Exception:
            time.sleep(60)


def disk_guard_start():
    threading.Thread(target=disk_guard_loop, name="fnvm-disk-guard", daemon=True).start()
    return True


def report_snap_list(limit=5):
    """最近几份报告摘要，每份都带上「与上一份比」的一句话。"""
    path = _diag_path(REPORT_SNAP)
    data = []
    if path and os.path.isfile(path):
        try:
            old = json.load(open(path, encoding="utf-8"))
            if isinstance(old, list):
                data = [x for x in old if isinstance(x, dict)]
        except Exception:
            data = []
    rows = []
    for i, cur in enumerate(data):
        prev = data[i - 1] if i else None
        row = dict(cur)
        row["delta"] = _report_delta(cur, prev)
        rows.append(row)
    return {"ok": True, "rows": list(reversed(rows))[:limit], "count": len(rows)}


def fix_history_csv():
    """把修复记录导成 CSV，给运维看或做月度汇报。"""
    def cell(v):
        return '"' + str(v if v is not None else "").replace('"', '""') + '"'

    out = ["时间,虚拟机,来源,结果,客机阶段,说明"]
    path = _diag_path(FIX_HIST_NAME)
    if path and os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    good = "成功" if (bool(rec.get("ok")) and not rec.get("needs")) else "未成"
                    out.append(",".join([cell(rec.get("time")), cell(rec.get("vm")),
                                         cell("自动" if rec.get("trigger") == "auto" else "手动"),
                                         cell(good), cell(rec.get("stage")),
                                         cell(rec.get("message"))]))
        except Exception:
            pass
    return "\ufeff" + "\n".join(out) + "\n"


# ---------- 0.9.4：总览大屏 / 计划模板 / 域状态快照（可回滚） ----------
SNAP_NAME = "domain-snapshots.json"
SNAP_PER_VM = 8


def policy_bulk(payload):
    """把一套规矩一次套到一批机器（all=1 就是全部可计划的机器）。"""
    data = policy_load()
    if payload.get("all"):
        try:
            lv = list_vms(show_all=False)
            targets = [v.get("name") for v in (lv.get("vms") or []) if v.get("name")]
        except Exception:
            targets = []
    else:
        raw = payload.get("vms")
        if isinstance(raw, str):
            raw = [x.strip() for x in raw.replace("，", ",").split(",")]
        targets = [str(x).strip() for x in (raw or []) if SAFE_NAME.match(str(x).strip())]
    if not targets:
        return {"ok": False, "error": "没有可套用的机器"}
    on = bool(payload.get("on", True))
    cool = payload.get("cool")
    cool = None if cool in (None, "") else int(_diag_num(cool, 0, 180, 30))
    qf = str(payload.get("quiet_from") or "").strip()
    qt = str(payload.get("quiet_to") or "").strip()
    if (qf or qt) and not (_hm_ok(qf) and _hm_ok(qt)):
        return {"ok": False, "error": "免打扰时间要写成 HH:MM"}
    for name in targets:
        data[name] = {"on": on, "cool": cool,
                      "quiet_from": qf if qf and qt else "",
                      "quiet_to": qt if qf and qt else ""}
    path = _diag_path(SELF_POLICY_NAME)
    if path:
        try:
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False)
            os.replace(tmp, path)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": "写入计划表失败: %s" % exc}
    return {"ok": True, "count": len(targets), "vms": targets, "policy": policy_load()}


def _snap_load():
    path = _diag_path(SNAP_NAME)
    data = {}
    if path and os.path.isfile(path):
        try:
            data = json.load(open(path, encoding="utf-8"))
        except Exception:
            data = {}
    return data if isinstance(data, dict) else {}


def _snap_save(data):
    path = _diag_path(SNAP_NAME)
    if not path:
        return
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception:
        pass


def snap_domain(name, trigger="manual"):
    """给域拍一张配置快照：状态 + XML。只落配置，不复制磁盘。"""
    if not SAFE_NAME.match(name or ""):
        return None
    rc, out, err = virsh(["dumpxml", name], timeout=25)
    if rc != 0 or not (out or "").strip():
        return None
    rc2, st, _ = virsh(["domstate", name], timeout=15)
    data = _snap_load()
    rows = data.get(name) or []
    rows.append({"at": time.strftime("%Y-%m-%d %H:%M:%S"), "trigger": trigger,
                 "state": (st or "").strip(), "xml_b64": base64.b64encode(
                     out.encode("utf-8")).decode("ascii")})
    data[name] = rows[-SNAP_PER_VM:]
    _snap_save(data)
    return {"ok": True, "at": data[name][-1]["at"], "state": data[name][-1]["state"]}


def snap_list(name="", limit=12):
    data = _snap_load()
    rows = []
    for vm, items in data.items():
        if name and vm != name:
            continue
        for i, it in enumerate(items):
            rows.append({"vm": vm, "index": i, "at": it.get("at"),
                         "trigger": it.get("trigger"), "state": it.get("state")})
    rows.sort(key=lambda r: (r.get("at") or ""), reverse=True)
    return {"ok": True, "rows": rows[:limit], "count": len(rows)}


# ---------- 0.9.5：快照差异对比 / 自愈日报 / 大屏告警流 ----------
import xml.etree.ElementTree as _ET


def _xml_fields(xml):
    """从域 XML 里抽出要对比的配置项，解析失败就给空，不阻断主流程。"""
    fields = {"memory": None, "vcpu": None, "vnc": None,
              "disks": [], "nics": [], "hostdevs": []}
    try:
        root = _ET.fromstring(xml)
        mem = root.find("memory")
        if mem is not None:
            fields["memory"] = (mem.text or "").strip()
        vcpu = root.find("vcpu")
        if vcpu is not None:
            fields["vcpu"] = (vcpu.text or "").strip()
        for d in root.iter("disk"):
            src = d.find("source")
            if src is not None:
                fields["disks"].append(src.get("file") or src.get("dev") or "")
        for it in root.iter("interface"):
            mac = it.find("mac")
            br = it.find("source")
            fields["nics"].append((mac.get("address") if mac is not None else "") + "@"
                                  + (br.get("bridge") if br is not None else
                                     (br.get("network") if br is not None else "")))
        for h in root.iter("hostdev"):
            src = h.find("source")
            if src is None:
                continue
            pf = src.find("address")
            if pf is not None:
                fields["hostdevs"].append("%s:%s:%s" % (pf.get("domain") or "", pf.get("bus") or "",
                                                        pf.get("slot") or ""))
            else:
                ud = src.find("usb")
                if ud is not None:
                    fields["hostdevs"].append("%s:%s" % (ud.get("vendor") or "", ud.get("product") or ""))
        g = root.find("devices/graphics")
        if g is not None:
            fields["vnc"] = g.get("port")
    except Exception:
        fields["_parse_error"] = True
    return fields


def snap_diff(vm, a, b):
    """对比两份快照的配置差别：内存 / 核数 / 磁盘 / 网卡 / 直通 / VNC。"""
    data = _snap_load()
    rows = data.get(vm) or []

    def ent(i):
        try:
            return rows[int(i)]
        except Exception:
            return None
    ea, eb = ent(a), ent(b)
    if not ea or not eb:
        return {"ok": False, "error": "快照不存在"}
    try:
        fa = _xml_fields(base64.b64decode(ea.get("xml_b64") or "").decode("utf-8"))
        fb = _xml_fields(base64.b64decode(eb.get("xml_b64") or "").decode("utf-8"))
    except Exception:
        return {"ok": False, "error": "快照内容损坏"}
    changes = []
    # 行内方向：b（上一份/较早）→ a（当前/较新），与前端头部 at_b → at_a 一致
    for k, label in (("memory", "内存"), ("vcpu", "CPU 核数"), ("vnc", "VNC 端口")):
        if fa.get(k) != fb.get(k):
            changes.append({"field": label, "old": fb.get(k) or "—", "new": fa.get(k) or "—"})
    for k, label in (("disks", "磁盘"), ("nics", "网卡"), ("hostdevs", "直通设备")):
        if sorted(fa.get(k) or []) != sorted(fb.get(k) or []):
            changes.append({"field": label,
                            "old": "、".join(x for x in (fb.get(k) or []) if x) or "—",
                            "new": "、".join(x for x in (fa.get(k) or []) if x) or "—"})
    return {"ok": True, "vm": vm, "at_a": ea.get("at"), "at_b": eb.get("at"),
            "changes": changes}


DAILY_STATE_NAME = "daily-report.json"


def _daily_state_load():
    path = _diag_path(DAILY_STATE_NAME)
    if path and os.path.isfile(path):
        try:
            return json.load(open(path, encoding="utf-8"))
        except Exception:
            pass
    return {"date": "", "sent": False}


def _daily_state_save(state):
    path = _diag_path(DAILY_STATE_NAME)
    if not path:
        return
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception:
        pass


def daily_report_once(force=False):
    """自愈日报：今天谁被动过、修好没有、盘还剩多少，攒成一条推出去。"""
    cfg = self_cfg_load()
    today = datetime.date.today().isoformat()
    if not force:
        if not cfg.get("daily_report"):
            return {"ok": True, "skipped": "日报未开启"}
        if _daily_state_load().get("date") == today:
            return {"ok": True, "skipped": "今天已经发过日报"}
    stats = fix_stats(1)
    unstable = [v["vm"] for v in (stats.get("vms") or [])
                if int(v.get("total") or 0) >= 2 and float(v.get("rate") or 0) < 100]
    lines = ["今日修复 %d 次，成功 %d 次（成功率 %s%%）"
             % (stats.get("total") or 0, stats.get("ok_count") or 0,
                stats.get("rate") if stats.get("rate") is not None else "—")]
    if unstable:
        lines.append("不太稳的机器：" + "、".join(unstable))
    du = _free_disk()
    if du:
        lines.append("磁盘还剩 %.1f GiB（%s）" % (du["free"] / float(1024 ** 3), du["base"]))
    with _SELF_LOCK:
        lines.append("自愈已跑 %d 轮" % (_SELF_STATE.get("rounds") or 0))
    body = "\n".join(lines)
    try:
        notify_send(body, title="FNVMac 日报", level="info")
    except Exception:
        pass
    _daily_state_save({"date": today, "sent": True, "at": time.strftime("%Y-%m-%d %H:%M:%S")})
    return {"ok": True, "text": body}


def _recent_alerts(limit=5):
    """大屏底部滚动用：最近几条推送记录。"""
    out = []
    try:
        st = _notify_state_load()
        for e in (st.get("log") or [])[:limit]:
            out.append({"level": e.get("level") or "info", "vm": e.get("vm") or "",
                        "text": str(e.get("text") or "").splitlines()[0][:80],
                        "at": time.strftime("%m-%d %H:%M", time.localtime(int(e.get("t") or 0)))})
    except Exception:
        pass
    return out


def snap_rollback(name, index):
    """退回某一份快照的域配置。运行中一律拒绝——定义能改，正在跑的东西改不了。"""
    if not SAFE_NAME.match(name or ""):
        return {"ok": False, "error": "非法虚拟机名称"}
    data = _snap_load()
    rows = data.get(name) or []
    try:
        ent = rows[int(index)]
    except Exception:
        return {"ok": False, "error": "没有这份快照"}
    rc, st, _ = virsh(["domstate", name], timeout=15)
    if rc != 0:
        return {"ok": False, "error": (st or "域不存在").strip()}
    cur = (st or "").strip().lower()
    if cur and cur not in ("shut off", "关闭", "关闭状态", "crashed"):
        return {"ok": False, "need_shutdown": True,
                "error": "域正在运行（%s），先关机再退回配置，避免把正在跑的机器改坏" % (st or "").strip()}
    try:
        xml = base64.b64decode(ent.get("xml_b64") or "").decode("utf-8")
    except Exception:
        return {"ok": False, "error": "快照内容损坏"}
    if "<domain" not in xml:
        return {"ok": False, "error": "快照里没有可用的域定义"}
    tmp = os.path.join(PKG_VAR, "R_snap-%s.xml" % uuid.uuid4().hex[:8])
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(xml)
        rc, out, err = virsh(["define", tmp], timeout=40)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    if rc != 0:
        return {"ok": False, "error": (err or out or "define 失败").strip()}
    return {"ok": True, "vm": name, "at": ent.get("at"),
            "message": "已退回 %s 的配置（%s，当时状态 %s）"
                       % (name, ent.get("at"), ent.get("state") or "?")}


def wall_data():
    """总览大屏的数据：一眼看全，不用点任何东西。"""
    lv = list_vms(show_all=False)
    vms = lv.get("vms") or []
    running = [v for v in vms if "run" in (v.get("state") or "").lower()]
    paused = [v for v in vms if "暂停" in (v.get("state") or "") or "paused" in (v.get("state") or "").lower()]
    off = [v for v in vms if v not in running and v not in paused]
    today = datetime.date.today().isoformat()
    today_n = 0
    try:
        path = _diag_path(FIX_HIST_NAME)
        if path and os.path.isfile(path):
            with open(path, encoding="utf-8") as f:
                for line in f:
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    if str(rec.get("time") or "")[:10] == today:
                        today_n += 1
    except Exception:
        pass
    cfg = self_cfg_load()
    with _SELF_LOCK:
        state = dict(_SELF_STATE)
        nxt = _SELF_NEXT["at"]
    du = _free_disk()
    last_msg = ""
    try:
        st = _notify_state_load()
        if st.get("log"):
            e = st["log"][0]
            last_msg = "%s %s" % (time.strftime("%m-%d %H:%M", time.localtime(int(e.get("t") or 0))),
                                  (str(e.get("text") or "").splitlines() or [""])[0][:70])
    except Exception:
        pass
    cool = _cool_load()
    now = time.time()
    return {"ok": True, "at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "counts": {"total": len(vms), "running": len(running),
                       "paused": len(paused), "off": len(off)},
            "vms": [{"name": v.get("name"), "state": v.get("state"),
                     "cool": time.strftime("%H:%M", time.localtime(int(cool.get(v["name"]) or 0)))
                     if int(cool.get(v.get("name")) or 0) > now else ""} for v in vms],
            "selfheal": {"enabled": bool(cfg.get("enabled")), "rounds": state.get("rounds") or 0,
                         "last_at": state.get("last_at") or "",
                         "next_at": time.strftime("%H:%M", time.localtime(nxt)) if nxt else ""},
            "disk": {"free_gib": round(du["free"] / float(1024 ** 3), 1) if du else None,
                     "base": du.get("base") if du else "",
                     "pct": du.get("pct") if du else None},
            "today_fix": today_n, "last_notify": last_msg,
            "alerts": _recent_alerts(5), "daily": _fix_daily(14)}


def preflight():
    """装机前只读体检：别等装完了才发现缺 libvirtd 或 /dev/kvm。"""
    checks = []

    def add(key, title, level, verdict, detail, hint="", action=None, cmd=""):
        item = {"key": key, "title": title, "level": level,
                "verdict": verdict, "detail": detail, "hint": hint}
        if action:
            item["action"] = action
        if cmd:
            item["cmd"] = cmd
        checks.append(item)

    ok, ver = (False, "")
    try:
        ok, ver = check_virsh()
    except Exception as exc:  # noqa: BLE001
        ver = str(exc)
    if ok:
        add("libvirt", "libvirt", "ok", "在线", ver or "virsh 可用")
    else:
        add("libvirt", "libvirt", "err", "连不上 libvirtd",
            ver or "virsh 报错",
            "先在宿主机启动 libvirtd（如 systemctl start libvirtd），或在飞牛里启用虚拟机服务，再回来刷新",
            cmd="systemctl start libvirtd")

    try:
        rc, out, err = virsh(["version"], timeout=12)
        line = (out or err or "").strip().splitlines()[:1]
        if rc == 0:
            add("virsh", "virsh 版本", "ok", line[0] if line else "可用", "宿主机侧命令通道正常")
        else:
            add("virsh", "virsh 版本", "warn", "命令有报错", (err or out or "").strip()[:120])
    except Exception as exc:  # noqa: BLE001
        add("virsh", "virsh 版本", "err", "跑不起来", str(exc)[:120])

    qimg = shutil.which("qemu-img")
    add("qemu-img", "磁盘工具", "ok" if qimg else "warn",
        qimg or "没找到 qemu-img",
        "创建/转换 qcow2 要用它" if qimg else "缺少 qemu-img，创建磁盘与导入会失败",
        "" if qimg else "安装 qemu-utils 后重试")

    kvm = os.path.exists("/dev/kvm")
    add("kvm", "硬件加速", "ok" if kvm else "warn",
        "/dev/kvm 存在" if kvm else "没有 /dev/kvm",
        "客机会跑在硬件虚拟化上" if kvm else "会退回软件模拟，macOS 客户机会极慢甚至起不来",
        "" if kvm else "在 BIOS 打开 VT-x/AMD-V，或把 /dev/kvm 透进容器")

    brs = _bridge_names()
    if brs:
        add("bridge", "网桥", "ok", "已检测到网桥",
            "可用网桥：" + "、".join(brs), "留空时将自动选用首个网桥")
    else:
        add("bridge", "网桥", "warn", "未检测到网桥",
            "新建虚拟机需要指定网桥；没有网桥时客机接入不了局域网",
            "在宿主机创建网桥（如 br0）后，填到虚拟机网络设置的网桥框",
            action={"label": "去新建卡选网桥", "page": "create", "card": "cardCreate", "focus": "f_bridge"})

    writable = []
    for p in (PKG_VAR, export_dir()):
        if not p:
            continue
        try:
            os.makedirs(p, exist_ok=True)
            probe = os.path.join(p, ".fnvm-write-test")
            with open(probe, "w") as fh:
                fh.write("ok")
            os.unlink(probe)
            writable.append(p)
        except Exception:
            pass
    add("storage", "存储目录", "ok" if PKG_VAR and PKG_VAR in writable else "err",
        "可写：%s" % (PKG_VAR or "未配置") if PKG_VAR in writable else "应用数据目录不可写",
        "数据、导出包、报告都写在这里",
        "" if PKG_VAR in writable else "检查 /vol1/@appdata/fnvm 权限")

    du = _free_disk()
    if du:
        gib = du["free"] / float(1024 ** 3)
        if gib >= 40:
            level, detail = "ok", "够一台 macOS 起步并留有余量"
        elif gib >= 10:
            level, detail = "warn", "只够少量镜像/配置；装一台 macOS 建议预留 60 GiB 以上"
        else:
            level, detail = "err", "空间不足，先清残留或换存储卷"
        add("disk", "剩余空间", level,
            "%s 剩 %.1f GiB" % (du["base"], gib), detail,
            action=({"label": "去备份包清理", "page": "backup", "card": "expList"} if level != "ok" else None))
    else:
        add("disk", "剩余空间", "warn", "读不到", "存储卷可能没挂上")

    mem_kib = _host_mem_kib()
    if mem_kib is not None:
        mem_gib = mem_kib / 1024.0 / 1024.0
        if mem_gib >= 8:
            mlevel, mdetail = "ok", "可承载一台 macOS 客机"
        elif mem_gib >= 4:
            mlevel, mdetail = "warn", "内存偏紧；一台 macOS 客机建议分配 8 GiB，多开需更多"
        else:
            mlevel, mdetail = "err", "内存不足以跑 macOS 客机"
        add("memory", "宿主机内存", mlevel,
            "共 %.1f GiB" % mem_gib, mdetail)
    else:
        add("memory", "宿主机内存", "warn", "读不到", "无法核对可用内存")

    novnc = os.path.isdir(os.path.join(SERVER_DIR, "..", "ui", "novnc"))
    add("novnc", "网页控制台", "ok" if novnc else "warn",
        "noVNC 资源就位" if novnc else "没找到 noVNC 资源",
        "「控制台」按钮走的就是它" if novnc else "控制台打不开，但域本身不受影响")

    try:
        nch = len([c for c in (notify_cfg_load().get("channels") or [])
                   if isinstance(c, dict) and c.get("enabled", True)])
    except Exception:
        nch = 0
    add("notify", "告警通道", "ok" if nch else "warn",
        "已配 %d 个渠道" % nch if nch else "还没配通知渠道",
        "自愈与磁盘守夜的结果靠它推给你" if nch else "自愈动了谁、盘快满了都会收不到消息",
        "" if nch else "去「告警推送」加一个 Webhook / 企微 / 钉钉",
        action=(None if nch else {"label": "去告警推送", "page": "settings", "card": "cardNotify"}))

    # 0.12.31：macOS 专属能力项，只消费能力自检缓存，不在体检里阻塞跑脚本
    cap, _cap_age = _load_cap_cache()
    if not cap:
        add("macos", "macOS 能力自检", "warn", "尚未运行",
            "还没跑过 isa-applesmc / OVMF / 网卡 / CPU 兼容性检测",
            "在「macOS 支持自检」卡点「运行检测」，完成后回到这里看结论",
            action={"label": "去自检卡", "page": "settings", "card": "cardCap", "runCap": True})
    else:
        cap_text = str(cap.get("text") or "")

        def _cap_bool(key, yes_marker):
            v = cap.get(key)
            if isinstance(v, bool):
                return v
            return (yes_marker in cap_text) if yes_marker else None

        am = _cap_bool("applesmc_ok", "[✓] isa-applesmc")
        if am is True:
            add("applesmc", "isa-applesmc 设备", "ok", "可用",
                "macOS 引导关键设备，候选 QEMU 已支持")
        elif am is False:
            add("applesmc", "isa-applesmc 设备", "err", "缺少",
                "所有候选 QEMU 都没有 isa-applesmc",
                "这是绕不开的环节：需用带 applesmc 的源码重编译 QEMU")
        else:
            add("applesmc", "isa-applesmc 设备", "warn", "读不到结论",
                "自检缓存未给出明确判定", "重新跑一次能力自检")

        ov = _cap_bool("ovmf_ok", "[✓] 找到 OVMF")
        if ov is True:
            add("ovmf", "OVMF 引导固件", "ok", "已找到",
                "系统内存在 OVMF_CODE*.fd，可供 OpenCore / UEFI 引导")
        elif ov is False:
            add("ovmf", "OVMF 引导固件", "warn", "未找到",
                "没探测到 OVMF_CODE*.fd",
                "安装 EDK2/OVMF 固件包（如 edk2-ovmf / OVMF），或沿用已有的 vol-boot.efi")
        else:
            add("ovmf", "OVMF 引导固件", "warn", "读不到",
                "自检缓存未给出明确判定", "重新跑一次能力自检")

        e1 = _cap_bool("e1000_ok", "[✓] e1000-82545em")
        add("e1000", "e1000 网卡", "ok" if e1 is True else "warn",
            "e1000-82545em 可用" if e1 is True else "未探测到 e1000-82545em",
            "" if e1 is True else "缺该网卡时 macOS 网络可能不通：装带 e1000-82545em 的 QEMU，或换兼容网卡并改域 XML")

        pc = _cap_bool("penryn_ok", "[✓] Penryn")
        add("penryn", "CPU 兼容型号", "ok" if pc is True else "warn",
            "Penryn 型号可用" if pc is True else "未探测到 Penryn",
            "" if pc is True else "可用 Haswell / Skylake / host 替代，按客机 macOS 版本调整")

    worst = "ok"
    for c in checks:
        if c["level"] == "err":
            worst = "err"
            break
        if c["level"] == "warn":
            worst = "warn"
    bad = [c for c in checks if c["level"] != "ok"]
    return {"ok": True, "level": worst, "checks": checks,
            "summary": ("全部就绪，可以直接装" if not bad else
                        "%d 项要注意：%s" % (len(bad), "、".join(c["title"] for c in bad)))}


def _bridge_names():
    """宿主机上真实存在的网桥（/sys/class/net/*/bridge 存在的才算）。"""
    names = []
    net_dir = os.environ.get("FNVM_BRIDGE_DIR", "/sys/class/net")
    try:
        for n in sorted(os.listdir(net_dir)):
            if os.path.isdir(os.path.join(net_dir, n, "bridge")):
                names.append(n)
    except Exception:
        pass
    return names


def _free_disk():
    for base in ("/vol1", "/vol0", "/"):
        try:
            st = os.statvfs(base)
            free = st.f_bavail * st.f_frsize
            total = st.f_blocks * st.f_frsize
            if total:
                return {"base": base, "free": free, "total": total,
                        "pct": round(100.0 * free / total, 1)}
        except Exception:
            continue
    return None


def _host_mem_kib():
    """读 /proc/meminfo MemTotal（KiB），读不到返回 None。"""
    try:
        with open("/proc/meminfo", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1])
    except Exception:
        pass
    return None


def vm_insight():
    """0.8.0 首屏「一眼看懂」：四条结论句，每条都带一个能点的去处。

    全部数据都来自一次 virsh list + 本地文件系统，不碰客机，所以刷新很快；
    真正慢的客机会话体检仍留给「一键修复」自己去做。
    """
    cfg = diag_cfg_load()
    lv = list_vms(show_all=False)
    vms = lv.get("vms") or []
    if not lv.get("ok"):
        return {"ok": False, "error": lv.get("error") or "读不到虚拟机列表", "lines": []}
    st_map = _fix_state_load()

    running = [v for v in vms if "run" in (v.get("state") or "").lower()]
    paused = [v for v in vms if "暂停" in (v.get("state") or "") or "paused" in (v.get("state") or "").lower()]
    off = [v for v in vms if v not in running and v not in paused]
    bad = [v for v in vms if "crashed" in (v.get("state") or "").lower() or "崩溃" in (v.get("state") or "")]

    # 1) 健康
    stuck = []
    for v in vms:
        ent = st_map.get(v["name"])
        if isinstance(ent, dict) and int(ent.get("stuck") or 0) >= 2:
            stuck.append({"vm": v["name"], "times": int(ent.get("stuck") or 0),
                          "stage": ent.get("stage") or "", "time": ent.get("time") or "",
                          "message": ent.get("message") or ""})
    lines = []
    if bad:
        lines.append({"key": "health", "title": "健康", "level": "err",
                      "verdict": "%d 台已经崩溃" % len(bad),
                      "detail": "崩掉的机器点一下就能拉起：" + "、".join(v["name"] for v in bad),
                      "target": {"kind": "fix", "vm": bad[0]["name"]}})
    elif stuck:
        s0 = stuck[0]
        lines.append({"key": "health", "title": "健康", "level": "warn",
                      "verdict": "%s 反复卡在%s" % (s0["vm"], _STAGE_TEXT.get(s0["stage"], "同一步")),
                      "detail": "已连续 %d 次没有一次修好，点右边再试一次修复" % s0["times"],
                      "target": {"kind": "fix", "vm": s0["vm"]}})
    elif paused:
        lines.append({"key": "health", "title": "健康", "level": "warn",
                      "verdict": "%d 台处于暂停" % len(paused),
                      "detail": "暂停的机器不需要重启，点右边直接恢复运行",
                      "target": {"kind": "fix", "vm": paused[0]["name"]}})
    else:
        lines.append({"key": "health", "title": "健康", "level": "ok",
                      "verdict": "都正常：%d 台运行中，%d 台关着" % (len(running), len(off)),
                      "detail": "没有崩溃、没有暂停、没有反复卡住的机器",
                      "target": {"kind": "section", "id": "cardVms"}})

    # 2) 能开机
    if len(vms) >= 1 and (running or off):
        lines.append({"key": "boot", "title": "能开机", "level": "ok",
                      "verdict": "可以，libvirt 在线，%d 台可随时启动" % len(off),
                      "detail": "关着的机器点「开机」就走，起不来会自动转一键修复",
                      "target": {"kind": "section", "id": "cardVms"}})
    else:
        lines.append({"key": "boot", "title": "能开机", "level": "warn",
                      "verdict": "还没有虚拟机能开",
                      "detail": "先去「创建」里生成一台，或把官方虚拟机工作站的域纳入管理",
                      "target": {"kind": "section", "id": "cardCreate"}})

    # 3) 网络
    bridges = _bridge_names()
    if bridges:
        lines.append({"key": "net", "title": "网络", "level": "ok",
                      "verdict": "网桥就绪：%s" % "、".join(bridges[:3]),
                      "detail": "客机走这些网桥出网；没有网桥的机器只能用 NAT",
                      "target": {"kind": "section", "id": "cardCreate"}})
    else:
        lines.append({"key": "net", "title": "网络", "level": "warn",
                      "verdict": "宿主机上没找到网桥",
                      "detail": "客机可能拿不到局域网 IP，先在飞牛网络里建一个桥再回来",
                      "target": {"kind": "section", "id": "cardCreate"}})

    # 4) 磁盘
    du = _free_disk()
    if du:
        gib = du["free"] / float(1024 ** 3)
        warn_gib = float(cfg.get("fs_warn_gib") or 10)
        lvl = "ok"
        if gib < float(cfg.get("fs_err_gib") or 2):
            lvl = "err"
        elif gib < warn_gib:
            lvl = "warn"
        if lvl != "ok":
            detail = "低于 %.0f GiB 会开始提醒，点右边先清临时文件与残留镜像" % warn_gib
        else:
            detail = "低于 %.0f GiB 会开始提醒，删域时可勾「连磁盘一起删」回收空间" % warn_gib
        # 与体检磁盘项同口径：余量不到 60 GiB 时提示 macOS 装机建议预留量
        if gib < 60:
            detail += "；装一台 macOS 建议预留 60 GiB 以上"
        lines.append({"key": "disk", "title": "磁盘", "level": lvl,
                      "verdict": "%s 还剩 %.1f GiB" % (du["base"], gib),
                      "detail": detail,
                      "target": {"kind": "cleanup"} if lvl != "ok" else {"kind": "section", "id": "cardIO"}})
    else:
        lines.append({"key": "disk", "title": "磁盘", "level": "warn",
                      "verdict": "读不到磁盘余量",
                      "detail": "存储卷可能没挂上，去「备份迁移」看一眼",
                      "target": {"kind": "section", "id": "cardIO"}})

    cool = _cool_load()
    now_ts = time.time()
    cool_map = {}
    for k, v in cool.items():
        try:
            if int(v or 0) > now_ts:
                cool_map[k] = time.strftime("%H:%M", time.localtime(int(v)))
        except Exception:
            continue
    return {"ok": True, "lines": lines, "stuck": stuck, "cooldown": cool_map,
            "history": fix_history(5).get("rows") or [],
            "stats": {"rate": fix_stats(30).get("rate"), "total": fix_stats(30).get("total")},
            "counts": {"total": len(vms), "running": len(running),
                       "paused": len(paused), "off": len(off)}}


def vm_undefine(name):
    """删除域定义（不碰磁盘）。

    0.5.4：以前无条件先 destroy 再 undefine——对正在跑的域等于强停，
    macOS 那类客户机会直接损坏。现在运行中一律拒绝，让用户先「关机/强停」。
    """
    if not SAFE_NAME.match(name or ""):
        return {"ok": False, "error": "非法虚拟机名称"}
    _DISK_CACHE.pop(name, None)
    rc, state, err = virsh(["domstate", name], timeout=20)
    if rc != 0:
        return {"ok": False, "error": (err or state or "域不存在").strip()}
    st = (state or "").strip().lower()
    if st and st not in ("shut off", "关闭", "关闭状态", "crashed"):
        return {"ok": False,
                "error": "域正在运行（%s），请先「关机」或「强停」再删除定义，避免磁盘数据损坏" % state.strip()}
    rc, out, err = virsh(["undefine", name, "--nvram"], timeout=60)
    if rc != 0:
        # 没 NVRAM 的域（如空壳测试域）带 --nvram 会报错，退回普通 undefine
        rc2, out2, err2 = virsh(["undefine", name], timeout=60)
        if rc2 == 0:
            managed_unmark(name)
            return {"ok": True, "output": out2,
                    "note": "域定义已删除；磁盘文件未改动"}
        return {"ok": False, "error": (err or err2 or out or out2).strip(), "output": out2}
    managed_unmark(name)
    return {"ok": True, "output": out, "note": "域定义已删除；磁盘文件未改动"}


# ---------- 0.5.6：彻底删除（域定义 + 全部磁盘 / NVRAM）与临时文件清理 ----------
def _domain_volume_files(xml):
    """从域 XML 收集属于该域的文件：磁盘 source file（跳过 cdrom / floppy 与 socket）+ nvram。"""
    files = []
    for m in re.finditer(r"<disk\b[^>]*>.*?</disk>", xml, flags=re.S):
        block = m.group(0)
        if re.search(r"\bdevice=['\"](?:cdrom|floppy)['\"]", block):
            continue
        for f in re.findall(r"<source\s+file=['\"]([^'\"]+)['\"]", block):
            files.append(f)
    nv = re.search(r"<nvram[^>]*>([^<]+)</nvram>", xml)
    if nv:
        files.append(nv.group(1).strip())
    out = []
    for f in files:
        if f and f not in out:
            out.append(f)
    return out


def domain_names():
    rc, out, _ = virsh(["list", "--all", "--name"], timeout=30)
    if rc != 0:
        return []
    return [l.strip() for l in out.splitlines() if l.strip()]


def _referenced_by_others(exclude):
    """其它域引用的文件 → 域名。派生副本的盘是各自的副本，黄金镜像挂在原域上，靠这张表拦住误删。"""
    used = {}
    for dom in domain_names():
        if dom == exclude:
            continue
        xml = vm_xml(dom)
        if not xml:
            continue
        for f in _domain_volume_files(xml):
            used[os.path.realpath(f)] = dom
    return used


def _safe_volume_path(path, must_file=False):
    """规范化后复核路径仍落在 /volN 数据卷白名单内，防目录穿越与符号链接逃逸。

    先 abspath 规范化拦 `..` 越界，再 realpath 解析符号链接，解析结果仍必须
    命中卷白名单；不合法返回 None。
    """
    if not path or not isinstance(path, str):
        return None
    if not os.path.isabs(path):
        return None
    ab = os.path.abspath(path)
    if not SAFE_PATH.match(ab):
        return None
    real = os.path.realpath(ab)
    if not SAFE_PATH.match(real):
        return None
    if must_file and not os.path.isfile(real):
        return None
    return ab


def _safe_volume_file(path):
    """只允许 /volN 数据卷下的普通文件；返回 (ok, reason)。"""
    if _safe_volume_path(path) is None:
        return False, "路径不在 /volN 数据卷白名单或越界"
    if GOLDEN_IMAGE and os.path.realpath(path) == os.path.realpath(GOLDEN_IMAGE):
        return False, "这是黄金镜像，拒绝删除"
    return True, ""


def _app_artifacts(name):
    """应用侧与该域相关的临时产物：预览图与 XML 编辑备份。"""
    if not PKG_VAR or not os.path.isdir(PKG_VAR):
        return []
    return [os.path.join(PKG_VAR, "%s-%s" % (name, suf))
            for suf in ("preview.png", "edit.xml", "before-edit.xml")]


def human_size(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0
    return "%.1f TB" % (n / 1024.0)


def human_secs(s):
    s = float(s or 0)
    if s < 60:
        return "%.0f 秒" % s
    if s < 3600:
        return "%.0f 分钟" % (s / 60)
    if s < 86400:
        return "%.1f 小时" % (s / 3600)
    return "%.1f 天" % (s / 86400)


def _disk_cache_drop(name):
    _DISK_CACHE.pop(name, None)


def vm_purge(name, confirm=""):
    _DISK_CACHE.pop(name, None)
    """彻底删除：先 undefine，再删掉该域自己的磁盘 / NVRAM 与应用侧残留。

    安全闸门（任何一条不过就整体拒绝，不做部分删除）：
      * 域必须已关机 / crashed（运行中删盘会毁数据）
      * confirm 必须等于域名称（前端二次确认后回传）
      * 只删 /volN 数据卷白名单内的普通文件
      * 仍被其它域引用的文件一律跳过（黄金镜像、共享 ISO 不动）
      * 黄金镜像本身永不删除
    """
    if not SAFE_NAME.match(name or ""):
        return {"ok": False, "error": "非法虚拟机名称"}
    if (confirm or "").strip() != name:
        return {"ok": False, "error": "确认名不匹配：请在确认框里输入域名再删除"}
    rc, state, err = virsh(["domstate", name], timeout=20)
    if rc != 0:
        return {"ok": False, "error": (err or state or "域不存在").strip()}
    st = (state or "").strip().lower()
    if st and st not in ("shut off", "关闭", "关闭状态", "crashed"):
        return {"ok": False,
                "error": "域正在运行（%s），请先「关机」或「强停」再彻底删除" % state.strip()}
    xml = vm_xml(name)
    if not xml:
        return {"ok": False, "error": "无法读取域 XML，已中止（未删除任何文件）"}
    candidates = _domain_volume_files(xml)
    shared = _referenced_by_others(name)

    todo, skipped = [], []
    for f in candidates:
        ok, why = _safe_volume_file(f)
        if not ok:
            skipped.append({"path": f, "reason": why})
            continue
        owner = shared.get(os.path.realpath(f))
        if owner:
            skipped.append({"path": f, "reason": "仍被域 %s 引用（共用盘，保留）" % owner})
            continue
        if not os.path.lexists(f):
            skipped.append({"path": f, "reason": "文件已不存在"})
            continue
        if not os.path.isfile(f):
            skipped.append({"path": f, "reason": "不是普通文件"})
            continue
        todo.append(f)

    un = vm_undefine(name)
    if not un.get("ok"):
        return {"ok": False, "error": "域定义删除失败，未动磁盘: " + str(un.get("error", "")),
                "skipped": skipped}

    deleted, failed, freed = [], [], 0
    for f in todo:
        try:
            size = os.path.getsize(f)
        except OSError:
            size = 0
        try:
            os.unlink(f)
            deleted.append({"path": f, "bytes": size})
            freed += size
        except OSError as exc:
            failed.append({"path": f, "error": str(exc)})

    for p in _app_artifacts(name):
        try:
            if os.path.isfile(p):
                freed += os.path.getsize(p)
                os.unlink(p)
        except OSError:
            pass
    if name in _relay_load():
        _relay_stop(name)
    managed_unmark(name)

    return {"ok": True, "name": name, "undefined": True,
            "deleted": deleted, "skipped": skipped, "failed": failed,
            "freed": freed, "freed_text": human_size(freed),
            "note": "域定义与 %d 个文件已删除，释放 %s" % (len(deleted), human_size(freed))}


CLEANUP_MAX_AGE = 3600          # CMD / R 通道文件超过 1 小时视为残留
# 指令通道、诊断与派生标记：都是过程产物，超过 1 小时即可清
CLEANUP_PREFIXES = ("CMD_", "R_", "DIAG_", "RESULT_", "CLONE_")


def cleanup_scan():
    """扫描应用数据目录里的无用残留：通道文件、已消失域的预览图与 XML 备份。"""
    if not PKG_VAR or not os.path.isdir(PKG_VAR):
        return {"ok": False, "error": "应用数据目录不可用"}
    alive = set(domain_names())
    items, total = [], 0
    now = time.time()
    try:
        entries = sorted(os.listdir(PKG_VAR))
    except OSError as exc:
        return {"ok": False, "error": "读取目录失败: %s" % exc}
    for fn in entries:
        path = os.path.join(PKG_VAR, fn)
        if not os.path.isfile(path):
            continue
        reason = ""
        if fn.startswith(CLEANUP_PREFIXES):
            try:
                if now - os.path.getmtime(path) > CLEANUP_MAX_AGE:
                    reason = "过程残留文件（通道/诊断/派生标记）"
            except OSError:
                reason = "过程残留文件（通道/诊断/派生标记）"
        elif fn.endswith(".png"):
            # 只保留「存活域的预览图」，其余 png（测试抓屏、已删域的预览）都算残留
            if fn.endswith("-preview.png") and fn[:-len("-preview.png")] in alive:
                reason = ""
            elif fn.endswith("-preview.png"):
                reason = "预览图：对应域已不存在"
            else:
                reason = "临时抓屏图片"

        elif fn.endswith("-edit.xml") or fn.endswith("-before-edit.xml"):
            base = fn.replace("-before-edit.xml", "").replace("-edit.xml", "")
            if base not in alive:
                reason = "XML 备份：对应域已不存在"
        if not reason:
            continue
        try:
            size = os.path.getsize(path)
        except OSError:
            size = 0
        items.append({"name": fn, "bytes": size, "reason": reason})
        total += size
    return {"ok": True, "items": items, "count": len(items),
            "total": total, "total_text": human_size(total)}


def cleanup_apply():
    scan = cleanup_scan()
    if not scan.get("ok"):
        return scan
    removed, failed, freed = [], [], 0
    for it in scan["items"]:
        path = os.path.join(PKG_VAR, it["name"])
        try:
            os.unlink(path)
            removed.append(it["name"])
            freed += it["bytes"]
        except OSError as exc:
            failed.append({"name": it["name"], "error": str(exc)})
    return {"ok": True, "removed": removed, "count": len(removed), "failed": failed,
            "freed": freed, "freed_text": human_size(freed)}


# ---------- 域详情 / 快照 / 配置编辑（UI 生命周期管理） ----------
def vm_xml(name):
    """读取域当前 XML（virsh dumpxml），失败返回 None。"""
    if not SAFE_NAME.match(name or ""):
        return None
    rc, out, err = virsh(["dumpxml", name], timeout=30)
    return out if rc == 0 else None


def vm_adopt(name):
    """把一个外部创建的域纳入本应用管理（不改域定义）。"""
    if not SAFE_NAME.match(name or ""):
        return {"ok": False, "error": "非法虚拟机名称"}
    rc, out, err = virsh(["dominfo", name], timeout=20)
    if rc != 0:
        return {"ok": False, "error": (err or out or "域不存在").strip()}
    if not managed_mark(name, "adopted"):
        return {"ok": False, "error": "写入管理清单失败（应用数据目录不可写）"}
    return {"ok": True, "name": name, "note": "已纳入管理：以后列表会显示它"}


def vm_adopt_many(names):
    """批量把一个或多个外部域纳入管理（单台失败不影响其它台）。"""
    if not isinstance(names, list) or not names:
        return {"ok": False, "error": "names 必须是非空数组"}
    names = [str(n).strip() for n in names][:50]
    adopted, failed = [], []
    for n in names:
        r = vm_adopt(n)
        if r.get("ok"):
            adopted.append(n)
        else:
            failed.append({"name": n, "error": r.get("error", "未知错误")})
    return {"ok": True, "adopted": adopted, "failed": failed, "count": len(adopted),
            "note": "已纳入 %d 台" % len(adopted) + ("，失败 %d 台" % len(failed) if failed else "")}


def vm_release(name):
    """把域移出管理清单（只改清单，不动域与磁盘）。"""
    if not SAFE_NAME.match(name or ""):
        return {"ok": False, "error": "非法虚拟机名称"}
    if not managed_is(name):
        return {"ok": True, "name": name, "note": "该域本来就不在管理清单里"}
    managed_unmark(name)
    return {"ok": True, "name": name, "note": "已移出管理：域与磁盘保持不变"}


_DISK_CACHE = {}
_DISK_TTL = 30.0


def _qemu_img_size(path):
    rc, out, err = run_cmd(["qemu-img", "info", "--output=json", path], timeout=20)
    if rc != 0:
        return None
    try:
        d = json.loads(out or "{}")
    except Exception:
        return None
    return {"virtual": int(d.get("virtual-size") or 0),
            "actual": int(d.get("actual-size") or d.get("disk-size") or 0)}


def vm_disk_usage(name, force=False):
    """0.6.9：磁盘实际占用 / 虚拟大小。qcow2 走 qemu-img info，其它格式按文件大小兜底。

    qemu-img 每次要读盘，列表刷新时逐台调用太贵，所以按域缓存 30 秒（force=True 绕过）。
    """
    if not SAFE_NAME.match(name or ""):
        return {"ok": False, "error": "非法虚拟机名称"}
    now = time.time()
    hit = _DISK_CACHE.get(name)
    if hit and not force and now - hit[0] < _DISK_TTL:
        res = dict(hit[1])
        res["cached"] = round(now - hit[0], 1)
        return res
    xml = vm_xml(name)
    if xml is None:
        return {"ok": False, "error": "域不存在或读不到域 XML"}
    paths = re.findall(r"<source\s+file=['\"]([^'\"]+)['\"]", xml)
    seen, items = set(), []
    total_actual = total_virtual = 0
    for p in paths:
        if p in seen:
            continue
        seen.add(p)
        if not os.path.isfile(p):
            items.append({"path": p, "missing": True})
            continue
        try:
            fsize = os.path.getsize(p)
        except OSError:
            fsize = 0
        info = _qemu_img_size(p) if p.endswith((".qcow2", ".qcow", ".raw", ".img")) else None
        actual = (info or {}).get("actual") or fsize
        virtual = (info or {}).get("virtual") or fsize
        total_actual += actual
        total_virtual += virtual
        items.append({"path": p, "actual": actual, "virtual": virtual, "file": fsize,
                      "format": "qcow2" if p.endswith(".qcow2") else ""})
    res = {"ok": True, "name": name, "disks": items, "count": len(items),
           "actual": total_actual, "virtual": total_virtual,
           "human_actual": human_size(total_actual), "human_virtual": human_size(total_virtual)}
    _DISK_CACHE[name] = (now, res)
    return res


def vm_detail(name):
    """解析 dumpxml，给 UI 提供端口、规格与状态。"""
    xml = vm_xml(name)
    if xml is None:
        return {"ok": False, "error": "无法读取域 XML（域不存在或 virsh 不可用）"}
    def first(pattern, default=""):
        m = re.search(pattern, xml, flags=re.S)
        return m.group(1) if m else default
    vnc = first(r"<graphics[^>]*\btype=['\"]vnc['\"][^>]*\bport=['\"](\d+)['\"]")
    if not vnc:
        vnc = first(r"<graphics[^>]*\bport=['\"](\d+)['\"][^>]*\btype=['\"]vnc['\"]")
    serial = first(r"<(?:serial|console)[^>]*>\s*<source[^>]*\bservice=['\"](\d+)['\"]")
    # 飞牛官方工作站的域没有 TCP 端口，VNC 挂在自己的 unix socket 上
    vnc_sock = first(r"<graphics[^>]*\btype=['\"]vnc['\"][^>]*\bsocket=['\"]([^'\"]+)['\"]")
    if not vnc_sock:
        vnc_sock = first(r"<graphics[^>]*\bsocket=['\"]([^'\"]+)['\"][^>]*\btype=['\"]vnc['\"]")
    rc, state, _ = virsh(["domstate", name], timeout=20)
    info = _dominfo_map(name) or {}
    autostart = (info.get("Autostart") or "").strip().lower().startswith("enable")
    persistent = (info.get("Persistent state") or "").strip().lower().startswith("yes")
    if managed_is(name):
        try:
            rec = managed_load().get(name) or {}
            if rec.get("autostart") != autostart or rec.get("persistent") != persistent:
                _managed_patch(name, autostart=autostart, persistent=persistent,
                               synced=int(time.time()))
        except Exception:
            pass
    return {
        "ok": True, "name": name,
        "state": state if rc == 0 else "",
        "autostart": autostart,
        "persistent": persistent,
        "vnc_port": int(vnc) if vnc.isdigit() else None,
        "vnc_socket": vnc_sock or None,
        "title": (first(r"<title>([^<]*)</title>") or "").strip() or None,
        "serial_port": int(serial) if serial.isdigit() else None,
        "uuid": first(r"<uuid>([^<]+)</uuid>"),
        "mac": first(r"<mac[^>]*\baddress=['\"]([^'\"]+)['\"]"),
        "memory_kib": first(r"<memory[^>]*>([^<]+)</memory>"),
        "cores": first(r"<vcpu[^>]*>([^<]+)</vcpu>"),
        "disks": re.findall(r"<source\s+file=['\"]([^'\"]+)['\"]", xml),
    }


def vm_preview(name):
    """virsh screenshot 抓一帧当前画面，返回 (png_bytes, error)。"""
    if not SAFE_NAME.match(name or ""):
        return None, "非法虚拟机名称"
    if not PKG_VAR or not os.path.isdir(PKG_VAR):
        return None, "应用数据目录不可用"
    path = os.path.join(PKG_VAR, "%s-preview.png" % name)
    try:
        if os.path.exists(path):
            os.unlink(path)
    except OSError:
        pass
    rc, out, err = virsh(["screenshot", name, path], timeout=30)
    if rc != 0 or not os.path.isfile(path):
        return None, (err or out or "抓屏失败").strip() or "抓屏失败"
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        return None, "读取截图失败: %s" % exc
    if not data.startswith(b"\x89PNG"):
        return None, "抓屏返回的不是 PNG"
    return data, ""


def snapshot_list(name):
    if not SAFE_NAME.match(name or ""):
        return {"ok": False, "error": "非法虚拟机名称"}
    rc, out, err = virsh(["snapshot-list", name], timeout=30)
    if rc != 0:
        return {"ok": False, "error": err or out, "snapshots": []}
    snaps = []
    for line in out.splitlines()[2:]:
        parts = line.split()
        if parts:
            ep = _snap_epoch(line)
            snaps.append({"name": parts[0], "state": parts[-1] if len(parts) > 1 else "",
                          "epoch": ep,
                          "age_days": round((time.time() - ep) / 86400.0, 1) if ep else None})
    rc2, cur, _ = virsh(["snapshot-current", name], timeout=20)
    return {"ok": True, "snapshots": snaps,
            "current": cur.splitlines()[0].strip() if rc2 == 0 and cur else ""}


def snapshot_diskspecs(name):
    """按域 XML 生成 --diskspec：qcow2 盘做 internal，raw 盘显式 no。

    libvirt 的内部快照只支持 qcow2；派生副本的 ESP / 安装盘是 raw，
    整体 create 会报 "nothing selected for snapshot"，因此逐盘声明。
    """
    xml = vm_xml(name)
    if not xml:
        return [], 0
    specs, internal = [], 0
    for m in re.finditer(r"<disk[^>]*type=['\"]file['\"][^>]*>.*?"
                         r"<source\s+file=['\"]([^'\"]+)['\"].*?"
                         r"<target\s+dev=['\"]([^'\"]+)['\"]", xml, flags=re.S):
        path, dev = m.group(1), m.group(2)
        if path.endswith(".qcow2"):
            specs.append("%s,snapshot=internal" % dev)
            internal += 1
        else:
            specs.append("%s,snapshot=no" % dev)
    return specs, internal


def snapshot_action(name, op, snap):
    if not SAFE_NAME.match(name or "") or not SAFE_NAME.match(snap or ""):
        return {"ok": False, "error": "非法名称"}
    if op not in ("create", "revert", "delete"):
        return {"ok": False, "error": "非法快照操作"}
    args = {"create": ["snapshot-create-as", name, snap],
            "revert": ["snapshot-revert", name, snap],
            "delete": ["snapshot-delete", name, snap]}[op]
    note = ""
    if op == "create":
        specs, internal = snapshot_diskspecs(name)
        if internal:
            for spec in specs:
                args += ["--diskspec", spec]
            note = "仅对 qcow2 盘做内部快照（raw 盘已排除）"
        elif specs:
            note = "该域没有 qcow2 磁盘，libvirt 无法做内部快照"
    rc, out, err = virsh(args, timeout=300 if op == "create" else 180)
    text = (out or err or "").strip()
    if rc != 0 and op == "create":
        if "pflash based firmware" in text:
            text = ("该域使用 pflash / OVMF 固件，libvirt 不支持其内部快照。"
                    "可改用「派生新副本」做版本隔离，或对关机状态的 qcow2 盘用 qemu-img 备份。\n" + text)
        elif "must use snapshot mode 'internal'" in text or "internal snapshot for disk" in text:
            text = ("libvirt 内部快照要求所有可写磁盘都是 qcow2；该域含 raw 磁盘，"
                    "且运行中的域不允许跳过可写盘，因此无法创建内部快照。"
                    "可关机后重试，或改为对 qcow2 磁盘的副本做快照。\n" + text)
        elif "nothing selected for snapshot" in text:
            text = "该域没有可用于内部快照的 qcow2 磁盘。\n" + text
    return {"ok": rc == 0, "op": op, "name": snap, "output": text, "note": note if rc == 0 else ""}


# ---------- 0.7.0：快照空间 / 安全清理 / 体检 ----------
def _snap_epoch(text):
    """从 snapshot-list 的行里取创建时间，转成 UTC epoch；解析不了返回 None。"""
    m = re.search(r"(\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d)\s*([+-]\d{4})?", text or "")
    if not m:
        return None
    try:
        dt = datetime.datetime.strptime(m.group(1).replace("T", " "), "%Y-%m-%d %H:%M:%S")
    except Exception:
        return None
    off = m.group(2)
    if off:
        sign = 1 if off[0] == "+" else -1
        dt = dt - datetime.timedelta(hours=sign * int(off[1:3]),
                                     minutes=sign * int(off[3:5]))
    return int(calendar.timegm(dt.timetuple()))


def snapshot_meta(name):
    """快照名 + 创建时间戳 + 父子关系（--tree 缩进表示层级）。"""
    if not SAFE_NAME.match(name or ""):
        return None, "非法虚拟机名称"
    rc, out, err = virsh(["snapshot-list", name], timeout=30)
    if rc != 0:
        return None, (err or out or "读取快照失败").strip()
    snaps, order = {}, []
    for line in out.splitlines()[2:]:
        if not line.strip() or line.lstrip().startswith("---"):
            continue
        parts = line.split()
        nm = parts[0]
        if nm in ("Name", "名称", "ID"):
            continue
        state = ""
        if len(parts) > 4:
            tail = parts[-1]
            if not re.match(r"^[+-]\d{4}$", tail or ""):
                state = tail
        snaps[nm] = {"name": nm, "state": state, "epoch": _snap_epoch(line)}
        order.append(nm)
    rc2, tree, _ = virsh(["snapshot-list", name, "--tree"], timeout=30)
    if rc2 == 0:
        stack = []
        for line in tree.splitlines():
            if not line.strip():
                continue
            indent = len(line) - len(line.lstrip())
            while stack and stack[-1][0] >= indent:
                stack.pop()
            nm = line.strip().split()[-1]
            if stack and nm in snaps:
                snaps[nm]["parent"] = stack[-1][1]
            stack.append((indent, nm))
    now = int(time.time())
    for nm in order:
        it = snaps[nm]
        it.setdefault("parent", None)
        it["age_days"] = round((now - it["epoch"]) / 86400.0, 1) if it.get("epoch") else None
    return {"ok": True, "snapshots": [snaps[n] for n in order]}, ""


def _qemu_img_json(extra, path):
    """qemu-img info --output=json（extra 里放 --backing-chain 之类）。"""
    rc, out, err = run_cmd([QEMU_IMG, "info"] + list(extra) + ["--output=json", path], timeout=25)
    if rc != 0:
        return None, (err or out or "qemu-img info 失败").strip()
    try:
        return json.loads(out or "{}"), ""
    except Exception as exc:
        return None, "解析 qemu-img 输出失败: %s" % exc


def _qemu_internal_snaps(path):
    """qemu-img snapshot -l：qcow2 内部快照（含内存态大小）。"""
    rc, out, err = run_cmd([QEMU_IMG, "snapshot", "-l", path], timeout=25)
    if rc != 0:
        return [], (err or out or "").strip()
    row = re.compile(r"^\s*(\d+)\s+(\S+)\s+(.+?)\s+"
                     r"(\d{4}-\d\d-\d\d)\s+(\d\d:\d\d:\d\d)\s*(.*)$")
    items = []
    for line in out.splitlines():
        m = row.match(line)
        if not m:
            continue
        size_text = m.group(3).strip()
        size_bytes, hm = None, re.match(r"([\d.]+)\s*([KMGT]?)i?B?$", size_text, re.I)
        if hm:
            mul = {"": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}[hm.group(2).upper()]
            try:
                size_bytes = int(float(hm.group(1)) * mul)
            except Exception:
                size_bytes = None
        items.append({"id": int(m.group(1)), "tag": m.group(2), "size_text": size_text,
                      "size_bytes": size_bytes,
                      "date": (m.group(4) + " " + m.group(5)).strip(),
                      "clock": m.group(6).strip()})
    return items, ""


def snapshot_space(name):
    """逐盘看清占了多少：本层 vs 后备链、以及 qcow2 内部快照吃掉的量。"""
    if not SAFE_NAME.match(name or ""):
        return {"ok": False, "error": "非法虚拟机名称"}
    xml = vm_xml(name)
    if xml is None:
        return {"ok": False, "error": "提取磁盘路径失败"}
    paths = []
    for m in re.finditer(r"<disk[^>]*type=['\"]file['\"].*?<source\s+file=['\"]([^'\"]+)['\"]",
                         xml, flags=re.S):
        if m.group(1) not in paths:
            paths.append(m.group(1))
    disks, total_actual, total_virtual, reclaim, depth_max = [], 0, 0, 0, 0
    for p in paths:
        missing = not os.path.isfile(p)
        entry = {"path": p, "missing": missing, "chain": [], "internal": [],
                 "actual": 0, "virtual": 0, "depth": 1, "format": ""}
        if not missing:
            info, _ = _qemu_img_json([], p)
            if isinstance(info, dict):
                entry["format"] = info.get("format") or ""
                entry["actual"] = int(info.get("actual-size") or 0)
                entry["virtual"] = int(info.get("virtual-size") or 0)
            chain, _ = _qemu_img_json(["--backing-chain"], p)
            chain_list = chain if isinstance(chain, list) else ([chain] if isinstance(chain, dict) else [])
            for node in chain_list:
                entry["chain"].append({
                    "file": node.get("filename") or "",
                    "format": node.get("format") or "",
                    "actual": int(node.get("actual-size") or 0),
                    "virtual": int(node.get("virtual-size") or 0),
                })
            entry["depth"] = max(1, len(entry["chain"]))
            if entry["format"] == "qcow2":
                snaps, _ = _qemu_internal_snaps(p)
                entry["internal"] = snaps
                for s in snaps:
                    reclaim += int(s.get("size_bytes") or 0)
        total_actual += entry["actual"]
        total_virtual += entry["virtual"]
        depth_max = max(depth_max, entry["depth"])
        disks.append(entry)
    return {"ok": True, "name": name, "disks": disks, "count": len(disks),
            "actual": total_actual, "virtual": total_virtual,
            "human_actual": human_size(total_actual), "human_virtual": human_size(total_virtual),
            "reclaimable": reclaim, "human_reclaimable": human_size(reclaim),
            "depth_max": depth_max}


def snapshot_prune(name, keep=3, older_days=0, dry_run=True):
    """按「保留最近 N 个 + 只删超过 N 天的」生成计划；默认只预演不动手。

    安全边界：
      * keep 至少 1，避免把快照清空
      * 磁盘存在后备链（外部快照）时，只删没有子快照的叶子，避免把链拆断
      * 每条删除都单独回报 rc 与输出，失败不影响其余
    """
    if not SAFE_NAME.match(name or ""):
        return {"ok": False, "error": "非法虚拟机名称"}
    try:
        keep = max(1, int(keep))
    except Exception:
        keep = 3
    try:
        older_days = max(0, float(older_days))
    except Exception:
        older_days = 0
    meta, err = snapshot_meta(name)
    if meta is None:
        return {"ok": False, "error": err}
    snaps = [s for s in meta["snapshots"]]
    if not snaps:
        return {"ok": True, "name": name, "plan": [], "deleted": [], "blocked": [],
                "note": "没有快照", "dry_run": dry_run}
    # 没有创建时间就按 libvirt 给出的顺序（通常就是创建顺序）兜底
    for idx, s in enumerate(snaps):
        if not s.get("epoch"):
            s["epoch"] = idx
    ordered = sorted(snaps, key=lambda s: s["epoch"])
    keep_set = set(s["name"] for s in ordered[-keep:])
    space = snapshot_space(name)
    external = any(len(d.get("chain") or []) > 1 for d in (space.get("disks") or []))
    cand, blocked = [], []
    alive = {s["name"] for s in snaps}
    pending = []
    for s in ordered:
        if s["name"] in keep_set:
            continue
        age = s.get("age_days")
        if older_days and (age is None or age < older_days):
            continue
        pending.append(s)
    # 外部快照链：逐轮只放行当前没有被保留快照依赖的叶子
    progress = True
    while pending and progress:
        progress = False
        rest = []
        for s in pending:
            children = [x["name"] for x in snaps
                        if x.get("parent") == s["name"] and x["name"] in alive]
            if external and children:
                rest.append(s)
                continue
            cand.append(s)
            alive.discard(s["name"])
            progress = True
        pending = rest
    blocked = [{"name": s["name"], "age_days": s.get("age_days"),
                "reason": "有更新的快照依赖它，删掉会拆断后备链，需要先在客机侧合并（blockcommit）"}
               for s in pending]
    plan = [{"name": s["name"], "age_days": s.get("age_days")} for s in cand]
    if dry_run:
        return {"ok": True, "name": name, "dry_run": True, "keep": keep,
                "older_days": older_days, "external_chain": external,
                "total": len(snaps), "plan": plan, "blocked": blocked,
                "human_reclaimable": space.get("human_reclaimable"),
                "note": "预演：确认后点「执行清理」"}
    deleted, failed = [], []
    for s in cand:
        rc, out, err2 = virsh(["snapshot-delete", name, s["name"]], timeout=180)
        text = (out or err2 or "").strip()
        if rc == 0:
            deleted.append({"name": s["name"]})
        else:
            failed.append({"name": s["name"], "error": text[:300]})
    return {"ok": not failed, "name": name, "dry_run": False, "keep": keep,
            "older_days": older_days, "external_chain": external,
            "total": len(snaps), "plan": plan, "deleted": deleted,
            "failed": failed, "blocked": blocked,
            "error": ("；".join("%s: %s" % (f["name"], f["error"]) for f in failed))[:400]}


def _fmt_kib(v):
    try:
        return human_size(int(v) * 1024)
    except Exception:
        return "—"


def vm_diag(name, cfg=None):
    """一台虚拟机的一次体检：块设备错误、宿主余量、内存气球、快照链深度等。

    0.7.1：宿主余量的判定阈值改由配置决定（fs_warn_pct / fs_warn_gib / fs_err_gib），
    自动巡检与页面手动体检共用同一套配置。
    """
    if not SAFE_NAME.match(name or ""):
        return {"ok": False, "error": "非法虚拟机名称"}
    cfg = cfg or diag_cfg_load()

    def _num(key, default):
        v = cfg.get(key)
        if v is None:
            return float(default)
        try:
            return float(v)
        except Exception:
            return float(default)

    # 注意 0 是合法阈值（=只按百分比判），不能用 or 兜底
    warn_pct, warn_gib, err_gib = _num("fs_warn_pct", 10.0), _num("fs_warn_gib", 10.0), _num("fs_err_gib", 1.0)
    detail = vm_detail(name)
    if not detail.get("ok"):
        return {"ok": False, "error": detail.get("error") or "域不可用", "name": name}
    checks = []
    stats, errs = {}, {}
    rc, out, err = virsh(["domstats", name, "--state", "--cpu-total", "--balloon",
                          "--vcpu", "--block", "--net", "--interface"], timeout=30)
    for line in (out or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            stats[k.strip()] = v.strip()
    if rc != 0:
        errs["domstats"] = (err or out or "").strip()[:200]
    block_err, block_paths = 0, []
    for k, v in stats.items():
        if re.match(r"^block\.\d+\.errors$", k):
            try:
                block_err += int(v)
            except Exception:
                pass
        if re.match(r"^block\.\d+\.path$", k):
            block_paths.append(v)
    rc2, blk, blk_err = virsh(["domblkerror", name], timeout=20)
    blk_text = (blk or blk_err or "").strip()
    state = (detail.get("state") or "").strip()
    checks.append({"id": "state", "level": "ok" if state == "running" else "info",
                   "text": "运行状态：%s" % (state or "未知"),
                   "hint": "" if state == "running" else "已关机；需要开机点「启动」"})
    if block_err or (rc2 == 0 and blk_text and "No errors found" not in blk_text):
        checks.append({"id": "block_error", "level": "error",
                       "text": "块设备上报错误 %d 次%s" % (block_err, ("：" + blk_text[:120]) if blk_text else ""),
                       "hint": "多为镜像损坏或存储掉线，先在客机 fsck / 检查磁盘路径是否存在"})
    else:
        checks.append({"id": "block_error", "level": "ok", "text": "块设备无错误", "hint": ""})
    space = snapshot_space(name)
    missing = [d["path"] for d in (space.get("disks") or []) if d.get("missing")]
    if missing:
        checks.append({"id": "disk_missing", "level": "error",
                       "text": "%d 块磁盘文件不存在" % len(missing),
                       "hint": "路径：" + "；".join(missing[:3]) + ("（域已无法正常启动）" if state != "running" else "")})
    else:
        checks.append({"id": "disk_missing", "level": "ok",
                       "text": "%d 块磁盘文件齐全" % space.get("count", 0), "hint": ""})
    # 宿主余量：同一文件系统只报一次最紧张的那块
    seen, low = set(), []
    for d in (space.get("disks") or []):
        p = d.get("path") or ""
        if not p or d.get("missing"):
            continue
        fs = os.path.dirname(p) or "/"
        try:
            st = os.statvfs(fs)
        except Exception:
            continue
        if fs in seen:
            continue
        seen.add(fs)
        free = st.f_bavail * st.f_frsize
        total = st.f_blocks * st.f_frsize or 1
        low.append({"fs": fs, "free": free, "total": total, "pct": round(free * 100.0 / total, 1)})
    for item in low:
        if item["free"] < err_gib * 1024 ** 3:
            checks.append({"id": "fs_free", "level": "error",
                           "text": "%s 仅剩 %s（%.1f%%）" % (item["fs"], human_size(item["free"]), item["pct"]),
                           "hint": "磁盘快满了，写入会直接失败；清理无关虚拟机/快照或扩容"})
        elif item["pct"] < warn_pct or item["free"] < warn_gib * 1024 ** 3:
            checks.append({"id": "fs_free", "level": "warn",
                           "text": "%s 剩余 %s（%.1f%%）" % (item["fs"], human_size(item["free"]), item["pct"]),
                           "hint": "建议留 10% 以上，否则 qcow2 增长会失败"})
        else:
            checks.append({"id": "fs_free", "level": "ok",
                           "text": "%s 剩余 %s（%.1f%%）" % (item["fs"], human_size(item["free"]), item["pct"]),
                           "hint": ""})
    maxmem = stats.get("balloon.maximum") or detail.get("memory_kib")
    curmem = stats.get("balloon.current")
    try:
        if maxmem and curmem and int(maxmem) > 0:
            ratio = int(curmem) * 100.0 / int(maxmem)
            if ratio < 95:
                checks.append({"id": "balloon", "level": "warn",
                               "text": "内存被气球压到 %s / %s" % (_fmt_kib(curmem), _fmt_kib(maxmem)),
                               "hint": "客机会变卡；确认不是被 balloon 服务误调"})
            else:
                checks.append({"id": "balloon", "level": "ok",
                               "text": "内存 %s / %s" % (_fmt_kib(curmem), _fmt_kib(maxmem)), "hint": ""})
    except Exception:
        pass
    depth = space.get("depth_max") or 1
    if depth > 3:
        checks.append({"id": "snapshot_chain", "level": "warn",
                       "text": "磁盘后备链深度 %d 层" % depth,
                       "hint": "链越深 IO 越慢，建议在快照面板用「预演清理」收一部分"})
    else:
        checks.append({"id": "snapshot_chain", "level": "ok",
                       "text": "后备链深度 %d 层" % depth, "hint": ""})
    cpu_ns = stats.get("cpu.time")
    if cpu_ns and state == "running":
        try:
            secs = int(cpu_ns) / 1e9
            cores = int(detail.get("cores") or 1) or 1
            checks.append({"id": "cpu", "level": "ok",
                           "text": "累计 CPU 时间 %s（%d 核）" % (human_secs(secs), cores), "hint": ""})
        except Exception:
            pass
    if detail.get("autostart") is False:
        checks.append({"id": "autostart", "level": "info", "text": "未设置开机自启",
                       "hint": "宿主机重启后需要手动开机；点列表里的「自启」开启"})
    else:
        checks.append({"id": "autostart", "level": "ok", "text": "已设开机自启", "hint": ""})
    level = "ok"
    for c in checks:
        if c["level"] == "error":
            level = "error"
        elif c["level"] == "warn" and level != "error":
            level = "warn"
    bad = [c for c in checks if c["level"] in ("error", "warn")]
    return {"ok": True, "name": name, "level": level,
            "summary": (bad[0]["text"] if bad else "一切正常"),
            "checks": checks, "errors": errs,
            "stats": {"state": state, "vcpu": stats.get("vcpu.current"),
                      "balloon_current": curmem, "balloon_max": maxmem,
                      "block_errors": block_err, "block_paths": block_paths,
                      "cpu_secs": (int(cpu_ns) / 1e9) if cpu_ns and cpu_ns.isdigit() else None},
            "space": {"actual": space.get("human_actual"), "virtual": space.get("human_virtual"),
                      "reclaimable": space.get("human_reclaimable"), "depth_max": depth}}


def vm_diag_many(names):
    """列表页「全部体检」：逐台跑 vm_diag，只回摘要，避免一次拉太多。"""
    if not isinstance(names, list):
        return {"ok": False, "error": "names 必须是列表"}
    picked = []
    for n in names[:50]:
        if isinstance(n, str) and SAFE_NAME.match(n) and n not in picked:
            picked.append(n)
    if not picked:
        return {"ok": False, "error": "没有可体检的虚拟机"}
    items, counts = [], {"ok": 0, "warn": 0, "error": 0}
    for n in picked:
        d = vm_diag(n)
        if not d.get("ok"):
            items.append({"name": n, "level": "error", "summary": d.get("error")})
            counts["error"] += 1
            continue
        counts[d["level"]] = counts.get(d["level"], 0) + 1
        items.append({"name": n, "level": d["level"], "summary": d["summary"],
                      "issues": [c["text"] for c in d["checks"] if c["level"] in ("error", "warn")][:3]})
    return {"ok": True, "items": items, "counts": counts, "total": len(items)}



# ---------- 0.7.1：自动巡检（定时体检 + 历史 + 阈值） ----------
DIAG_CFG_NAME = "diag_config.json"
DIAG_HIST_NAME = "diag_history.json"
DIAG_DEFAULT = {"enabled": True, "interval_min": 30,
                "fs_warn_pct": 10.0, "fs_warn_gib": 10.0, "fs_err_gib": 1.0}
DIAG_HIST_MAX = 100          # 每台域保留的体检记录条数
_DIAG_LOCK = threading.Lock()
_DIAG_STATE = {"task": "", "running": False, "started": 0, "total": 0,
               "index": 0, "current": "", "counts": {}, "error": "",
               "finished": 0, "trigger": ""}
_DIAG_NEXT = {"at": 0.0, "last": 0.0}
_DIAG_THREAD = {"started": False}


def _diag_path(fname):
    return os.path.join(PKG_VAR, fname) if PKG_VAR else ""


def diag_cfg_load():
    cfg = dict(DIAG_DEFAULT)
    path = _diag_path(DIAG_CFG_NAME)
    if path and os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k in DIAG_DEFAULT:
                    if k in data:
                        cfg[k] = data[k]
        except Exception:
            pass
    return cfg


def _diag_num(v, lo, hi, default):
    try:
        n = float(v)
    except Exception:
        return default
    return max(lo, min(hi, n))


def diag_cfg_save(payload):
    """只接受白名单字段，数值做范围钳制；改完立刻重排下一次巡检时间。"""
    cfg = diag_cfg_load()
    if "enabled" in payload:
        cfg["enabled"] = bool(payload.get("enabled"))
    if "interval_min" in payload:
        cfg["interval_min"] = int(_diag_num(payload.get("interval_min"), 5, 1440, 30))
    if "fs_warn_pct" in payload:
        cfg["fs_warn_pct"] = round(_diag_num(payload.get("fs_warn_pct"), 1, 95, 10.0), 1)
    if "fs_warn_gib" in payload:
        cfg["fs_warn_gib"] = round(_diag_num(payload.get("fs_warn_gib"), 0, 1024, 10.0), 1)
    if "fs_err_gib" in payload:
        cfg["fs_err_gib"] = round(_diag_num(payload.get("fs_err_gib"), 0, 512, 1.0), 1)
    if cfg["fs_err_gib"] > cfg["fs_warn_gib"]:
        cfg["fs_err_gib"] = cfg["fs_warn_gib"]
    path = _diag_path(DIAG_CFG_NAME)
    if not path:
        return {"ok": False, "error": "应用数据目录不可用"}
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception as exc:
        return {"ok": False, "error": "写入配置失败: %s" % exc}
    with _DIAG_LOCK:
        _DIAG_NEXT["at"] = (time.time() + cfg["interval_min"] * 60) if cfg["enabled"] else 0.0
    return {"ok": True, "config": cfg, "next_run": _DIAG_NEXT["at"]}


def diag_hist_load():
    path = _diag_path(DIAG_HIST_NAME)
    if not path or not os.path.isfile(path):
        return {"vms": {}}
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) or not isinstance(data.get("vms"), dict):
            return {"vms": {}}
        return data
    except Exception:
        return {"vms": {}}


def _diag_hist_save(data):
    path = _diag_path(DIAG_HIST_NAME)
    if not path:
        return
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        pass


def _diag_hist_note(name, level, summary, trigger="auto"):
    """只在结论或摘要变化时追加，避免每 30 分钟写一条一样的记录。"""
    data = diag_hist_load()
    bucket = data["vms"].setdefault(name, [])
    last = bucket[-1] if bucket else None
    if last and last.get("level") == level and last.get("summary") == summary:
        last["t"] = int(time.time())
        _diag_hist_save(data)
        return False
    bucket.append({"t": int(time.time()), "level": level,
                   "summary": summary, "trigger": trigger})
    data["vms"][name] = bucket[-DIAG_HIST_MAX:]
    _diag_hist_save(data)
    return True


def diag_targets():
    """自动巡检的范围：本应用管理的域；一台都没有时退回全部域。"""
    res = list_vms(mode="managed")
    names = [v["name"] for v in (res.get("vms") or [])]
    if not names:
        res = list_vms(mode="all")
        names = [v["name"] for v in (res.get("vms") or [])]
    return names


def diag_run(trigger="auto"):
    """跑一轮全量体检，结果落历史；返回汇总（供接口与后台定时共用）。"""
    cfg = diag_cfg_load()
    names = diag_targets()
    counts = {"ok": 0, "warn": 0, "error": 0}
    results = []
    with _DIAG_LOCK:
        _DIAG_STATE.update({"running": True, "total": len(names), "index": 0,
                            "current": "", "trigger": trigger, "error": "",
                            "started": int(time.time()), "finished": 0})
    try:
        for i, name in enumerate(names):
            with _DIAG_LOCK:
                _DIAG_STATE.update({"index": i + 1, "current": name})
            d = vm_diag(name, cfg)
            if not d.get("ok"):
                item = {"name": name, "level": "error",
                        "summary": d.get("error") or "体检失败"}
            else:
                bad_checks = [c for c in d["checks"] if c["level"] in ("error", "warn")]
                item = {"name": name, "level": d["level"], "summary": d["summary"],
                        "issues": [c["text"] for c in bad_checks][:3],
                        "check_ids": [c["id"] for c in bad_checks],
                        "issue_all": [c["text"] for c in bad_checks][:8]}
            counts[item["level"]] = counts.get(item["level"], 0) + 1
            _diag_hist_note(name, item["level"], item["summary"], trigger)
            results.append(item)
            # 体检要读 qemu-img / statvfs，连续跑多台时让出一点 CPU
            time.sleep(0.05)
    finally:
        now = int(time.time())
        with _DIAG_LOCK:
            _DIAG_STATE.update({"running": False, "finished": now, "current": "",
                                "counts": counts})
            _DIAG_NEXT["last"] = now
            _DIAG_NEXT["at"] = now + cfg["interval_min"] * 60 if cfg["enabled"] else 0.0
    # 0.7.2：按变化把结论推出去（没配渠道或全关时什么都不做）
    try:
        alerts = notify_evaluate(results)
    except Exception as exc:
        alerts = [{"error": "推送失败: %s" % exc}]
    return {"ok": True, "trigger": trigger, "counts": counts,
            "total": len(results), "items": results, "finished": int(time.time()),
            "alerts": alerts}


def diag_run_async(trigger="manual"):
    if _DIAG_STATE.get("running"):
        return {"ok": False, "error": "上一轮巡检还没跑完", "running": True}
    tid = uuid.uuid4().hex[:10]
    with _DIAG_LOCK:
        _DIAG_STATE.update({"task": tid, "running": True, "total": 0, "index": 0,
                            "current": "", "trigger": trigger, "started": int(time.time()),
                            "counts": {}, "error": ""})

    def _work():
        try:
            diag_run(trigger)
        except Exception as exc:
            with _DIAG_LOCK:
                _DIAG_STATE.update({"running": False, "error": str(exc)[:300]})

    threading.Thread(target=_work, name="fnvm-diag", daemon=True).start()
    return {"ok": True, "task": tid}


def diag_status():
    with _DIAG_LOCK:
        st = dict(_DIAG_STATE)
    hist = diag_hist_load()
    names = diag_targets()
    return {"ok": True, "running": st.get("running"), "task": st.get("task"),
            "total": st.get("total"), "index": st.get("index"),
            "current": st.get("current"), "counts": st.get("counts") or {},
            "error": st.get("error") or "", "trigger": st.get("trigger") or "",
            "started": st.get("started") or 0, "finished": st.get("finished") or 0,
            "targets": len(names), "recorded": len(hist.get("vms") or {}),
            "last_run": int(_DIAG_NEXT["last"]), "next_run": int(_DIAG_NEXT["at"]),
            "elapsed": max(0, int(time.time()) - int(st.get("started") or 0)) if st.get("running") else 0}


def diag_latest():
    """每台域最近一次结论 + 与上一次相比的变化，列表页首屏就能显示。"""
    hist = diag_hist_load()
    cfg = diag_cfg_load()
    vms = []
    for name, bucket in (hist.get("vms") or {}).items():
        if not bucket:
            continue
        last = bucket[-1]
        prev = bucket[-2] if len(bucket) > 1 else None
        vms.append({"name": name, "level": last.get("level"), "summary": last.get("summary"),
                    "t": last.get("t"), "age_sec": max(0, int(time.time()) - int(last.get("t") or 0)),
                    "trigger": last.get("trigger") or "",
                    "prev_level": (prev or {}).get("level"),
                    "prev_summary": (prev or {}).get("summary"),
                    "changed": bool(prev) and prev.get("level") != last.get("level"),
                    "history": len(bucket)})
    vms.sort(key=lambda v: {"error": 0, "warn": 1, "ok": 2}.get(v["level"], 3))
    return {"ok": True, "vms": vms, "config": cfg,
            "last_run": int(_DIAG_NEXT["last"]), "next_run": int(_DIAG_NEXT["at"]),
            "running": bool(_DIAG_STATE.get("running")),
            "counts": {"ok": sum(1 for v in vms if v["level"] == "ok"),
                       "warn": sum(1 for v in vms if v["level"] == "warn"),
                       "error": sum(1 for v in vms if v["level"] == "error")}}


def diag_history(name):
    if name and not SAFE_NAME.match(name):
        return {"ok": False, "error": "非法虚拟机名称"}
    hist = diag_hist_load()
    if name:
        return {"ok": True, "name": name,
                "history": list(reversed((hist.get("vms") or {}).get(name) or []))}
    out = {}
    for nm, bucket in (hist.get("vms") or {}).items():
        out[nm] = list(reversed(bucket[-20:]))
    return {"ok": True, "history": out}


def diag_loop():
    """后台巡检线程：每 15 秒醒一次，到点就跑一轮（配置里关掉就空转）。"""
    cfg = diag_cfg_load()
    with _DIAG_LOCK:
        _DIAG_NEXT["at"] = time.time() + cfg["interval_min"] * 60 if cfg["enabled"] else 0.0
    while True:
        try:
            time.sleep(15)
            cfg = diag_cfg_load()
            if not cfg["enabled"]:
                with _DIAG_LOCK:
                    _DIAG_NEXT["at"] = 0.0
                continue
            now = time.time()
            with _DIAG_LOCK:
                due = _DIAG_NEXT["at"] or 0
            if now < due:
                continue
            if _DIAG_STATE.get("running"):
                continue
            diag_run("auto")
        except Exception:
            time.sleep(30)


def diag_loop_start():
    with _DIAG_LOCK:
        if _DIAG_THREAD["started"]:
            return False
        _DIAG_THREAD["started"] = True
    threading.Thread(target=diag_loop, name="fnvm-diag-loop", daemon=True).start()
    return True



# ---------- 0.7.2：巡检结论外发（Webhook / HA / 企微 / 钉钉） ----------
NOTIFY_CFG_NAME = "notify_config.json"
NOTIFY_STATE_NAME = "notify_state.json"
NOTIFY_DEFAULT = {
    "enabled": True,
    "notify_warn": False,
    "quiet_from": "",
    "quiet_to": "",
    "allow_error_in_quiet": True,
    "quiet_digest": True,
    "channels": [],
}
NOTIFY_KINDS = ("webhook", "ha", "wecom", "dingtalk")
NOTIFY_LOG_MAX = 200
# 0.7.3：失败重试两次（退避），4xx 不重试，5xx 与超时/网络错误重试
NOTIFY_RETRY_DELAYS = (0.8, 2.0)
NOTIFY_TEXT_MAX = 1500
NOTIFY_DIGEST_MIN = 2
_NOTIFY_LOCK = threading.Lock()


def _notify_path(fname):
    return os.path.join(PKG_VAR, fname) if PKG_VAR else ""


def notify_cfg_load():
    cfg = dict(NOTIFY_DEFAULT)
    cfg["channels"] = []
    path = _notify_path(NOTIFY_CFG_NAME)
    if path and os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k in NOTIFY_DEFAULT:
                    if k in data:
                        cfg[k] = data[k]
                if not isinstance(cfg.get("channels"), list):
                    cfg["channels"] = []
        except Exception:
            pass
    return cfg


def _notify_url_ok(url):
    return isinstance(url, str) and re.match(r"^https?://[^\s]{6,600}$", url or "")


def _notify_channel_clean(ch):
    """只留白名单字段，URL 必须是 http(s)，类型必须是四种之一。"""
    if not isinstance(ch, dict):
        return None
    kind = str(ch.get("type") or "webhook").strip().lower()
    if kind not in NOTIFY_KINDS:
        return None
    url = str(ch.get("url") or "").strip()
    if not _notify_url_ok(url):
        return None
    raw_lv = ch.get("levels")
    if isinstance(raw_lv, list) and raw_lv:
        levels = [x for x in raw_lv if x in ("error", "warn", "info")]
    else:
        levels = []
    return {"name": str(ch.get("name") or "")[:40] or kind,
            "type": kind, "url": url,
            "secret": str(ch.get("secret") or "")[:200],
            "levels": levels,
            "enabled": bool(ch.get("enabled", True))}


def notify_cfg_save(payload):
    cfg = notify_cfg_load()
    if "enabled" in payload:
        cfg["enabled"] = bool(payload.get("enabled"))
    if "notify_warn" in payload:
        cfg["notify_warn"] = bool(payload.get("notify_warn"))
    if "allow_error_in_quiet" in payload:
        cfg["allow_error_in_quiet"] = bool(payload.get("allow_error_in_quiet"))
    if "quiet_digest" in payload:
        cfg["quiet_digest"] = bool(payload.get("quiet_digest"))
    for key in ("quiet_from", "quiet_to"):
        if key in payload:
            val = str(payload.get(key) or "").strip()
            if val and not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", val):
                return {"ok": False, "error": "静默时段要写成 HH:MM，例如 23:00"}
            cfg[key] = val
    if "channels" in payload:
        raw = payload.get("channels")
        if not isinstance(raw, list):
            return {"ok": False, "error": "channels 必须是列表"}
        chans, dropped = [], 0
        for ch in raw[:8]:
            one = _notify_channel_clean(ch)
            if one:
                chans.append(one)
            else:
                dropped += 1
        cfg["channels"] = chans
    else:
        dropped = 0
    if (cfg["quiet_from"] and not cfg["quiet_to"]) or (cfg["quiet_to"] and not cfg["quiet_from"]):
        return {"ok": False, "error": "静默时段要成对填写，或都留空"}
    path = _notify_path(NOTIFY_CFG_NAME)
    if not path:
        return {"ok": False, "error": "应用数据目录不可用"}
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception as exc:
        return {"ok": False, "error": "写入配置失败: %s" % exc}
    res = {"ok": True, "config": cfg}
    if dropped:
        res["dropped"] = dropped
        res["note"] = "有 %d 个渠道因类型或地址不合法被忽略" % dropped
    return res


def _notify_state_load():
    path = _notify_path(NOTIFY_STATE_NAME)
    base = {"vms": {}, "log": []}
    if not path or not os.path.isfile(path):
        return base
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            base["vms"] = data.get("vms") if isinstance(data.get("vms"), dict) else {}
            base["log"] = data.get("log") if isinstance(data.get("log"), list) else []
    except Exception:
        pass
    return base


def _notify_state_save(state):
    path = _notify_path(NOTIFY_STATE_NAME)
    if not path:
        return
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        pass


def _in_quiet(cfg, now=None):
    start, end = cfg.get("quiet_from"), cfg.get("quiet_to")
    if not start or not end:
        return False
    cur = time.localtime(now or time.time())
    mins = cur.tm_hour * 60 + cur.tm_min
    def to_min(t):
        h, m = t.split(":")
        return int(h) * 60 + int(m)
    a, b = to_min(start), to_min(end)
    if a == b:
        return True
    return a <= mins < b if a < b else (mins >= a or mins < b)


def _dingtalk_url(url, secret):
    """钉钉加签：timestamp + HMAC-SHA256(secret) 的 base64 放在 URL 上。"""
    if not secret:
        return url
    ts = str(int(time.time() * 1000))
    string_to_sign = "%s\n%s" % (ts, secret)
    digest = hmac.new(secret.encode("utf-8"), string_to_sign.encode("utf-8"),
                      hashlib.sha256).digest()
    sign = quote_plus(base64.b64encode(digest).decode("utf-8"))
    joiner = "&" if "?" in url else "?"
    return "%s%stimestamp=%s&sign=%s" % (url, joiner, ts, sign)


def _notify_post(url, body, timeout=8, retries=None):
    """发一条 JSON POST，返回 (code, resp, attempts)。

    0.7.3：网络错误 / 超时 / 5xx 会重试（默认两次，退避 0.8s、2s）；
    408/429 也重试，其余 4xx 属于地址或参数问题，重试没意义直接返回。
    """
    delays = NOTIFY_RETRY_DELAYS if retries is None else tuple(retries)
    raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
    code, resp, attempts = 0, "", 0
    for delay in (0,) + delays:
        if delay:
            time.sleep(delay)
        attempts += 1
        try:
            req = urllib.request.Request(
                url, data=raw, headers={"Content-Type": "application/json"}, method="POST")
            with urllib.request.urlopen(req, timeout=timeout) as r:
                code = r.status
                resp = r.read(600).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            code, resp = exc.code, ("HTTP %s" % exc.code)
            try:
                resp = exc.read(300).decode("utf-8", "replace") or resp
            except Exception:
                pass
        except Exception as exc:
            code, resp = 0, str(exc)[:300]
        if 200 <= code < 300:
            return code, resp, attempts
        if 400 <= code < 500 and code not in (408, 429):
            return code, resp, attempts
    return code, resp, attempts


def _notify_payload(ch, text, title, level, vm_name):
    """按渠道类型拼请求体：webhook/ha 给结构化字段，企微与钉钉用 text 消息。"""
    if ch["type"] in ("wecom", "dingtalk"):
        return {"msgtype": "text", "text": {"content": text}}
    return {"source": "fnvm", "title": title, "text": text, "message": text,
            "level": level, "vm": vm_name, "ts": int(time.time())}


def notify_send(text, title="FNVMac 体检", level="info", vm_name=""):
    """把一条消息发到所有启用的渠道，逐条记录结果（0.7.3 起失败自动重试两次）。"""
    cfg = notify_cfg_load()
    return _notify_deliver(cfg, text, title, level, vm_name)


def _notify_deliver(cfg, text, title, level, vm_name):
    """0.9.4：按消息级别路由——某个渠道只收 error，就别拿日常流水去灌它。"""
    lv = level if level in ("error", "warn", "info") else "info"
    all_on = [c for c in cfg.get("channels") or [] if c.get("enabled", True)]
    chans = [c for c in all_on if not c.get("levels") or lv in (c.get("levels") or [])]
    if not all_on:
        return {"ok": False, "error": "没有启用的推送渠道", "sent": []}
    if not chans:
        return {"ok": True, "sent": [],
                "error": "", "skipped": "这一级（%s）没有渠道要收" % lv}
    sent = []
    for ch in chans:
        url = _dingtalk_url(ch["url"], ch.get("secret") or "") if ch["type"] == "dingtalk" else ch["url"]
        body = _notify_payload(ch, text, title, level, vm_name)
        code, resp, attempts = _notify_post(url, body)
        sent.append({"channel": ch.get("name") or ch["type"], "type": ch["type"],
                     "ok": 200 <= code < 300, "code": code, "resp": resp,
                     "attempts": attempts})
    _notify_log(sent, text, level, vm_name)
    bad = [x for x in sent if not x["ok"]]
    return {"ok": not bad, "sent": sent,
            "error": ("；".join("%s: %s" % (b["channel"], b["resp"]) for b in bad))[:400] if bad else ""}


def _notify_log(sent, text, level, vm_name):
    state = _notify_state_load()
    entry = {"t": int(time.time()), "text": text[:600], "level": level, "vm": vm_name,
             "results": [{"channel": s["channel"], "ok": s["ok"], "code": s["code"],
                          "attempts": s.get("attempts") or 1,
                          "resp": (s.get("resp") or "")[:160]} for s in sent]}
    state["log"] = ([entry] + (state.get("log") or []))[:NOTIFY_LOG_MAX]
    _notify_state_save(state)


def notify_test(channel_index=None):
    cfg = notify_cfg_load()
    chans = cfg.get("channels") or []
    if not chans:
        return {"ok": False, "error": "先保存至少一个推送渠道"}
    if channel_index is not None:
        try:
            one = chans[int(channel_index)]
        except Exception:
            return {"ok": False, "error": "渠道序号不对"}
        cfg = dict(cfg)
        cfg["channels"] = [one]
        return _notify_send_with(cfg, "【FNVMac】测试消息：渠道「%s」可以收到。" % (one.get("name") or one["type"]),
                                 "FNVMac 测试", "info", "")
    return notify_send("【FNVMac】测试消息：推送配置已生效（%d 个渠道）。" % len(chans),
                       "FNVMac 测试", "info", "")


def _notify_send_with(cfg, text, title, level, vm_name):
    return _notify_deliver(cfg, text, title, level, vm_name)


NOTIFY_REASON_ORDER = {"error": 0, "warn": 1, "recovered": 2}
NOTIFY_REASON_HEAD = {"error": "有问题", "warn": "警告", "recovered": "已恢复"}


def _notify_item_text(item):
    """单台域一条消息：标题行 + 上一轮对比（恢复时）+ 最多 5 条问题。"""
    head = {"error": "体检异常", "warn": "体检警告", "recovered": "已恢复"}[item["reason"]]
    lines = ["【FNVMac】%s：%s（%s）" % (head, item["name"], level_word(item["level"]))] \
        if item["reason"] != "recovered" else \
        ["【FNVMac】已恢复：%s（%s）" % (item["name"], level_word(item["level"]))]
    if item["reason"] == "recovered":
        lines.append("上一轮：%s → 现在：%s" % (level_word(item.get("prev_level") or "warn"),
                                              level_word(item["level"])))
    for t in (item.get("issues") or [])[:5]:
        lines.append("· " + t)
    return "\n".join(lines)


def _notify_digest_text(items):
    """多台域一轮里的变化合并成一条摘要：按 有问题 → 警告 → 恢复 分组。"""
    items = sorted(items, key=lambda x: (NOTIFY_REASON_ORDER.get(x["reason"], 9), x["name"]))
    n_err = len([i for i in items if i["reason"] == "error"])
    n_warn = len([i for i in items if i["reason"] == "warn"])
    n_rec = len([i for i in items if i["reason"] == "recovered"])
    parts = []
    if n_err:
        parts.append("%d 台有问题" % n_err)
    if n_warn:
        parts.append("%d 台警告" % n_warn)
    if n_rec:
        parts.append("%d 台恢复" % n_rec)
    lines = ["【FNVMac】巡检摘要：%s" % "、".join(parts)]
    shown = 0
    for it in items:
        mark = {"error": "✕", "warn": "!", "recovered": "✓"}[it["reason"]]
        lines.append("%s %s（%s）" % (mark, it["name"], level_word(it["level"])))
        if it["reason"] == "recovered":
            lines.append("   上一轮 %s → 现在 %s" % (level_word(it.get("prev_level") or "warn"),
                                                  level_word(it["level"])))
        for t in (it.get("issues") or [])[:3]:
            lines.append("   · " + t)
        shown += 1
        if len("\n".join(lines)) > NOTIFY_TEXT_MAX:
            break
    if shown < len(items):
        lines.append("…另有 %d 台未展开，详情看页面列表" % (len(items) - shown))
    return "\n".join(lines)[:NOTIFY_TEXT_MAX]


def notify_evaluate(results):
    """按「结论变化 / 新问题类型」决定发不发，返回实际发出的消息列表。

    抑制规则：
      * 同一台域、同一结论、同一批问题类型 → 只提醒一次（签名不变就不发）
      * 只在「新出现 error」「warn（可关）」「从坏变好」时发，正常→正常不发
      * 静默时段内除 error 外一律不发（allow_error_in_quiet=false 时连 error 也压）

    0.7.3：
      * 一轮里多台域同时变化 → 合并成一条「巡检摘要」，按 有问题/警告/恢复 分组
      * 静默期被压掉的结论留 muted，退出静默后的第一轮补发一条「静默期积压」摘要
      * 发送失败自动重试两次（退避），attempts 记进推送记录
    """
    cfg = notify_cfg_load()
    if not cfg.get("enabled") or not (cfg.get("channels") or []):
        return []
    state = _notify_state_load()
    now = int(time.time())
    quiet = _in_quiet(cfg, now)
    pending, out, changed = [], [], False
    for item in results:
        name, level = item["name"], item["level"]
        ids = item.get("check_ids") or []
        sig = level + "|" + ",".join(sorted(ids))
        prev = state["vms"].get(name) or {}
        if prev.get("sig") == sig:
            continue
        prev_level = prev.get("level") or ""
        prev_ids = set((prev.get("sig") or "").split("|")[-1].split(",")) - {""}
        reason = ""
        if level == "error":
            reason = "error"
        elif level == "warn" and cfg.get("notify_warn"):
            reason = "warn"
        elif prev_level in ("warn", "error") and level != "error":
            reason = "recovered"
        new_ids = [i for i in ids if i not in prev_ids]
        if reason and not new_ids and prev_level == level and reason != "recovered":
            continue
        if not reason:
            state["vms"][name] = {"sig": sig, "level": level, "t": now}
            changed = True
            continue
        if quiet and not (level == "error" and cfg.get("allow_error_in_quiet")):
            state["vms"][name] = {"sig": sig, "level": level, "t": now, "muted": True}
            changed = True
            continue
        pending.append({"name": name, "level": level, "reason": reason,
                        "prev_level": prev_level, "issues": item.get("issues") or [],
                        "sig": sig})
        state["vms"][name] = {"sig": sig, "level": level, "t": now,
                              "notified": now, "muted": False}
        changed = True
    # 静默期积压：退出静默后的第一轮补一条摘要（只列还「坏着」的域）
    if changed:
        # notify_send 内部已经落了推送日志；这里要重读再写，否则会把 log 覆盖回旧值
        fresh = _notify_state_load()
        fresh["vms"] = state.get("vms") or {}
        _notify_state_save(fresh)
    if pending:
        if len(pending) >= NOTIFY_DIGEST_MIN:
            level = "error" if any(p["reason"] == "error" for p in pending) else \
                ("warn" if any(p["reason"] == "warn" for p in pending) else "info")
            text = _notify_digest_text(pending)
            res = notify_send(text, "FNVMac 巡检摘要", level, "")
            one = {"vm": ",".join(p["name"] for p in pending), "level": level,
                   "digest": True, "count": len(pending),
                   "ok": res.get("ok"), "error": res.get("error") or "",
                   "channels": [c["channel"] for c in res.get("sent") or []]}
            out.append(one)
            for p in pending:
                out.append({"vm": p["name"], "level": p["level"], "reason": p["reason"],
                            "ok": res.get("ok"), "error": res.get("error") or "",
                            "digest": True, "channels": [c["channel"] for c in res.get("sent") or []]})
        else:
            for p in pending:
                text = _notify_item_text(p)
                head = "FNVMac " + {"error": "体检异常", "warn": "体检警告",
                                  "recovered": "已恢复"}[p["reason"]]
                res = notify_send(text, head, p["level"], p["name"])
                out.append({"vm": p["name"], "level": p["level"], "reason": p["reason"],
                            "ok": res.get("ok"), "error": res.get("error") or "",
                            "channels": [s["channel"] for s in res.get("sent") or []]})
            # 发完再写一次状态，把 notified 时间点补上
            fresh = _notify_state_load()
            vms = fresh.get("vms") or {}
            for p in pending:
                cur = vms.get(p["name"]) or {}
                cur["notified"] = int(time.time())
                vms[p["name"]] = cur
            fresh["vms"] = vms
            _notify_state_save(fresh)
    # 静默结束补发
    backlog = []
    fresh = _notify_state_load()
    for name, st in (fresh.get("vms") or {}).items():
        if st.get("muted"):
            backlog.append((name, st))
    if backlog and not quiet and cfg.get("quiet_digest"):
        lines = ["【FNVMac】静默期积压：%d 台在静默时段出过问题" % len(backlog)]
        for name, st in sorted(backlog)[:12]:
            lines.append("%s %s（%s）%s" % (
                {"error": "✕", "warn": "!", "ok": "✓"}.get(st.get("level") or "ok", "·"),
                name, level_word(st.get("level") or ""),
                "" if (st.get("level") or "") != "ok" else "，已恢复"))
        text = "\n".join(lines)[:NOTIFY_TEXT_MAX]
        res = notify_send(text, "FNVMac 静默期积压", "info",
                          ",".join(n for n, _st in backlog[:12]))
        out.append({"vm": ",".join(n for n, _ in backlog), "level": "info",
                    "reason": "quiet_digest", "count": len(backlog),
                    "ok": res.get("ok"), "error": res.get("error") or "",
                    "channels": [c["channel"] for c in res.get("sent") or []]})
        st2 = _notify_state_load()
        vms = st2.get("vms") or {}
        for name, _st in backlog:
            cur = vms.get(name) or {}
            cur["muted"] = False
            cur["digest_at"] = now
            vms[name] = cur
        st2["vms"] = vms
        _notify_state_save(st2)
    elif backlog and not cfg.get("quiet_digest"):
        # 关掉补发时，静默标记也要清，否则以后永远不补也不清
        st2 = _notify_state_load()
        vms = st2.get("vms") or {}
        for name, _st in backlog:
            if (vms.get(name) or {}).get("muted"):
                vms[name] = dict(vms[name])
                vms[name]["muted"] = False
        st2["vms"] = vms
        _notify_state_save(st2)
    return out


def level_word(level):
    return {"error": "有问题", "warn": "警告", "ok": "正常"}.get(level or "", level or "")


def notify_history(limit=20, offset=0, level="", vm_name=""):
    """0.7.3：推送记录分页查询，可按级别与域过滤（记录最多保留 200 条）。"""
    state = _notify_state_load()
    rows = []
    for e in state.get("log") or []:
        if level and (e.get("level") or "") != level:
            continue
        if vm_name:
            vm = e.get("vm") or ""
            if vm_name not in [v for v in vm.split(",") if v]:
                continue
        rows.append({"t": e.get("t"), "level": e.get("level"), "vm": e.get("vm"),
                     "text": e.get("text"), "results": e.get("results") or []})
    try:
        limit = int(limit or 20)
    except Exception:
        limit = 20
    try:
        offset = int(offset or 0)
    except Exception:
        offset = 0
    limit = max(1, min(limit, 100))
    offset = max(0, offset)
    return {"ok": True, "total": len(rows), "limit": limit, "offset": offset,
            "max_log": NOTIFY_LOG_MAX,
            "items": rows[offset:offset + limit]}


def notify_overview():
    cfg = notify_cfg_load()
    state = _notify_state_load()
    log = []
    for e in (state.get("log") or [])[:20]:
        log.append({"t": e.get("t"), "level": e.get("level"), "vm": e.get("vm"),
                    "text": e.get("text"), "results": e.get("results") or []})
    return {"ok": True, "config": cfg, "log": log,
            "quiet_now": _in_quiet(cfg),
            "kinds": list(NOTIFY_KINDS),
            "vms": state.get("vms") or {}}




# ---------- 0.7.4：虚拟机导入导出 ----------
# 设计取向：NAS 上的盘动辄几十 GB，不能靠浏览器上传。导出在后端把盘拍平成
# 独立镜像（qemu-img convert，可选 -c 压缩）再打成 tar.gz 落盘，页面上列出来
# 直接下载或删；导入从导出目录（或 /volN 下指定路径、或页面上传的小包）解包，
# 换名/换 UUID/换 MAC/换端口后 define 并登记到 managed.json。
EXPORT_CFG_NAME = "export_config.json"
GOLDEN_CFG_NAME = "golden_config.json"
EXPORT_DEFAULT = {"dir": "", "compress": True, "include_disks": True}
GOLDEN_DEFAULT = {"golden": "", "dir": ""}
EXPORT_FMT = "fnvm-export"
EXPORT_MAX_UPLOAD = 8 * 1024 ** 3
_EXPORT_CFG_CACHE = {"t": 0.0, "v": None}
_TRANSFER = {}
_TRANSFER_TTL = 1800


def _export_cfg_path():
    return os.path.join(PKG_VAR, EXPORT_CFG_NAME) if PKG_VAR else ""


# ---------- 黄金镜像默认配置（0.12.30） ----------
# 母机固化出的黄金 qcow2 落盘为默认黄金镜像，重启后派生卡片仍沿用；
# 落盘值优先于向导环境变量 DEFAULTS["golden"]。
def _golden_cfg_path():
    return os.path.join(PKG_VAR, GOLDEN_CFG_NAME) if PKG_VAR else ""


def golden_cfg_load():
    cfg = dict(GOLDEN_DEFAULT)
    path = _golden_cfg_path()
    if path and os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k in GOLDEN_DEFAULT:
                    if k in data:
                        cfg[k] = data[k]
        except Exception:
            pass
    return cfg


def golden_cfg_save(payload):
    cfg = golden_cfg_load()
    if "golden" in payload:
        g = str(payload.get("golden") or "").strip()
        if g and _safe_volume_path(g) is None:
            return {"ok": False, "error": "黄金镜像路径必须位于 /volN 数据卷下，且不能越界"}
        cfg["golden"] = g
    if "dir" in payload:
        d = str(payload.get("dir") or "").strip().rstrip("/")
        if d and _safe_volume_path(d) is None:
            return {"ok": False, "error": "黄金镜像目录必须位于 /volN 数据卷下，且不能越界"}
        cfg["dir"] = d
    path = _golden_cfg_path()
    if not path:
        return {"ok": False, "error": "应用数据目录不可用"}
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception as exc:
        return {"ok": False, "error": "写入黄金配置失败: %s" % exc}
    return {"ok": True, "config": cfg}


def _golden_default():
    """默认黄金镜像：落盘配置优先，回退向导环境变量。"""
    g = str(golden_cfg_load().get("golden") or "").strip()
    return g or DEFAULTS["golden"]


def _golden_dir_default():
    d = str(golden_cfg_load().get("dir") or "").strip().rstrip("/")
    return d or DEFAULTS["overlay_dir"]


def export_cfg_load():
    cfg = dict(EXPORT_DEFAULT)
    path = _export_cfg_path()
    if path and os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k in EXPORT_DEFAULT:
                    if k in data:
                        cfg[k] = data[k]
        except Exception:
            pass
    return cfg


def export_cfg_save(payload):
    cfg = export_cfg_load()
    if "dir" in payload:
        d = str(payload.get("dir") or "").strip().rstrip("/")
        if d and not SAFE_PATH.match(d):
            return {"ok": False, "error": "导出目录必须在 /volN 数据卷下"}
        cfg["dir"] = d
    for k in ("compress", "include_disks"):
        if k in payload:
            cfg[k] = bool(payload.get(k))
    path = _export_cfg_path()
    if not path:
        return {"ok": False, "error": "应用数据目录不可用"}
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception as exc:
        return {"ok": False, "error": "写入配置失败: %s" % exc}
    return {"ok": True, "config": cfg, "dir": export_dir(cfg)}


def export_dir(cfg=None):
    """导出目录：配置优先，否则落在应用数据目录下的 exports。"""
    cfg = cfg or export_cfg_load()
    d = str(cfg.get("dir") or "").strip().rstrip("/")
    if d and SAFE_PATH.match(d):
        return d
    return os.path.join(PKG_VAR, "exports") if PKG_VAR else ""


def _transfer_new(kind, name="", total=0):
    tid = uuid.uuid4().hex[:10]
    now = int(time.time())
    _TRANSFER[tid] = {"task": tid, "kind": kind, "name": name, "running": True,
                      "step": "", "index": 0, "total": total, "pct": 0,
                      "bytes_done": 0, "bytes_total": 0, "started": now,
                      "finished": 0, "error": "", "result": None, "steps": []}
    _transfer_gc()
    return tid


def _transfer_update(tid, **kw):
    job = _TRANSFER.get(tid)
    if not job:
        return
    job.update(kw)


def _transfer_step(tid, text):
    job = _TRANSFER.get(tid)
    if not job:
        return
    job["step"] = text
    job["steps"].append({"t": int(time.time()), "text": text})
    job["steps"] = job["steps"][-40:]


def _transfer_gc():
    now = time.time()
    for tid, job in list(_TRANSFER.items()):
        if not job.get("running") and now - (job.get("finished") or now) > _TRANSFER_TTL:
            _TRANSFER.pop(tid, None)


def transfer_status(tid=""):
    now = time.time()
    if tid:
        job = _TRANSFER.get(tid)
        if not job:
            return {"ok": False, "error": "任务不存在或已过期"}
        res = dict(job)
        res["ok"] = True
        if res.get("running"):
            res["elapsed"] = round(now - (res.get("started") or now), 1)
        return res
    jobs = sorted(_TRANSFER.values(), key=lambda x: x.get("started") or 0, reverse=True)
    return {"ok": True, "jobs": [dict(j) for j in jobs[:10]]}


def export_path(fname):
    """把页面传来的文件名收敛到导出目录里的普通文件，拒绝任何路径穿越。"""
    name = os.path.basename(str(fname or "").strip())
    if not name or name.startswith(".") or not re.match(r"^[A-Za-z0-9_\-. ]{1,120}$", name):
        return None
    d = export_dir()
    if not d:
        return None
    p = os.path.abspath(os.path.join(d, name))
    if not p.startswith(os.path.abspath(d) + os.sep):
        return None
    return p


_VOL_ROOT = re.compile(r"^/vol[1-9][0-9]*$")


def _browse_safe(dir_raw):
    """浏览用路径校验：卷根或白名单内普通目录，返回规范化路径；不合法返回 None。"""
    if not dir_raw:
        return ""
    ab = os.path.abspath(dir_raw)
    if _VOL_ROOT.match(ab):
        return ab if os.path.isdir(ab) else None
    return _safe_volume_path(ab)


def _browse_ext_ok(name, allowed):
    """按小写扩展名白名单匹配文件名；tar.gz 作为复合后缀单独识别。"""
    low = name.lower()
    for ext in allowed:
        ext = ext.lower().lstrip(".")
        if ext == "tar.gz":
            if low.endswith(".tar.gz"):
                return True
        elif low.endswith("." + ext):
            return True
    return False


def export_browse(dir_raw="", exts=None):
    """浏览 /volN 数据卷内目录，供点选已有文件。

    exts 为允许的文件扩展名白名单（小写，可含复合后缀 tar.gz）；缺省仅备份包 .tar.gz。
    """
    allowed = [str(x).strip() for x in (exts or []) if str(x).strip()] or ["tar.gz"]
    dir_raw = str(dir_raw or "").strip()
    if not dir_raw:
        roots = ["/vol%d" % n for n in range(1, 10)]
        dirs = [{"name": os.path.basename(r.rstrip("/")), "path": r}
                for r in roots if os.path.isdir(r)]
        return {"ok": True, "dir": "", "parent": "", "dirs": dirs, "files": []}
    safe = _browse_safe(dir_raw)
    if safe is None:
        return {"ok": False, "error": "路径不在 /volN 数据卷白名单或越界"}
    if not os.path.isdir(safe):
        return {"ok": False, "error": "目录不存在"}
    dirs, files, skipped = [], [], []
    try:
        for entry in sorted(os.scandir(safe), key=lambda e: e.name.lower()):
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir():
                    sp = _VOL_ROOT.match(entry.path) and entry.path or _safe_volume_path(entry.path)
                    if sp is not None and os.path.isdir(sp):
                        dirs.append({"name": entry.name, "path": sp})
                elif entry.is_file():
                    sp = _safe_volume_path(entry.path)
                    if sp is None:
                        continue
                    st = entry.stat()
                    item = {"name": entry.name, "path": sp,
                            "size": st.st_size, "human": human_size(st.st_size)}
                    if _browse_ext_ok(entry.name, allowed):
                        files.append(item)
                    else:
                        # 1.5.2：顺手回报被扩展名过滤掉的文件，避免用户以为文件不存在
                        skipped.append({"name": entry.name, "size": st.st_size,
                                        "human": human_size(st.st_size)})
            except OSError:
                continue
    except OSError as exc:
        return {"ok": False, "error": "读取目录失败: " + str(exc)[:120]}
    parent = os.path.dirname(safe.rstrip("/")) or ""
    return {"ok": True, "dir": safe, "parent": parent, "dirs": dirs,
            "files": files, "skipped": skipped[:50], "skipped_total": len(skipped)}


def _read_manifest(path, limit=512 * 1024):
    """从 tar.gz 里只取 fnvm-export.json（不解整个包）。

    流式 next() 逐成员遍历，命中清单立即返回；不用 getmembers()——
    gzip 流不可 seek，getmembers 会解压整包才能列全成员，整机大包会被拖死。
    """
    if not path or not os.path.isfile(path):
        return None, "包不存在"
    try:
        with tarfile.open(path, "r:gz") as tf:
            for m in tf:
                if m.name in ("fnvm-export.json", "./fnvm-export.json"):
                    if m.size > limit:
                        return None, "清单过大"
                    fh = tf.extractfile(m)
                    return json.loads(fh.read().decode("utf-8", "replace")), ""
    except Exception as exc:
        return None, str(exc)[:200]
    return None, "缺 fnvm-export.json"


def export_info(fname):
    """只读归档里的 fnvm-export.json，给列表补上域信息（不解整个包）。"""
    p = export_path(fname)
    info = {"file": os.path.basename(fname or ""), "manifest": None}
    if not p or not os.path.isfile(p):
        info["missing"] = True
        return info
    try:
        st = os.stat(p)
        info.update({"size": st.st_size, "human": human_size(st.st_size),
                     "mtime": int(st.st_mtime)})
    except OSError:
        pass
    man, err = _read_manifest(p)
    if err:
        info["error"] = err
    elif isinstance(man, dict):
        info["manifest"] = {
            "format": man.get("format"), "v": man.get("v"),
            "created": man.get("created"),
            "domain": (man.get("domain") or {}).get("name"),
            "files": len(man.get("files") or []),
            "size": man.get("size") or 0,
            "human": human_size(man.get("size") or 0),
            "compress": bool(man.get("compress")),
            "mode": man.get("mode"),
            "auto": bool(man.get("auto")),
        }
    return info


def export_list():
    d = export_dir()
    if not d:
        return {"ok": False, "error": "应用数据目录不可用"}
    try:
        os.makedirs(d, exist_ok=True)
    except Exception as exc:
        return {"ok": False, "error": "导出目录不可用: %s" % exc}
    files = []
    try:
        for fn in sorted(os.listdir(d)):
            if not fn.endswith(".tar.gz"):
                continue
            files.append(export_info(fn))
    except Exception as exc:
        return {"ok": False, "error": "读取导出目录失败: %s" % exc}
    total = sum((f.get("size") or 0) for f in files)
    usage = shutil.disk_usage(d)
    return {"ok": True, "dir": d, "files": files, "count": len(files),
            "total": total, "human_total": human_size(total),
            "free": usage.free, "human_free": human_size(usage.free),
            "config": export_cfg_load(),
            "max_upload": EXPORT_MAX_UPLOAD, "max_upload_human": human_size(EXPORT_MAX_UPLOAD)}


def export_delete(fname):
    p = export_path(fname)
    if not p or not os.path.isfile(p):
        return {"ok": False, "error": "导出文件不存在"}
    try:
        os.remove(p)
    except Exception as exc:
        return {"ok": False, "error": "删除失败: %s" % exc}
    return {"ok": True, "file": os.path.basename(p)}


def export_save_upload(fname, body_size, stream, limit=EXPORT_MAX_UPLOAD):
    """页面小包上传：流式写入导出目录，超限立刻停。"""
    d = export_dir()
    if not d:
        return {"ok": False, "error": "应用数据目录不可用"}
    name = os.path.basename(str(fname or "")).strip()
    if not name.endswith(".tar.gz") or not re.match(r"^[A-Za-z0-9_\-. ]{1,120}$", name):
        return {"ok": False, "error": "文件名必须是 *.tar.gz，且只含字母数字与 _ - . 空格"}
    if body_size and body_size > limit:
        return {"ok": False, "error": "包超过上限 %s" % human_size(limit)}
    os.makedirs(d, exist_ok=True)
    dst = os.path.join(d, name)
    if os.path.exists(dst):
        return {"ok": False, "error": "同名包已存在，先删掉再传"}
    tmp = dst + ".part"
    got = 0
    try:
        with open(tmp, "wb") as f:
            while True:
                chunk = stream.read(1024 * 512)
                if not chunk:
                    break
                got += len(chunk)
                if got > limit:
                    raise ValueError("包超过上限 %s" % human_size(limit))
                f.write(chunk)
            f.flush()
            os.fsync(f.fileno())
        if body_size and got != body_size:
            raise ValueError("收到 %d 字节，与声明的 %d 不一致" % (got, body_size))
        os.replace(tmp, dst)
    except Exception as exc:
        try:
            os.remove(tmp)
        except Exception:
            pass
        return {"ok": False, "error": "上传失败: %s" % exc}
    return {"ok": True, "file": name, "size": got, "human": human_size(got)}


def _json_bytes(obj):
    return json.dumps(obj, ensure_ascii=False, indent=2).encode("utf-8")


def _used_guest_ports():
    """扫全部域 XML，收集已占用的 VNC / 串口 TCP 端口，导入时避开。"""
    used = set()
    rc, out, _ = virsh(["list", "--all", "--name"], timeout=20)
    if rc != 0:
        return used
    for name in [x.strip() for x in (out or "").splitlines() if x.strip()]:
        if not SAFE_NAME.match(name):
            continue
        rc2, xml, _ = virsh(["dumpxml", name], timeout=15)
        if rc2 != 0 or "<domain" not in (xml or ""):
            continue
        for m in re.finditer(r"<graphics\b[^>]*\bport\s*=\s*['\"](\d+)['\"]", xml):
            used.add(int(m.group(1)))
        for m in re.finditer(r"<source\b[^>]*\bservice\s*=\s*['\"](\d+)['\"]", xml):
            used.add(int(m.group(1)))
    return used


def _pick_vnc_port(avoid):
    for p in range(5901, 6000):
        if p not in avoid and _port_free(p):
            return p
    return max(avoid) + 1 if avoid else 5901


def _pick_tcp_port(avoid):
    picks = _pick_ports(1, avoid=sorted(avoid), start=4600, end=4899)
    return picks[0] if picks else 4600


def _paths_used_by_others(exclude):
    """收集除 exclude 之外所有域引用的磁盘/NVRAM 绝对路径，覆盖导入时用来判定能不能动。"""
    used = set()
    rc, out, _ = virsh(["list", "--all", "--name"], timeout=20)
    if rc != 0:
        return used
    for name in [x.strip() for x in (out or "").splitlines() if x.strip()]:
        if not SAFE_NAME.match(name) or name == exclude:
            continue
        rc2, xml, _ = virsh(["dumpxml", name], timeout=15)
        if rc2 != 0 or "<domain" not in (xml or ""):
            continue
        for f in _source_files(xml):
            if f:
                used.add(os.path.abspath(f))
        m = re.search(r"<nvram\b[^>]*>\s*([^<]+?)\s*</nvram>", xml)
        if m:
            used.add(os.path.abspath(m.group(1)))
    return used


def _domain_running(name):
    rc, out, _ = virsh(["domstate", name], timeout=15)
    if rc != 0:
        return None
    text = (out or "").strip().lower()
    return not (text.startswith("shut") or text.startswith("关闭") or "not running" in text)


def vm_export(name, payload):
    """POST /api/vm/<n>/export：把域导出成 tar.gz（后台任务）。"""
    payload = payload or {}
    if not SAFE_NAME.match(name or ""):
        return {"ok": False, "error": "非法虚拟机名称"}
    rc, _, _ = virsh(["dominfo", name], timeout=15)
    if rc != 0:
        return {"ok": False, "error": "域不存在: " + name}
    mode = "config" if str(payload.get("mode") or "").lower() in ("config", "meta", "xml", "config-only") else "full"
    running = _domain_running(name)
    if mode == "full" and running:
        return {"ok": False, "error": "整机导出要求域处于关机状态（运行中直接读盘会得到不一致的镜像）"}
    cfg = export_cfg_load()
    if payload.get("dir"):
        cfg["dir"] = str(payload.get("dir") or "").strip().rstrip("/")
        if _safe_volume_path(cfg["dir"]) is None:
            return {"ok": False, "error": "导出目录必须在 /volN 数据卷下，且不能越界"}
        # 选定目录记为默认导出目录（保留既有压缩/含盘设置）；落盘失败不阻断本次导出
        export_cfg_save({"dir": cfg["dir"]})
    d = export_dir(cfg)
    if not d:
        return {"ok": False, "error": "导出目录不可用"}
    if payload.get("compress") is not None:
        compress = bool(payload.get("compress"))
    else:
        compress = bool(cfg.get("compress", True))
    tid = _transfer_new("export", name)
    auto = bool(payload.get("auto"))
    th = threading.Thread(target=_vm_export_work, name="fnvm-export",
                          args=(tid, name, mode, compress, d, auto), daemon=True)
    th.start()
    return {"ok": True, "task": tid, "mode": mode, "compress": compress, "dir": d, "auto": auto}


def _vm_export_work(tid, name, mode, compress, d, auto=False):
    job = _TRANSFER.get(tid)
    try:
        os.makedirs(d, exist_ok=True)
        xml = vm_xml(name)
        if xml is None:
            raise RuntimeError("读不到域 XML")
        files = _source_files(xml)
        nvram = ""
        m = re.search(r"<nvram\b[^>]*>\s*([^<]+?)\s*</nvram>", xml)
        if m:
            nvram = m.group(1)
        elif re.search(r"<nvram\b[^>]*\bfile\s*=", xml):
            m2 = re.search(r"<nvram\b[^>]*\bfile\s*=\s*['\"]([^'\"]+)['\"]", xml)
            if m2:
                nvram = m2.group(1)
        disks = [p for p in files if p and os.path.isfile(p)]
        missing = [p for p in files if p and not os.path.isfile(p)]
        if mode == "full" and missing:
            raise RuntimeError("有磁盘文件缺失，先修好再导出: " + "，".join(missing[:3]))
        expected = sum(os.path.getsize(p) for p in disks) if mode == "full" else 0
        if nvram and os.path.isfile(nvram):
            expected += os.path.getsize(nvram)
        _transfer_update(tid, total=len(disks) + 1, bytes_total=expected,
                         bytes_done=0, pct=0)
        tmp = tempfile.mkdtemp(dir=d, prefix=".exp-%s-" % tid)
        entries = []
        done = 0
        try:
            if mode == "full":
                ddir = os.path.join(tmp, "disks")
                os.makedirs(ddir, exist_ok=True)
                for i, src in enumerate(disks):
                    base = os.path.basename(src)
                    if src.endswith((".qcow2", ".qcow")):
                        out_name = "%02d-%s" % (i, base)
                        dst = os.path.join(ddir, out_name)
                        _transfer_step(tid, "拍平 %s" % base)
                        argv = [QEMU_IMG, "convert", "-O", "qcow2"]
                        if compress:
                            argv.append("-c")
                        argv += [src, dst]
                        rc, out, err = run_cmd(argv, timeout=6 * 3600)
                        if rc != 0:
                            raise RuntimeError("qemu-img convert 失败（%s）: %s" % (base, (err or out)[:200]))
                    else:
                        out_name = "%02d-%s" % (i, base)
                        dst = os.path.join(ddir, out_name)
                        _transfer_step(tid, "复制 %s" % base)
                        shutil.copyfile(src, dst)
                    size = os.path.getsize(dst)
                    entries.append({"kind": "disk", "path": src, "arc": "disks/" + out_name,
                                    "name": base, "size": size, "format": "qcow2" if out_name.endswith(".qcow2") else "",
                                    "origin_size": os.path.getsize(src)})
                    done += os.path.getsize(src)
                    _transfer_update(tid, index=i + 1, bytes_done=done,
                                     pct=int(min(99, done * 100.0 / max(1, expected))))
            if nvram and os.path.isfile(nvram):
                ndir = os.path.join(tmp, "nvram")
                os.makedirs(ndir, exist_ok=True)
                nb = os.path.basename(nvram)
                shutil.copyfile(nvram, os.path.join(ndir, nb))
                entries.append({"kind": "nvram", "path": nvram, "arc": "nvram/" + nb,
                                "name": nb, "size": os.path.getsize(nvram)})
            Path(os.path.join(tmp, "domain.xml")).write_text(xml, encoding="utf-8")
            man = {"format": EXPORT_FMT, "v": 1, "created": int(time.time()),
                   "fnvm": VERSION, "mode": mode, "compress": bool(compress), "auto": bool(auto),
                   "domain": {"name": name, "uuid": (re.search(r"<uuid>\s*([^<]+?)\s*</uuid>", xml) or [None, ""])[1] if re.search(r"<uuid>", xml) else "",
                              "memory": (re.search(r"<memory[^>]*>\s*(\d+)", xml) or [None, ""])[1] if re.search(r"<memory", xml) else "",
                              "vcpu": (re.search(r"<vcpu[^>]*>\s*(\d+)", xml) or [None, ""])[1] if re.search(r"<vcpu", xml) else ""},
                   "files": entries, "size": sum(e.get("size") or 0 for e in entries),
                   "note": "整机导出的磁盘已拍平为独立镜像，不依赖原来的后备文件。"}
            Path(os.path.join(tmp, "fnvm-export.json")).write_bytes(_json_bytes(man))
            stamp = time.strftime("%Y%m%d-%H%M%S")
            # 同一秒里连导两个包（先仅配置再整机）会撞名互相覆盖，加短哈希
            out_path = os.path.join(d, "%s-%s-%s.tar.gz" % (name, stamp, uuid.uuid4().hex[:4]))
            _transfer_step(tid, "打包 tar.gz")
            with tarfile.open(out_path, "w:gz") as tf:
                tf.add(os.path.join(tmp, "fnvm-export.json"), arcname="fnvm-export.json")
                tf.add(os.path.join(tmp, "domain.xml"), arcname="domain.xml")
                for e in entries:
                    tf.add(os.path.join(tmp, e["arc"]), arcname=e["arc"])
            size = os.path.getsize(out_path)
            _transfer_update(tid, running=False, finished=int(time.time()), pct=100,
                             current="", error="",
                             result={"ok": True, "file": os.path.basename(out_path),
                                     "path": out_path, "size": size,
                                     "human": human_size(size),
                                     "mode": mode, "compress": bool(compress),
                                     "disks": len([e for e in entries if e["kind"] == "disk"]),
                                     "packed_from": expected,
                                     "human_packed_from": human_size(expected)})
            _transfer_step(tid, "完成：%s（%s）" % (os.path.basename(out_path), human_size(size)))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    except Exception as exc:
        log("export %s failed: %s" % (name, exc))
        _transfer_update(tid, running=False, finished=int(time.time()), error=str(exc)[:400])
        _transfer_step(tid, "失败：%s" % str(exc)[:200])


def _tar_member_ok(member, root):
    name = member.name
    if not name or name.startswith("/") or ".." in name.split("/"):
        return False
    if member.issym() or member.islnk() or member.isdev():
        return False
    target = os.path.abspath(os.path.join(root, name))
    return target.startswith(os.path.abspath(root) + os.sep)


def export_preview(fname, want_name="", outdir=""):
    """GET /api/exports/preview：选包先看清里面是什么、要不要空间、名字冲不冲突。"""
    p, perr = _resolve_bundle_file(fname)
    if perr or not p or not os.path.isfile(p):
        return {"ok": False, "error": perr or "导出包不存在: " + str(fname or "")}
    man, merr = _read_manifest(p)
    if merr:
        return {"ok": False, "error": "包读取失败: " + merr}
    if not isinstance(man, dict) or man.get("format") != EXPORT_FMT:
        return {"ok": False, "error": "不是 fnvm 导出的包（缺 fnvm-export.json）"}
    dom = man.get("domain") or {}
    files = man.get("files") or []
    disks = [{"name": e.get("name") or os.path.basename(e.get("arc") or ""),
              "size": int(e.get("size") or 0),
              "human": human_size(int(e.get("size") or 0)),
              "origin": int(e.get("origin_size") or 0),
              "human_origin": human_size(int(e.get("origin_size") or 0)),
              "format": e.get("format") or ""}
             for e in files if e.get("kind") == "disk"]
    need = int(man.get("size") or 0)
    src = str(dom.get("name") or "")
    name = str(want_name or "").strip()
    if not name:
        base = re.sub(r"[^A-Za-z0-9_.-]", "-", src or "imported")
        name = (base + "-import")[:64]
    target = str(outdir or "").strip().rstrip("/") or export_dir()
    exists = virsh(["dominfo", name], timeout=15)[0] == 0 if SAFE_NAME.match(name) else False
    try:
        free = shutil.disk_usage(target if os.path.isdir(target) else os.path.dirname(target) or "/").free
    except Exception:
        free = 0
    try:
        mode = export_cfg_load()
        free_exp = shutil.disk_usage(export_dir(mode) or "/").free
    except Exception:
        free_exp = 0
    return {"ok": True, "file": os.path.basename(p), "size": os.path.getsize(p),
            "human": human_size(os.path.getsize(p)),
            "mode": man.get("mode") or "", "compress": bool(man.get("compress")),
            "created": int(man.get("created") or 0),
            "created_text": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(man.get("created") or 0))),
            "fnvm": man.get("fnvm") or "", "source": src,
            "uuid": dom.get("uuid") or "", "memory": dom.get("memory") or "",
            "vcpu": dom.get("vcpu") or "", "disks": disks, "disk_count": len(disks),
            "nvram": any(e.get("kind") == "nvram" for e in files),
            "total": need, "human_total": human_size(need),
            "need": int(need * 1.1), "human_need": human_size(int(need * 1.1)),
            "target": target, "free": free, "human_free": human_size(free),
            "space_ok": (not need) or (not free) or free >= need * 1.1,
            "name": name, "exists": bool(exists),
            "free_export": free_exp, "human_free_export": human_size(free_exp),
            "note": man.get("note") or ""}


EXPORT_SCHED_NAME = "export_schedule.json"
EXPORT_SCHED_STATE_NAME = "export_schedule_state.json"
EXPORT_SCHED_DEFAULT = {"enabled": False, "hours": 24, "mode": "config",
                        "names": [], "keep": 7, "compress": True}
_SCHED_LOCK = threading.Lock()
_SCHED_NEXT = {"at": 0.0, "last": 0, "started": False, "running": False, "result": ""}


def export_sched_path():
    return os.path.join(PKG_VAR, EXPORT_SCHED_NAME)


def export_sched_load():
    cfg = json.loads(json.dumps(EXPORT_SCHED_DEFAULT))
    try:
        raw = json.loads(Path(export_sched_path()).read_text(encoding="utf-8"))
    except Exception:
        return cfg
    if isinstance(raw, dict):
        for k, v in raw.items():
            if k in cfg and v is not None:
                cfg[k] = v
    try:
        cfg["hours"] = max(1, min(168, int(cfg.get("hours") or 24)))
    except Exception:
        cfg["hours"] = 24
    try:
        cfg["keep"] = max(0, min(60, int(cfg.get("keep") or 0)))
    except Exception:
        cfg["keep"] = 7
    cfg["mode"] = "full" if str(cfg.get("mode")).lower() in ("full", "all") else "config"
    cfg["enabled"] = bool(cfg.get("enabled"))
    cfg["compress"] = bool(cfg.get("compress", True))
    names = cfg.get("names")
    cfg["names"] = [n for n in names if SAFE_NAME.match(n)] if isinstance(names, list) else []
    return cfg


def export_sched_save(payload):
    cfg = export_sched_load()
    payload = payload or {}
    for k in ("enabled", "compress"):
        if k in payload:
            cfg[k] = bool(payload.get(k))
    if "mode" in payload:
        cfg["mode"] = "full" if str(payload.get("mode")).lower() in ("full", "all") else "config"
    if "hours" in payload:
        try:
            hv = int(payload.get("hours"))
        except Exception:
            return {"ok": False, "error": "间隔必须是 1-168 小时的整数"}
        if not 1 <= hv <= 168:
            return {"ok": False, "error": "间隔必须在 1-168 小时之间"}
        cfg["hours"] = hv
    if "keep" in payload:
        try:
            kv = int(payload.get("keep"))
        except Exception:
            return {"ok": False, "error": "保留份数必须是 0-60 的整数（0 = 不清理）"}
        if not 0 <= kv <= 60:
            return {"ok": False, "error": "保留份数必须在 0-60 之间（0 = 不清理）"}
        cfg["keep"] = kv
    if "names" in payload:
        raw = payload.get("names") or []
        if isinstance(raw, str):
            raw = [x for x in re.split(r"[,\s]+", raw) if x]
        bad = [n for n in raw if not SAFE_NAME.match(str(n))]
        if bad:
            return {"ok": False, "error": "域名不合法: " + "，".join(bad[:3])}
        cfg["names"] = list(dict.fromkeys(str(n) for n in raw))
    try:
        os.makedirs(PKG_VAR, exist_ok=True)
        Path(export_sched_path()).write_bytes(_json_bytes(cfg))
    except Exception as exc:
        return {"ok": False, "error": "保存失败: %s" % exc}
    with _SCHED_LOCK:
        _SCHED_NEXT["at"] = (time.time() + cfg["hours"] * 3600) if cfg["enabled"] else 0.0
    return {"ok": True, "config": cfg}


def export_sched_targets(cfg):
    want = cfg.get("names") or []
    rc, out, _ = virsh(["list", "--all", "--name"], timeout=20)
    names = [x.strip() for x in (out or "").splitlines() if x.strip()]
    names = [n for n in names if SAFE_NAME.match(n)]
    if want:
        return [n for n in names if n in want]
    mg = managed_load().get("domains") or {}
    picked = [n for n in names if n in mg] or names
    return picked


def export_prune(cfg, keep=None):
    """按域保留最近 N 个「导出计划产生的同模式包」，更老的删掉。"""
    keep = cfg.get("keep") if keep is None else keep
    keep = int(keep or 0)
    if keep <= 0:
        return {"ok": True, "removed": [], "kept": 0}
    d = export_dir()
    if not d or not os.path.isdir(d):
        return {"ok": True, "removed": [], "kept": 0}
    # 只清理「定时导出产生的」同模式包（清单里 auto=true），手工导出的不碰
    groups = {}
    for fn in sorted(os.listdir(d)):
        if not fn.endswith(".tar.gz"):
            continue
        info = export_info(fn)
        man = info.get("manifest") or {}
        if not man.get("auto"):
            continue
        if (man.get("mode") or "") != cfg.get("mode"):
            continue
        groups.setdefault(_man_domain_name(man) or fn, []).append((info.get("mtime") or 0, fn))
    removed = []
    for dom, items in groups.items():
        items.sort(reverse=True)
        for _, fn in items[keep:]:
            try:
                os.remove(os.path.join(d, fn))
                removed.append(fn)
            except Exception:
                pass
    return {"ok": True, "removed": removed, "kept": keep}


def _export_sched_state():
    st = {"last": 0, "next": 0.0, "running": False, "result": "", "history": []}
    try:
        raw = json.loads(Path(os.path.join(PKG_VAR, EXPORT_SCHED_STATE_NAME)).read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            st.update({k: raw.get(k, st[k]) for k in st})
    except Exception:
        pass
    st["history"] = (st.get("history") or [])[-10:]
    return st


def _export_sched_state_save(**kw):
    st = _export_sched_state()
    st.update(kw)
    st["history"] = (st.get("history") or [])[-10:]
    try:
        os.makedirs(PKG_VAR, exist_ok=True)
        Path(os.path.join(PKG_VAR, EXPORT_SCHED_STATE_NAME)).write_bytes(_json_bytes(st))
    except Exception:
        pass
    return st


def export_sched_status():
    cfg = export_sched_load()
    st = _export_sched_state()
    with _SCHED_LOCK:
        nxt = _SCHED_NEXT["at"]
        running = bool(_SCHED_NEXT["running"])
    return {"ok": True, "config": cfg, "last": int(st.get("last") or 0),
            "next": int(nxt), "running": running,
            "targets": export_sched_targets(cfg),
            "result": st.get("result") or "", "history": st.get("history") or []}


def export_sched_run(trigger="manual"):
    """后台串行导出：整机模式下跳过运行中的域，完成后按 keep 清理。"""
    cfg = export_sched_load()
    names = export_sched_targets(cfg)
    with _SCHED_LOCK:
        if _SCHED_NEXT["running"]:
            return {"ok": False, "error": "上一轮导出还没结束"}
        _SCHED_NEXT["running"] = True
    started = int(time.time())

    def _work():
        lines, ok_n, skip_n, fail_n = [], 0, 0, 0
        try:
            for name in names:
                try:
                    if cfg["mode"] == "full" and _domain_running(name):
                        skip_n += 1
                        lines.append("%s：运行中，整机导出跳过" % name)
                        continue
                    r = vm_export(name, {"mode": cfg["mode"], "compress": cfg["compress"],
                                         "auto": True})
                    if not r.get("ok"):
                        fail_n += 1
                        lines.append("%s：%s" % (name, r.get("error") or "提交失败"))
                        continue
                    tid = r["task"]
                    deadline = time.time() + 6 * 3600
                    while time.time() < deadline:
                        time.sleep(1.0)
                        job = _TRANSFER.get(tid) or {}
                        if not job.get("running"):
                            break
                    if job.get("error"):
                        fail_n += 1
                        lines.append("%s：%s" % (name, job.get("error")))
                    else:
                        f = (job.get("result") or {}).get("file") or ""
                        ok_n += 1
                        lines.append("%s：%s" % (name, f or "完成"))
                except Exception as exc:
                    fail_n += 1
                    lines.append("%s：%s" % (name, str(exc)[:120]))
            pr = export_prune(cfg)
            if pr.get("removed"):
                lines.append("按保留 %d 份清理了 %d 个旧包" % (cfg.get("keep") or 0, len(pr["removed"])))
            text = "；".join(lines) if lines else "没有可导出的域"
            _export_sched_state_save(last=started, result=text,
                                     history=([{"t": started, "trigger": trigger, "ok": ok_n,
                                                "skip": skip_n, "fail": fail_n, "text": text}]
                                              + _export_sched_state().get("history") or [])[-10:])
        finally:
            with _SCHED_LOCK:
                _SCHED_NEXT["running"] = False
                _SCHED_NEXT["last"] = started
                _SCHED_NEXT["at"] = time.time() + cfg["hours"] * 3600

    threading.Thread(target=_work, name="fnvm-export-sched", daemon=True).start()
    return {"ok": True, "targets": names, "trigger": trigger}


def export_sched_loop():
    while True:
        try:
            time.sleep(20)
            cfg = export_sched_load()
            with _SCHED_LOCK:
                if not cfg["enabled"]:
                    _SCHED_NEXT["at"] = 0.0
                    continue
                at = _SCHED_NEXT["at"] or 0
                busy = _SCHED_NEXT["running"]
            if busy:
                continue
            if at and time.time() < at:
                continue
            export_sched_run("auto")
        except Exception:
            time.sleep(60)


def export_sched_loop_start():
    with _SCHED_LOCK:
        if _SCHED_NEXT["started"]:
            return False
        _SCHED_NEXT["started"] = True
        cfg = export_sched_load()
        _SCHED_NEXT["at"] = (time.time() + cfg["hours"] * 3600) if cfg["enabled"] else 0.0
    threading.Thread(target=export_sched_loop, name="fnvm-export-sched-loop", daemon=True).start()
    return True


def _resolve_bundle_file(raw):
    """定位导入包：导出目录里的文件名，或 /volN 下明确的 .tar.gz 绝对路径。返回 (path, err)。"""
    raw = str(raw or "").strip()
    if not raw:
        return None, "缺少要导入的包（先选一个导出文件或填 NAS 路径）"
    if "/" in raw:
        p = _safe_volume_path(raw, must_file=True)
        if p is None or not p.endswith(".tar.gz"):
            return None, "路径必须是 /volN 数据卷下的 .tar.gz"
        return p, ""
    p = export_path(raw)
    if not p or not os.path.isfile(p):
        return None, "导出目录里没有这个包: " + raw
    return p, ""


def _man_domain_name(man):
    """manifest 的 domain 字段可能是 dict（{name, uuid}，现行格式）或旧版字符串，统一取出域名字符串。"""
    d = (man or {}).get("domain")
    if isinstance(d, dict):
        return str(d.get("name") or "")
    return str(d or "")


def _bundle_from_payload(payload):
    """定位导入包：导出目录里的文件名，或 /volN 下明确路径。"""
    return _resolve_bundle_file(str(payload.get("file") or ""))


def vm_import(payload):
    """POST /api/vm/import：解包 → 换名换设备 → define → 登记（后台任务）。"""
    payload = payload or {}
    path, err = _bundle_from_payload(payload)
    if err:
        return {"ok": False, "error": err}
    man, merr = _read_manifest(path)
    if merr:
        return {"ok": False, "error": "包读取失败: " + merr}
    if not isinstance(man, dict) or man.get("format") != EXPORT_FMT:
        return {"ok": False, "error": "不是 fnvm 导出的包（缺 fnvm-export.json）"}
    src_name = _man_domain_name(man)
    want = str(payload.get("name") or "").strip()
    if not want:
        base = re.sub(r"[^A-Za-z0-9_.-]", "-", src_name or "imported")
        want = (base + "-import")[:64]
    if not SAFE_NAME.match(want):
        return {"ok": False, "error": "非法新域名称（仅允许字母数字 _ . -，1-64 位）"}
    raw_outdir = str(payload.get("outdir") or "").strip().rstrip("/")
    # 留空时默认落到应用数据目录（导出包所在目录），避免小白必须先选磁盘目录
    if raw_outdir:
        if _safe_volume_path(raw_outdir) is None:
            return {"ok": False, "error": "输出目录必须在 /volN 数据卷下，且不能越界"}
        outdir = os.path.abspath(raw_outdir)
    else:
        outdir = export_dir()
    rc, _, _ = virsh(["dominfo", want], timeout=15)
    backup = ""
    allow_overwrite = set()
    if rc == 0:
        if not payload.get("replace"):
            return {"ok": False, "error": "域 %s 已存在，换个名字，或勾选「覆盖同名域」再导" % want}
        if _domain_running(want):
            return {"ok": False, "error": "同名域 %s 正在运行，覆盖前先关机" % want}
        rc2, old_xml, err2 = virsh(["dumpxml", want], timeout=20)
        if rc2 != 0 or "<domain" not in (old_xml or ""):
            return {"ok": False, "error": "读不到旧域 XML，拒绝覆盖: " + (err2 or "")[:120]}
        bdir = os.path.join(export_dir(), ".backups")
        try:
            os.makedirs(bdir, exist_ok=True)
            backup = os.path.join(bdir, "%s-%s.xml" % (want, time.strftime("%Y%m%d-%H%M%S")))
            Path(backup).write_text(old_xml, encoding="utf-8")
        except Exception as exc:
            return {"ok": False, "error": "旧域 XML 备份失败，拒绝覆盖: %s" % exc}
        # 旧域自己的盘/固件允许覆盖，别的文件一律不许动
        for f in _source_files(old_xml or ""):
            if f:
                allow_overwrite.add(os.path.abspath(f))
        # 被替换域自己名下、且没被别的域引用的盘也允许覆盖（旧 XML 读不全时靠这条兜底）
        others = _paths_used_by_others(want)
        try:
            for fn in os.listdir(outdir or "."):
                if not fn.startswith(want + "-"):
                    continue
                full = os.path.abspath(os.path.join(outdir, fn))
                if full not in others:
                    allow_overwrite.add(full)
        except Exception:
            pass
        m_nv = re.search(r"<nvram\b[^>]*>\s*([^<]+?)\s*</nvram>", old_xml or "")
        if m_nv:
            allow_overwrite.add(os.path.abspath(m_nv.group(1)))
        rc3, out3, err3 = virsh(["undefine", want], timeout=60)
        if rc3 != 0:
            return {"ok": False, "error": "旧域 undefine 失败: " + (err3 or out3)[:160]}
    need = int(man.get("size") or 0)
    try:
        free = shutil.disk_usage(outdir if os.path.isdir(outdir) else os.path.dirname(outdir) or "/").free
    except Exception:
        free = 0
    if need and free and free < need * 1.1:
        return {"ok": False, "error": "目标卷可用 %s，包解压需要约 %s，空间不够"
                % (human_size(free), human_size(need * 1.1))}
    tid = _transfer_new("import", want)
    th = threading.Thread(target=_vm_import_work, name="fnvm-import",
                          args=(tid, path, want, outdir, bool(payload.get("start")),
                                allow_overwrite), daemon=True)
    th.start()
    return {"ok": True, "task": tid, "name": want, "outdir": outdir,
            "replaced": bool(backup), "backup": backup}


def _vm_import_work(tid, path, name, outdir, start, allow_overwrite=None):
    tmp = ""
    moved = []
    allow = set(allow_overwrite or ())
    try:
        xml_root = export_dir() or os.path.dirname(path)
        os.makedirs(xml_root, exist_ok=True)
        tmp = tempfile.mkdtemp(dir=xml_root, prefix=".imp-%s-" % tid)
        _transfer_step(tid, "解包 %s" % os.path.basename(path))
        with tarfile.open(path, "r:gz") as tf:
            members = [m for m in tf.getmembers() if not m.isdir()]
            bad = [m.name for m in members if not _tar_member_ok(m, tmp)]
            if bad:
                raise RuntimeError("包里有不安全的路径，已拒绝: " + "，".join(bad[:3]))
            total = sum(m.size for m in members)
            _transfer_update(tid, total=len(members), bytes_total=total, bytes_done=0, pct=0)
            done = 0
            for i, m in enumerate(members):
                _transfer_step(tid, "解出 %s" % os.path.basename(m.name))
                tf.extract(m, tmp, filter="data") if hasattr(tarfile, "data_filter") else tf.extract(m, tmp)
                done += m.size
                _transfer_update(tid, index=i + 1, bytes_done=done,
                                 pct=int(min(60, done * 60.0 / max(1, total))))
        mpath = os.path.join(tmp, "fnvm-export.json")
        xpath = os.path.join(tmp, "domain.xml")
        if not os.path.isfile(mpath) or not os.path.isfile(xpath):
            raise RuntimeError("包里缺 fnvm-export.json 或 domain.xml")
        man = json.loads(Path(mpath).read_text(encoding="utf-8"))
        if man.get("format") != EXPORT_FMT:
            raise RuntimeError("不是 fnvm 导出的包")
        src_xml = Path(xpath).read_text(encoding="utf-8")
        if "<domain" not in src_xml:
            raise RuntimeError("domain.xml 内容不合法")
        entries = man.get("files") or []
        disk_entries = [e for e in entries if e.get("kind") == "disk"]
        nvram_entry = next((e for e in entries if e.get("kind") == "nvram"), None)
        _transfer_step(tid, "检查目标目录 %s" % outdir)
        os.makedirs(outdir, exist_ok=True)
        disk_map = {}
        planned = []
        for e in disk_entries:
            base = os.path.basename(e.get("arc") or e.get("name") or "")
            if not base or not re.match(r"^[A-Za-z0-9_.\- ]{1,120}$", base):
                raise RuntimeError("包里的磁盘名不合法: %s" % base)
            dst = os.path.join(outdir, "%s-%s" % (name, base))
            if not SAFE_PATH.match(dst):
                raise RuntimeError("目标路径非法: " + dst)
            if os.path.exists(dst) and os.path.abspath(dst) not in allow:
                raise RuntimeError("目标文件已存在: " + dst)
            planned.append((os.path.join(tmp, e["arc"]), dst))
            if e.get("path"):
                disk_map[e["path"]] = dst
        nvram_dst = ""
        if nvram_entry:
            nb = os.path.basename(nvram_entry.get("arc") or "VARS.fd")
            nvram_dst = os.path.join(outdir, "%s-%s" % (name, nb))
            if not SAFE_PATH.match(nvram_dst):
                raise RuntimeError("NVRAM 目标路径非法")
            if os.path.exists(nvram_dst) and os.path.abspath(nvram_dst) not in allow:
                raise RuntimeError("目标文件已存在: " + nvram_dst)
            planned.append((os.path.join(tmp, nvram_entry["arc"]), nvram_dst))
        _transfer_step(tid, "落盘镜像（%d 块）" % len(planned))
        for i, (src, dst) in enumerate(planned):
            if not os.path.isfile(src):
                raise RuntimeError("包里缺文件: " + os.path.basename(src))
            if os.path.abspath(dst) in allow and os.path.exists(dst):
                os.replace(src, dst)   # 覆盖同名域时替换旧盘
            else:
                shutil.move(src, dst)
            moved.append(dst)
            _transfer_update(tid, pct=60 + int((i + 1) * 20.0 / max(1, len(planned))))
        used = _used_guest_ports()
        vnc_port = _pick_vnc_port(used)
        serial_port = _pick_tcp_port(used)
        src_ports = re.findall(r"hostfwd=tcp:0\.0\.0\.0:(\d+)", src_xml)
        fwd_ports = _pick_ports(len(src_ports), avoid=src_ports + [vnc_port, serial_port]) if src_ports else []
        ctx = {"name": name, "uuid": str(uuid.uuid4()), "mac": _rand_mac(),
               "golden": "", "overlay": "", "disk_map": disk_map,
               "nvram": nvram_dst, "vnc_port": vnc_port, "serial_port": serial_port,
               "hostfwd_ports": fwd_ports}
        new_xml = derive_domain_xml(src_xml, ctx)
        if not re.search(r"<name>\s*%s\s*</name>" % re.escape(name), new_xml):
            raise RuntimeError("改写后的 XML 名称与目标不一致")
        xml_path = os.path.join(outdir, name + ".xml")
        if not SAFE_PATH.match(xml_path):
            raise RuntimeError("XML 输出路径非法")
        Path(xml_path).write_text(new_xml, encoding="utf-8")
        _transfer_step(tid, "virsh define")
        rc, out, err = virsh(["define", xml_path], timeout=60)
        if rc != 0:
            raise RuntimeError("virsh define 失败: " + (err or out))
        managed_mark(name, "import")
        _transfer_update(tid, pct=95)
        started = False
        if start:
            _transfer_step(tid, "启动域")
            rc2, out2, err2 = virsh(["start", name], timeout=90)
            started = rc2 == 0
            if not started:
                _transfer_step(tid, "启动失败（域已建好）: " + (err2 or out2)[:160])
        result = {"ok": True, "name": name, "xml": xml_path,
                  "disks": [d for _, d in planned], "vnc_port": vnc_port,
                  "serial_port": serial_port, "started": started,
                  "source": _man_domain_name(man),
                  "define_output": (out or err or "").strip()[:300]}
        _transfer_update(tid, running=False, finished=int(time.time()), pct=100,
                         error="", result=result)
        _transfer_step(tid, "完成：%s（VNC %d / 串口 %d）" % (name, vnc_port, serial_port))
        _DISK_CACHE.pop(name, None)
    except Exception as exc:
        log("import %s failed: %s" % (name, exc))
        for p in moved:
            try:
                os.remove(p)
            except Exception:
                pass
        _transfer_update(tid, running=False, finished=int(time.time()), error=str(exc)[:400])
        _transfer_step(tid, "失败：%s" % str(exc)[:200])
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)


def vm_set_xml(name, xml):
    """保存用户编辑的 XML：先备份原定义，再 virsh define 更新。"""
    if not SAFE_NAME.match(name or ""):
        return {"ok": False, "error": "非法虚拟机名称"}
    if not isinstance(xml, str) or len(xml.encode("utf-8")) > XML_MAX_BYTES:
        return {"ok": False, "error": "XML 为空或超过 512KB"}
    if "<domain" not in xml or "</domain>" not in xml:
        return {"ok": False, "error": "内容不是合法的 domain XML"}
    m = re.search(r"<name>\s*([^<]*?)\s*</name>", xml)
    if not m or m.group(1) != name:
        return {"ok": False, "error": "XML 中的 <name> 必须与目标域一致"}
    if not PKG_VAR or not os.path.isdir(PKG_VAR):
        return {"ok": False, "error": "应用数据目录不可用"}
    old = vm_xml(name)
    if old is None:
        return {"ok": False, "error": "读取原域定义失败"}
    try:
        Path(os.path.join(PKG_VAR, "%s-before-edit.xml" % name)).write_text(old, encoding="utf-8")
        path = os.path.join(PKG_VAR, "%s-edit.xml" % name)
        Path(path).write_text(xml, encoding="utf-8")
    except Exception as exc:
        return {"ok": False, "error": "写入 XML 失败: " + str(exc)}
    rc, out, err = virsh(["define", path], timeout=60)
    return {"ok": rc == 0, "output": out or err,
            "note": "定义已更新；运行中的域需重启后生效。原定义备份在应用数据目录。"}


# ---------- 内置 WebSocket → VNC TCP 代理（免 websockify 依赖） ----------
def _ws_frame_send(wfile, data, opcode=2):
    n = len(data)
    if n < 126:
        head = bytes([0x80 | opcode, n])
    elif n < 65536:
        head = bytes([0x80 | opcode, 126]) + struct.pack("!H", n)
    else:
        head = bytes([0x80 | opcode, 127]) + struct.pack("!Q", n)
    wfile.write(head + data)
    wfile.flush()


def _ws_frame_recv(rfile):
    b = rfile.read(2)
    if len(b) < 2:
        return None, b""
    b1, b2 = b[0], b[1]
    opcode = b1 & 0x0F
    n = b2 & 0x7F
    if n == 126:
        n = struct.unpack("!H", rfile.read(2))[0]
    elif n == 127:
        n = struct.unpack("!Q", rfile.read(8))[0]
    mask = rfile.read(4) if b2 & 0x80 else None
    data = b""
    while len(data) < n:
        chunk = rfile.read(n - len(data))
        if not chunk:
            return None, b""
        data += chunk
    if mask:
        data = bytes(c ^ mask[i % 4] for i, c in enumerate(data))
    return opcode, data


def console_port_for(name):
    """从域 XML 解析 VNC 端口，仅放行 5900-5999。"""
    t = console_target_for(name)
    return t["port"] if t and t["kind"] == "tcp" else None


def console_target_for(name):
    """解析域的 VNC 端点。

    飞牛官方「虚拟机工作站」创建的域不用 TCP 端口，而是
    <graphics type='vnc' socket='/var/run/vms/<域>.vnc.sock'> + <listen type='socket'>；
    fnvm 自己 define 的域才用 port。两种都要支持，否则官方 VM 的控制台连不上。
    返回 {"kind":"tcp","port":5902} / {"kind":"unix","path":"/var/run/vms/x.vnc.sock"} / None。
    """
    xml = vm_xml(name)
    if xml is None:
        return None
    m = re.search(r"<graphics[^>]*\btype=['\"]vnc['\"][^>]*\bsocket=['\"]([^'\"]+)['\"]", xml, flags=re.S) \
        or re.search(r"<graphics[^>]*\bsocket=['\"]([^'\"]+)['\"][^>]*\btype=['\"]vnc['\"]", xml, flags=re.S)
    if m:
        path = m.group(1)
        # 只放行 libvirt/qemu 自己的 unix socket 目录，避免任意本地套接字被代理
        roots = [r.rstrip("/") for r in _env("vnc_socket_roots", "/var/run:/run").split(":") if r.strip()]
        if re.search(r"[\x00-\x1f]", path) or not path.endswith(".sock") or \
                not any(path.startswith(r + "/") for r in roots):
            return None
        return {"kind": "unix", "path": path}
    m = re.search(r"<graphics[^>]*\btype=['\"]vnc['\"][^>]*\bport=['\"](\d+)['\"]", xml, flags=re.S)
    if not m:
        m = re.search(r"<graphics[^>]*\bport=['\"](\d+)['\"][^>]*\btype=['\"]vnc['\"]", xml, flags=re.S)
    if not m:
        return None
    port = int(m.group(1))
    if VNC_PORT_MIN <= port <= VNC_PORT_MAX:
        return {"kind": "tcp", "port": port}
    return None


_TABLET_WATCH_LOCK = threading.Lock()
_TABLET_WATCHING = set()


def _tablet_mouse_state(name):
    """返回 (首选绝对平板编号, 当前激活编号, 原始 info mice 输出)。

    v1.9.3：优先 QEMU HID Tablet（USB 平板，点击有效）；兼容旧域 virtio tablet。
    """
    rc, info, err = virsh(["qemu-monitor-command", name, "--hmp", "info mice"], timeout=12)
    blob = (info or "") + "\n" + (err or "")
    virt_idx = usb_idx = active = None
    for line in blob.splitlines():
        m = re.search(r"Mouse #(\d+):\s*(.+)", line)
        if not m:
            continue
        idx = int(m.group(1))
        desc = m.group(2)
        if "Virtio Tablet" in desc:
            virt_idx = idx
        elif "Tablet" in desc:
            usb_idx = idx
        if line.lstrip().startswith("*"):
            active = idx
    idx = usb_idx if usb_idx is not None else virt_idx
    return idx, active, blob


def _ensure_console_tablet_now(name):
    """确保运行中的 macOS 域把 QEMU 活动鼠标切到可用的绝对定位平板。

    新域由 _ensure_macos_boot_args 在开机前修复 USB 控制器并加入 usb-tablet；
    控制台连接后优先切到 HID Tablet（点击有效），旧域无 USB 平板时回退 virtio/PS2。
    """
    if not SAFE_NAME.match(name or ""):
        return False, "非法名称"
    rc, st, _ = virsh(["domstate", name], timeout=10)
    if rc != 0 or "running" not in (st or "").lower():
        return False, "虚拟机未在运行"
    _idx, active, blob = _tablet_mouse_state(name)
    mt = re.search(r"Mouse #(\d+):[^\n]*HID Tablet", blob)
    note = "usb tablet"
    if not mt:
        mt = re.search(r"Mouse #(\d+):[^\n]*Virtio Tablet", blob)
        note = "virtio tablet"
    if not mt:
        mp = re.search(r"Mouse #(\d+):[^\n]*PS/2 Mouse", blob)
        if mp:
            pidx = int(mp.group(1))
            if active == pidx:
                return True, "ps2 mouse active"
            rc3, o3, e3 = virsh(["qemu-monitor-command", name, "--hmp", "mouse_set %d" % pidx], timeout=12)
            log("console tablet %s: no tablet, fallback ps2 mouse_set %s rc=%s err=%r" % (name, pidx, rc3, (e3 or "")[:120]))
            if rc3 == 0:
                return True, "fallback ps2 mouse"
            return False, (e3 or o3 or "mouse_set 失败").strip()[:160]
        return False, "未找到可用鼠标设备（需重启虚拟机以启用 USB 平板）"
    tidx = int(mt.group(1))
    if active == tidx:
        return True, note + " active"
    rc3, o3, e3 = virsh(["qemu-monitor-command", name, "--hmp", "mouse_set %d" % tidx], timeout=12)
    log("console tablet %s: mouse_set %s %s rc=%s err=%r" % (name, note, tidx, rc3, (e3 or "")[:120]))
    if rc3 == 0:
        return True, note + " active"
    return False, (e3 or o3 or "mouse_set 失败").strip()[:160]


def _console_tablet_watch(name):
    """控制台连上后等客机启动到登录界面/桌面，再启用绝对定位平板。"""
    try:
        ip = guest_ip(name)
        deadline = time.time() + 300
        while time.time() < deadline:
            rc, st, _ = virsh(["domstate", name], timeout=10)
            if rc != 0 or "running" not in (st or "").lower():
                return
            idx, active, blob = _tablet_mouse_state(name)
            if "HID Tablet" in blob or "Virtio Tablet" in blob:
                if active != idx:
                    _ensure_console_tablet_now(name)
                return
            if idx is not None or "PS/2 Mouse" in blob:
                ok, note = _ensure_console_tablet_now(name)
                log("console tablet watch %s: ok=%s note=%s" % (name, ok, note))
                return
            time.sleep(3)
    except Exception as exc:
        log("console tablet watch %s exception: %s" % (name, exc))
    finally:
        with _TABLET_WATCH_LOCK:
            _TABLET_WATCHING.discard(name)


def _start_console_tablet_watch(name):
    if not SAFE_NAME.match(name or ""):
        return
    with _TABLET_WATCH_LOCK:
        if name in _TABLET_WATCHING:
            return
        _TABLET_WATCHING.add(name)
    threading.Thread(target=_console_tablet_watch, args=(name,), daemon=True).start()


def ws_console(handler, name):
    """在已升级的 HTTP 连接上做 WebSocket ↔ VNC 双向转发。

    目标既可能是 127.0.0.1:<端口>（fnvm 自己 define 的域），也可能是
    unix socket（飞牛官方工作站的域）。
    """
    target = console_target_for(name)
    key = handler.headers.get("Sec-WebSocket-Key", "")
    if not target or not key:
        handler.send_response(400)
        handler.end_headers()
        return
    accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
    handler.send_response(101, "Switching Protocols")
    handler.send_header("Upgrade", "websocket")
    handler.send_header("Connection", "Upgrade")
    handler.send_header("Sec-WebSocket-Accept", accept)
    handler.end_headers()
    handler.wfile.flush()
    if managed_is(name):
        _start_console_tablet_watch(name)
    try:
        if target["kind"] == "unix":
            remote = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            remote.settimeout(8)
            remote.connect(target["path"])
        else:
            remote = socket.create_connection(("127.0.0.1", target["port"]), timeout=8)
    except Exception as exc:
        log("console connect %s failed: %s" % (target.get("path") or target.get("port"), exc))
        _ws_frame_send(handler.wfile, b"", opcode=8)
        return
    handler.connection.settimeout(300)
    remote.settimeout(300)
    stop = threading.Event()
    send_lock = threading.Lock()   # 两个方向可能同时写同一连接，帧不能交错
    def ws_send(data, opcode=2):
        with send_lock:
            _ws_frame_send(handler.wfile, data, opcode=opcode)
    def ws_to_tcp():
        try:
            while not stop.is_set():
                opcode, data = _ws_frame_recv(handler.rfile)
                if opcode is None or opcode == 8:
                    break
                if opcode == 9:
                    ws_send(data, opcode=10)
                    continue
                if opcode in (1, 2) and data:
                    remote.sendall(data)
        except Exception as exc:
            if not _quiet_conn(exc):
                log("console ws->tcp: " + str(exc))
        finally:
            stop.set()
            try:
                remote.shutdown(socket.SHUT_WR)
            except Exception:
                pass
    def tcp_to_ws():
        try:
            while not stop.is_set():
                data = remote.recv(65536)
                if not data:
                    break
                ws_send(data)
        except Exception as exc:
            if not _quiet_conn(exc):
                log("console tcp->ws: " + str(exc))
        finally:
            stop.set()
    t = threading.Thread(target=tcp_to_ws, daemon=True)
    t.start()
    ws_to_tcp()
    stop.set()
    try:
        remote.close()
    except Exception:
        pass
    log("console closed: %s %s" % (name, target.get("path") or (":%s" % target.get("port"))))


# ---------- 对外 TCP VNC 端口（把 unix socket 转成 LAN 可直接连的 TCP） ----------
# 飞牛官方工作站的域把 VNC 挂在 /var/run/vms/<域>.vnc.sock 上，外部 VNC 客户端连不上。
# 直接改域 XML 把 socket 换成 port 会让飞牛自己的控制台失效（它按 socket 路径连），
# 所以在应用里做一层 TCP→unix socket 转发：域定义一动不动，外部客户端连 NAS:<端口>。
RELAY_MIN, RELAY_MAX = 5950, 5999
_relay_lock = threading.Lock()
_relays = {}   # name -> {"port": int, "stop": Event}


def _relay_path():
    return os.path.join(PKG_VAR, "vnc_relay.json") if PKG_VAR else ""


def _relay_load():
    p = _relay_path()
    if not p or not os.path.isfile(p):
        return {}
    try:
        raw = json.loads(Path(p).read_text(encoding="utf-8"))
    except Exception:
        return {}
    out = {}
    for k, v in (raw or {}).items():
        try:
            port = int(v)
        except Exception:
            continue
        if SAFE_NAME.match(k) and RELAY_MIN <= port <= RELAY_MAX:
            out[k] = port
    return out


def _relay_save(mapping):
    p = _relay_path()
    if not p:
        return
    try:
        Path(p).write_text(json.dumps(mapping, ensure_ascii=False, sort_keys=True, indent=1),
                           encoding="utf-8")
    except Exception as exc:
        log("relay save failed: %s" % exc)


def _relay_connect(name):
    target = console_target_for(name)
    if not target:
        return None
    if target["kind"] == "unix":
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(8)
        s.connect(target["path"])
        return s
    s = socket.create_connection(("127.0.0.1", target["port"]), timeout=8)
    return s


def _relay_pump(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except Exception:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass


def _relay_loop(name, srv, stop):
    srv.settimeout(1.0)
    while not stop.is_set():
        try:
            client, _ = srv.accept()
        except socket.timeout:
            continue
        except Exception:
            break
        try:
            peer_ip = client.getpeername()[0]
        except Exception:
            peer_ip = ""
        if not _policy_allows(peer_ip):
            log("relay %s: 拒绝非可信来源 %s" % (name, peer_ip))
            try:
                client.close()
            except Exception:
                pass
            continue
        try:
            upstream = _relay_connect(name)
        except Exception as exc:
            log("relay %s: upstream connect failed: %s" % (name, exc))
            try:
                client.close()
            except Exception:
                pass
            continue
        if upstream is None:
            try:
                client.close()
            except Exception:
                pass
            continue
        client.settimeout(600)
        upstream.settimeout(600)
        threading.Thread(target=_relay_pump, args=(client, upstream), daemon=True).start()
        threading.Thread(target=_relay_pump, args=(upstream, client), daemon=True).start()
    try:
        srv.close()
    except Exception:
        pass


def _relay_start(name, port):
    """同步 bind（失败立即报错），再起监听线程。"""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((BIND_ADDR, port))
        srv.listen(16)
    except Exception as exc:
        try:
            srv.close()
        except Exception:
            pass
        return False, "端口 %d 绑定失败：%s" % (port, exc)
    stop = threading.Event()
    _relays[name] = {"port": port, "stop": stop}
    threading.Thread(target=_relay_loop, args=(name, srv, stop), daemon=True).start()
    log("relay %s -> %s:%d" % (name, BIND_ADDR, port))
    return True, ""


def _relay_stop(name):
    info = _relays.pop(name, None)
    if info:
        info["stop"].set()


def relay_boot():
    """开机把持久化的对外端口重新拉起来。"""
    with _relay_lock:
        for name, port in _relay_load().items():
            if name in _relays:
                continue
            ok, err = _relay_start(name, port)
            if not ok:
                log("relay boot %s:%s 跳过（%s）" % (name, port, err))


def relay_list():
    cfg = _relay_load()
    out = {}
    for name, port in cfg.items():
        info = _relays.get(name)
        out[name] = {"port": port, "listening": bool(info and not info["stop"].is_set()
                                                     and info.get("port") == port)}
    return {"ok": True, "relays": out, "min": RELAY_MIN, "max": RELAY_MAX}


def port_free(port):
    # SO_REUSEADDR：避免刚关闭的连接处于 TIME_WAIT 时误判“端口被占用”
    s = socket.socket()
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        return True
    except Exception:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def vnc_tcp_set(name, port):
    """给域开/关一个对外 TCP VNC 端口；port 为空/0 表示关闭。"""
    if not SAFE_NAME.match(name or ""):
        return {"ok": False, "error": "非法虚拟机名称"}
    try:
        want = int(str(port).strip() or 0)
    except Exception:
        return {"ok": False, "error": "端口必须是数字"}
    with _relay_lock:
        cfg = _relay_load()
        if want == 0:
            _relay_stop(name)
            if name in cfg:
                cfg.pop(name, None)
                _relay_save(cfg)
            return {"ok": True, "name": name, "disabled": True}
        if not (RELAY_MIN <= want <= RELAY_MAX):
            return {"ok": False, "error": "对外端口请用 %d–%d（避开域自己的 5900–5949）"
                                          % (RELAY_MIN, RELAY_MAX)}
        for other, p in cfg.items():
            if p == want and other != name:
                return {"ok": False, "error": "端口 %d 已被域 %s 占用" % (want, other)}
        cur = cfg.get(name)
        if cur != want:
            if not port_free(want):
                return {"ok": False, "error": "端口 %d 已被系统其它进程占用" % want}
            _relay_stop(name)
            ok, err = _relay_start(name, want)
            if not ok:
                return {"ok": False, "error": err}
        elif name not in _relays:
            ok, err = _relay_start(name, want)
            if not ok:
                return {"ok": False, "error": err}
        cfg[name] = want
        _relay_save(cfg)
    return {"ok": True, "name": name, "port": want,
            "hint": "外部 VNC 客户端连 <NAS>:%d（域运行时会话还原；无密码，请只在可信网络开放）" % want}


def capability():
    """运行能力自检脚本，返回文本与结构化判定。"""
    script = os.path.join(SERVER_DIR, CAP_SCRIPT)
    if not os.path.isfile(script):
        return {"ok": False, "error": f"缺少检测脚本 {script}"}
    # 0.4.1：0.4.0 的自检脚本新增了启动延时与探测重试，30s 不够导致超时返回空文本，
    # 结果落盘成全 0 / applesmc-NO 的误报标记。放宽到 120s，并对超时单独标记。
    rc, out, err = run_cmd(["bash", script], timeout=120)
    text = out + ("\n" + err if err else "")
    if rc == 124:
        _write_empty_marker("RESULT_error_timeout.txt")
        return {"ok": False, "error": "自检脚本超时(120s)，未产生判定", "text": text}
    # 以脚本的结论行为准，兼容新旧两种标记格式
    applesmc_ok = ("[结论] ✓ 具备 macOS 关键能力" in text
                   or "[✓] 支持 isa-applesmc" in text)
    # 统计各项能力，供结果落盘标记使用
    qemu_n = len(re.findall(r"^\s+- /", text, re.M))
    e1000_ok = "[✓] e1000-82545em" in text
    penryn_ok = "[✓] Penryn" in text
    ovmf_ok = "[✓] 找到 OVMF" in text
    result = {
        "ok": True,
        "macos_ready": applesmc_ok,
        "applesmc_ok": applesmc_ok,
        "e1000_ok": e1000_ok,
        "penryn_ok": penryn_ok,
        "ovmf_ok": ovmf_ok,
        "text": text,
        "hint": "isa-applesmc 为 ✓ 即可用改配置方式装 macOS；为 ✗ 需重编译 QEMU。",
        "checks": [
            {"key": "applesmc", "title": "isa-applesmc 设备",
             "level": "ok" if applesmc_ok else "err",
             "verdict": "可用" if applesmc_ok else "缺少",
             "hint": "" if applesmc_ok else
             "绕不开的环节：需用带 applesmc 补丁的源码重编译 QEMU，完成后重启相关服务再跑一次检测",
             "action": None if applesmc_ok else
             {"label": "修好后重新检测", "page": "settings", "card": "cardCap", "runCap": True, "forceCap": True}},
            {"key": "ovmf", "title": "OVMF 引导固件",
             "level": "ok" if ovmf_ok else "warn",
             "verdict": "已找到" if ovmf_ok else "未找到",
             "hint": "" if ovmf_ok else "安装 OVMF/EDK2 固件包，或沿用已有的 vol-boot.efi 引导",
             "cmd": "" if ovmf_ok else "apt-get install -y ovmf",
             "action": None if ovmf_ok else
             {"label": "装好后重新检测", "page": "settings", "card": "cardCap", "runCap": True, "forceCap": True}},
            {"key": "e1000", "title": "e1000 网卡",
             "level": "ok" if e1000_ok else "warn",
             "verdict": "可用" if e1000_ok else "未探测到",
             "hint": "" if e1000_ok else "缺该网卡时 macOS 网络可能不通；可在虚拟机 XML 里换成兼容网卡型号",
             "action": None if e1000_ok else
             {"label": "弄好后重新检测", "page": "settings", "card": "cardCap", "runCap": True, "forceCap": True}},
            {"key": "penryn", "title": "CPU 兼容型号",
             "level": "ok" if penryn_ok else "warn",
             "verdict": "可用" if penryn_ok else "未探测到",
             "hint": "" if penryn_ok else "可用 Haswell / Skylake / host 型号替代，按客机 macOS 版本调整"},
        ],
    }
    # 把结论编码进文件名写入 PKGVAR，便于无 token 的只读通道（file ls）核对结果。
    write_result_marker(applesmc_ok, qemu_n, e1000_ok, penryn_ok, ovmf_ok)
    # 0.4.3：成功结果落盘缓存，后续 GET 直接秒回；超时/失败不缓存，下次仍可重试。
    _save_cap_cache(result)
    return result


# ---------- 0.4.3 自检缓存 ----------
def _cap_cache_path():
    return os.path.join(PKG_VAR, CAP_CACHE_NAME) if PKG_VAR else ""


def _save_cap_cache(result):
    p = _cap_cache_path()
    if not p or not os.path.isdir(PKG_VAR):
        return
    try:
        tmp = p + ".tmp"
        Path(tmp).write_text(json.dumps({"ts": time.time(), "result": result},
                                       ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, p)
        log("capability cache saved")
    except Exception as exc:
        log("save capability cache failed: " + str(exc))


def _load_cap_cache():
    """返回 (result, age_sec)；缓存缺失/过期/损坏时返回 (None, 0)。"""
    p = _cap_cache_path()
    if not p or not os.path.isfile(p):
        return None, 0
    try:
        obj = json.loads(Path(p).read_text(encoding="utf-8"))
        ts = float(obj["ts"])
        res = obj["result"]
        age = time.time() - ts
        if age < 0 or age > CAP_CACHE_TTL or not isinstance(res, dict) or not res.get("ok"):
            return None, int(age) if age > 0 else 0
        return res, int(age)
    except Exception:
        return None, 0


def _start_capability_refresh():
    """后台触发一次自检（写缓存），已有计算在跑时返回 False，不重复开线程。"""
    global _cap_running
    with _cap_lock:
        if _cap_running:
            return False
        _cap_running = True

    def worker():
        global _cap_running
        try:
            capability()
        finally:
            with _cap_lock:
                _cap_running = False

    threading.Thread(target=worker, daemon=True).start()
    return True


def capability_state(refresh=False):
    """0.4.3：给 GET /api/capability 用的非阻塞状态查询。

    - 缓存新鲜：直接返回缓存结果（cached=True, age_sec）
    - 缓存过期/缺失：后台启动自检，立即返回 pending=True（或过期结果 + stale=True）
    - refresh=1：强制后台重算，仍不阻塞请求
    """
    cached, age = _load_cap_cache()
    if cached and not refresh:
        out = dict(cached)
        out.update({"cached": True, "age_sec": age})
        return out
    started = _start_capability_refresh()
    if cached:  # 过期返回旧值，同时后台刷新
        out = dict(cached)
        out.update({"cached": True, "stale": True, "age_sec": age,
                    "refreshing": started, "retry_after": 10})
        return out
    return {"ok": True, "pending": True, "refreshing": started, "retry_after": 10,
            "text": "能力自检正在后台运行（真机约 60 秒），完成后结果自动缓存；请稍后刷新本卡片。",
            "hint": "结果落盘为 capability_cache.json，并同步更新 RESULT_* 标记。"}


def write_result_marker(applesmc_ok, qemu_n, e1000_ok, penryn_ok, ovmf_ok):
    """将自检结论编码为文件名，落到 PKGVAR，供 file ls 读取。"""
    if not PKG_VAR or not os.path.isdir(PKG_VAR):
        return
    try:
        for f in os.listdir(PKG_VAR):
            if f.startswith("RESULT_"):
                os.unlink(os.path.join(PKG_VAR, f))
        flag = "YES" if applesmc_ok else "NO"
        e = "1" if e1000_ok else "0"
        p = "1" if penryn_ok else "0"
        o = "1" if ovmf_ok else "0"
        name = "RESULT_applesmc-%s_qemu%d_e1000%s_penryn%s_ovmf%s.txt" % (flag, qemu_n, e, p, o)
        with open(os.path.join(PKG_VAR, name), "w") as fh:
            fh.write("marker\n")
        log("result marker: " + name)
    except Exception as exc:
        log("write marker failed: " + str(exc))


def _write_empty_marker(name):
    """在 PKGVAR 下写一个空标记文件（文件名即信息载体）。"""
    if not PKG_VAR or not os.path.isdir(PKG_VAR):
        return
    try:
        with open(os.path.join(PKG_VAR, name), "w") as fh:
            fh.write("diag\n")
        log("diag marker: " + name)
    except Exception as exc:
        log("diag marker failed: " + str(exc))


def _pathcode(p):
    """把路径转成安全的文件名片段。"""
    return re.sub(r"[^A-Za-z0-9]+", "-", p).strip("-")[:40]


def _emit_result(cid, text):
    """把任意文本用 base64 分块编码进文件名落盘，供 file ls 读回。

    文件名格式：R_<cid>_<序号>_<base64块>.txt
    仅使用 A-Za-z0-9_- 与 base64url 字符，文件名安全。
    """
    if not PKG_VAR or not os.path.isdir(PKG_VAR):
        return
    try:
        for f in os.listdir(PKG_VAR):
            if f.startswith("R_" + cid + "_"):
                os.unlink(os.path.join(PKG_VAR, f))
        raw = text.encode("utf-8", "replace")
        b64 = base64.urlsafe_b64encode(raw).decode("ascii")
        CH = 100
        parts = [b64[i:i + CH] for i in range(0, len(b64), CH)] or [""]
        total = len(parts)
        for i, part in enumerate(parts):
            name = "R_%s_%03dof%03d_%s.txt" % (cid, i + 1, total, part)
            with open(os.path.join(PKG_VAR, name), "w") as fh:
                fh.write("r")
        log("result emitted: %s (%d parts)" % (cid, total))
    except Exception as exc:
        _write_empty_marker("R_%s_ERR_%s.txt" % (cid, _pathcode(str(exc))))


CMD_OPS = {
    # op -> 允许的 virsh 子命令参数构造（只接受精确匹配的关键字，杜绝注入）
    "vms":        ["list", "--all"],
    "version":    ["--version"],
    "capabilities": ["capabilities"],
    "domcap":     ["domcapabilities"],
    "net-list":   ["net-list", "--all"],
    "pool-list":  ["pool-list", "--all"],
}


def _run_cmd_file(path):
    """执行一个 CMD 命令文件，结果落盘后删除该文件。"""
    fname = os.path.basename(path)
    cid = fname[len("CMD_"):].split("_", 1)[0] if fname.startswith("CMD_") else "x"
    cid = re.sub(r"[^A-Za-z0-9]", "", cid)[:24] or "x"
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as exc:
        _emit_result(cid, "ERR parse: " + str(exc))
        os.unlink(path)
        return
    op = str(payload.get("op", ""))
    out_lines = []
    try:
        if op in CMD_OPS:
            rc, out, err = virsh(CMD_OPS[op], timeout=30)
            out_lines.append("$ virsh " + " ".join(CMD_OPS[op]))
            out_lines.append("rc=%d" % rc)
            out_lines.append(out)
            if err:
                out_lines.append("[stderr] " + err)
        elif op == "virsh":
            args = payload.get("args") or []
            # 严格白名单：只允许由可信字符组成的参数，禁止 shell 元字符
            if not isinstance(args, list) or not all(
                    isinstance(a, str) and re.match(r"^[\w\-./:=,@+ ]{1,200}$", a) for a in args):
                out_lines.append("ERR: 非法 virsh 参数")
            else:
                rc, out, err = virsh(args, timeout=60)
                out_lines.append("$ virsh " + " ".join(args))
                out_lines.append("rc=%d" % rc)
                out_lines.append(out)
                if err:
                    out_lines.append("[stderr] " + err)
        elif op == "cat":
            # 只读查看一个文件（用于读回 XML 配置、日志等）
            target = str(payload.get("path", ""))
            if not re.match(r"^/[\w\-./ ]{1,300}$", target):
                out_lines.append("ERR: 非法路径")
            else:
                try:
                    data = Path(target).read_text(encoding="utf-8", errors="replace")
                    out_lines.append("$ cat " + target)
                    out_lines.append(data)
                except Exception as exc:
                    out_lines.append("ERR cat: " + str(exc))
        elif op == "define":
            # 用指定 XML define 一个域
            xf = str(payload.get("xml", ""))
            if not re.match(r"^/[\w\-./ ]{1,300}$", xf):
                out_lines.append("ERR: 非法 xml 路径")
            else:
                rc, out, err = virsh(["define", xf], timeout=60)
                out_lines.append("$ virsh define " + xf)
                out_lines.append("rc=%d" % rc)
                out_lines.append(out)
                if err:
                    out_lines.append("[stderr] " + err)
        elif op == "start":
            name = str(payload.get("name", ""))
            if not SAFE_NAME.match(name):
                out_lines.append("ERR: 非法域名")
            else:
                rc, out, err = virsh(["start", name], timeout=90)
                out_lines.append("$ virsh start " + name)
                out_lines.append("rc=%d" % rc)
                out_lines.append(out)
                if err:
                    out_lines.append("[stderr] " + err)
        elif op == "write":
            # 写文本文件（用于上传 XML/脚本到数据卷指定路径）
            target = str(payload.get("path", ""))
            content = str(payload.get("content", ""))
            if not re.match(r"^/vol[\w\-./ ]{1,300}$", target):
                out_lines.append("ERR: write 仅允许 /vol 路径")
            else:
                try:
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    Path(target).write_text(content, encoding="utf-8")
                    out_lines.append("OK write %s (%d bytes)" % (target, len(content)))
                except Exception as exc:
                    out_lines.append("ERR write: " + str(exc))
        elif op == "capability":
            # 0.4.3：CMD 通道只读缓存状态/触发后台刷新，不阻塞 watchdog
            st = capability_state(refresh=bool(payload.get("refresh")))
            out_lines.append("$ capability" + (" --refresh" if payload.get("refresh") else ""))
            out_lines.append(json.dumps(st, ensure_ascii=False, indent=2)[:6000])
        elif op == "overlay":
            # 0.4.0：无网关 token 时也能触发黄金镜像 overlay 派生
            res = clone_overlay(payload)
            out_lines.append("$ overlay " + str(payload.get("name", "")))
            out_lines.append(json.dumps(res, ensure_ascii=False, indent=2))
        elif op == "quick-install":
            # 1.7.2：无网关 token 时也能触发一键安装 macOS（后台任务，结果看日志/列表）
            res = quick_install(payload)
            out_lines.append("$ quick-install " + str(payload.get("name", "")))
            out_lines.append(json.dumps(res, ensure_ascii=False, indent=2))
        elif op == "hardware":
            out_lines.append("$ hardware")
            out_lines.append(json.dumps(hardware_devices(), ensure_ascii=False, indent=2)[:12000])
        else:
            out_lines.append("ERR: 未知 op " + op)
    except Exception as exc:
        out_lines.append("ERR exec: " + str(exc))
    _emit_result(cid, "\n".join(out_lines))
    os.unlink(path)


def watchdog():
    """轮询 PKGVAR 里的 CMD_* 命令文件，执行后落盘结果。"""
    if not PKG_VAR or not os.path.isdir(PKG_VAR):
        return
    log("watchdog started at " + PKG_VAR)
    while True:
        try:
            cmds = sorted(f for f in os.listdir(PKG_VAR)
                          if f.startswith("CMD_") and f.endswith(".json"))
            for f in cmds:
                _run_cmd_file(os.path.join(PKG_VAR, f))
        except Exception as exc:
            log("watchdog err: " + str(exc))
        time.sleep(3)


def deep_diag():
    """精准诊断每个 QEMU 候选的真实可执行性，把结论编码进文件名落盘。

    目的：区分“QEMU 跑不起来”与“QEMU 没编译 applesmc”两种情况，
    避免在检测误报的前提下白白重编译。全部通过只读 file ls 读回。
    """
    if not PKG_VAR or not os.path.isdir(PKG_VAR):
        return
    try:
        # 清理旧诊断标记
        for f in os.listdir(PKG_VAR):
            if f.startswith("DIAG_"):
                os.unlink(os.path.join(PKG_VAR, f))

        cands = []
        def addc(p):
            if p and os.access(p, os.X_OK) and p not in cands:
                cands.append(p)
        # 系统常见位置
        for b in ("/usr/bin/kvm", "/usr/bin/qemu-system-x86_64",
                  "/usr/bin/qemu-system-amd64", "/usr/local/bin/qemu-system-x86_64"):
            addc(b)
        # libvirt domcapabilities（权威来源）
        rc, out, err = virsh(["domcapabilities"], timeout=20)
        for emu in re.findall(r"<emulator>([^<]+)</emulator>", out or ""):
            addc(emu)
        # 已知自编译 QEMU
        for v in ("/vol1", "/vol2", "/vol3"):
            for rel in ("vm/qemu10/bin/qemu-system-x86_64",
                        "vm/qemu10/qemu-system-x86_64",
                        "vm/qemu/qemu-system-x86_64"):
                addc(os.path.join(v, rel))
        # 浅层全盘搜索
        rc, out, err = run_cmd(
            ["find", "/vol1", "/vol2", "/vol3", "-maxdepth", "4", "-type", "f",
             "-name", "qemu-system-x86_64"], timeout=30)
        for p in (out or "").splitlines():
            addc(p)

        _write_empty_marker("DIAG_count_%d.txt" % len(cands))
        # 记录后端进程的 LD_LIBRARY_PATH（空则记为 empty）
        _ldp = os.environ.get("LD_LIBRARY_PATH", "") or ""
        _write_empty_marker("DIAG_ENV_LDP_%s.txt"
                            % (re.sub(r"[^A-Za-z0-9]", "-", _ldp)[:40] or "empty"))

        for idx, q in enumerate(cands, 1):
            # ldd：找出缺失的动态库（决定"补库"还是"静态编译"路线）
            ldrc, lout, lerr = run_cmd(["ldd", q], timeout=15)
            ldout = (lout or "") + "\n" + (lerr or "")
            notfound = re.findall(r"(\S+)\s+=>\s+not found", ldout)
            nf = len(notfound)
            firstlib = re.sub(r"[^A-Za-z0-9]", "-", notfound[0])[:24] if notfound else "none"
            _write_empty_marker("DIAG_LDD_%d_nf%d_%s_%s.txt"
                                % (idx, nf, firstlib, _pathcode(q)))
            # 逐个缺失库单独落盘，拿全列表
            for li, lib in enumerate(notfound):
                safe = re.sub(r"[^A-Za-z0-9]", "-", lib)[:30]
                _write_empty_marker("DIAG_MISS_%d_%d_%s.txt" % (idx, li, safe))
            # 版本
            rc, vout, verr = run_cmd([q, "--version"], timeout=15)
            m = re.search(r"version\s+([0-9][0-9.]*)", (vout or "") + (verr or ""))
            ver = m.group(1) if m else "x"
            ver = re.sub(r"[^0-9.]", "", ver)[:12] or "x"
            # -device help：行数 + 返回码 + 报错类型
            drc, dout, derr = run_cmd([q, "-device", "help"], timeout=20)
            devout = (dout or "") + "\n" + (derr or "")
            devlines = len([ln for ln in devout.splitlines() if ln.strip()])
            aflag = 1 if re.search(r"applesmc", devout, re.I) else 0
            if re.search(r"error while loading shared libraries|cannot open shared object", devout, re.I):
                etag = "lib"
            elif re.search(r"permission denied", devout, re.I):
                etag = "perm"
            elif drc != 0 or devlines < 10:
                etag = "fail"
            else:
                etag = "ok"
            # -cpu help：行数 + 返回码 + Penryn
            crc, cout, cerr = run_cmd([q, "-cpu", "help"], timeout=20)
            cpuout = (cout or "") + "\n" + (cerr or "")
            cpulines = len([ln for ln in cpuout.splitlines() if ln.strip()])
            pflag = 1 if re.search(r"penryn", cpuout, re.I) else 0
            name = ("DIAG_%d_v%s_dev%d_drc%d_a%d_cpu%d_crc%d_p%d_%s_%s.txt"
                    % (idx, ver, devlines, drc, aflag, cpulines, crc, pflag,
                       etag, _pathcode(q)))
            _write_empty_marker(name)
    except Exception as exc:
        _write_empty_marker("DIAG_error_%s.txt" % _pathcode(str(exc)))


def list_templates():
    """列出可用配置模板（PVE .conf 与 libvirt .xml）。"""
    tpls = []
    if os.path.isdir(TEMPLATE_DIR):
        for f in sorted(os.listdir(TEMPLATE_DIR)):
            if f.endswith(".conf") or f.endswith(".xml"):
                tpls.append({"name": f, "file": f})
    return {"ok": True, "templates": tpls}


def get_template(name):
    if not SAFE_NAME.match(name or "") or not (name.endswith(".conf") or name.endswith(".xml")):
        return {"ok": False, "error": "非法模板名"}
    path = os.path.join(TEMPLATE_DIR, name)
    if not os.path.isfile(path):
        return {"ok": False, "error": "模板不存在"}
    return {"ok": True, "name": name, "content": Path(path).read_text(encoding="utf-8")}


def create_vm(payload):
    """
    用模板 define 一个新 VM。
    payload: {"vmid": "101", "template": "macOS.conf", "substitutions": {...}}
    """
    vmid = str(payload.get("vmid", ""))
    template = payload.get("template", "macOS.conf")
    if not re.match(r"^\d{2,5}$", vmid):
        return {"ok": False, "error": "VMID 必须是 2-5 位数字"}
    if not SAFE_NAME.match(template or ""):
        return {"ok": False, "error": "非法模板名"}
    tpath = os.path.join(TEMPLATE_DIR, template)
    if not os.path.isfile(tpath):
        return {"ok": False, "error": "模板不存在"}
    content = Path(tpath).read_text(encoding="utf-8")
    subs = dict(payload.get("substitutions") or {})
    name = str(subs.get("NAME", "")).strip()
    if not SAFE_NAME.match(name):
        return {"ok": False, "error": "虚拟机名称仅允许字母数字、下划线、点和短横，1-64 位"}
    # 幂等保护：已登记到本应用清单，或宿主机上已存在同名域，在落盘/define 之前拦下
    if managed_is(name):
        return {"ok": False, "error": "域 %s 已在本应用管理清单中，避免重复创建（可先删除定义或换名）" % name}
    _rc, _, _ = virsh(["dominfo", name], timeout=15)
    if _rc == 0:
        return {"ok": False, "error": "域 %s 已存在，避免重复创建（可先删除定义或换名）" % name}
    # 用向导默认值补齐未提供的字段（存储目录/名是机器相关项，不回退默认值，下方单独校验）
    fallback = {
        "CORES": DEFAULTS["cores"], "MEMORY": DEFAULTS["memory"],
        "DISKSIZE": DEFAULTS["disksize"],
        "BRIDGE": DEFAULTS["bridge"], "USB": DEFAULTS["usb"],
    }
    for k, v in fallback.items():
        if not str(subs.get(k, "")).strip():
            subs[k] = v
    mem_v, cores_v, spec_err = _validate_spec(subs.get("MEMORY"), subs.get("CORES"))
    if spec_err:
        return {"ok": False, "error": spec_err}
    subs["MEMORY"], subs["CORES"] = str(mem_v), str(cores_v)
    storage = str(subs.get("STORAGE", "")).strip()
    if not storage:
        return {"ok": False, "error": "请填写存储名（PVE 配置模板）或磁盘镜像目录（XML 模板）"}
    is_xml = template.endswith(".xml")
    disk_path = ""
    install = str(payload.get("install_media") or subs.get("INSTALL") or "").strip()
    # 仅模板确实使用 {{BRIDGE}} 时才解析网桥；改用 user 网络的 macOS XML 模板不再依赖网桥
    bridge = ""
    if "{{BRIDGE}}" in content:
        bridge, br_err = _resolve_bridge(subs.get("BRIDGE", ""))
        if bridge is None:
            return {"ok": False, "error": br_err}
    subs["BRIDGE"] = bridge
    if is_xml:
        safe_dir = _safe_volume_path(storage)
        if safe_dir is None:
            return {"ok": False, "error": "磁盘镜像目录必须位于 /volN 数据卷下，且不能越界"}
        size_str, size_err = _parse_disk_size(subs.get("DISKSIZE", ""))
        if size_str is None:
            return {"ok": False, "error": size_err}
        subs["DISKSIZE"] = size_str
        if install:
            if _safe_volume_path(install, must_file=True) is None:
                return {"ok": False, "error": "引导介质必须位于 /volN 数据卷下的已有文件，且不能越界"}
            if not re.match(r"^.*\.(iso|img)$", install, re.I):
                return {"ok": False, "error": "引导介质仅支持 .iso / .img 镜像"}
        disk_path = os.path.join(safe_dir, name + ".qcow2")
        subs["INSTALL"] = install
    # MAC / UUID 留空时自动生成，避免多台虚拟机共用同一写死 MAC 造成网络冲突；
    # 手填了则先校验格式，非法地址在 define 之前就拦下并给中文提示
    mac = str(subs.get("MAC", "")).strip()
    if mac:
        if not _MAC_RE.match(mac):
            return {"ok": False, "error": "MAC 地址格式应为 6 段十六进制，如 52:54:00:ab:cd:ef"}
        subs["MAC"] = mac
    else:
        subs["MAC"] = _rand_mac()
    uuidv = str(subs.get("UUID", "")).strip()
    if uuidv:
        if not _UUID_RE.match(uuidv):
            return {"ok": False, "error": "UUID 格式应为 8-4-4-4-12 十六进制，如 3f2504e0-4f89-41d3-9a0c-0305e82c3301"}
        subs["UUID"] = uuidv
    else:
        subs["UUID"] = str(uuid.uuid4())
    # MEMORY 在 XML 模板里单位是 KiB：前端给 MB 时自动换算
    if template.endswith(".xml") and str(subs.get("MEMORY", "")).isdigit():
        try:
            subs["MEMORY"] = str(int(subs["MEMORY"]) * 1024)
        except Exception:
            pass
    # 替换占位符：{{KEY}} 形式
    for k, v in subs.items():
        if not SAFE_NAME.match(k or ""):
            continue
        content = content.replace("{{" + k + "}}", str(v))
    # VNC / 串口 / SSH hostfwd 绑定地址统一收窄到回环，旁路直连不再对外
    content = _bind_loopback(content)

    # libvirt XML 模板：写到临时文件后用 virsh define（真机若为 libvirt 后端走这条）
    if is_xml:
        # USB/PCI 直通：填了 BDF 就注入 hostdev，留空则去掉占位段
        usb = str(subs.get("USB", "")).strip()
        if usb:
            hdev = _usb_hostdev(usb)
            if hdev is None:
                return {"ok": False, "error": "USB 直通地址应为 BDF 格式，如 0000:00:14.0"}
            content = content.replace("<!--FNVM-USB-->", hdev)
        else:
            content = re.sub(r"\s*<!--FNVM-USB-->", "", content)
        # 未挂引导介质时，移除模板里的可选光驱段；挂了则保留
        if not install:
            content = re.sub(r"\s*<!--FNVM-CDROM-->.*?device='cdrom'.*?</disk>", "", content, flags=re.S)
        try:
            os.makedirs(safe_dir, exist_ok=True)
        except Exception as e:
            return {"ok": False, "error": f"创建磁盘目录失败: {e}"}
        # 自动创建系统盘（qcow2）；已存在则复用，不覆盖已有数据
        if not os.path.exists(disk_path):
            rc, out, err = run_cmd([QEMU_IMG, "create", "-f", "qcow2", disk_path, size_str], timeout=180)
            if rc != 0:
                return {"ok": False, "error": f"创建系统盘失败: {err or out}"}
        content, _boot_notes = _ensure_macos_boot_args(content)
        tmp = os.path.join(PVE_CONF_DIR, f"{vmid}-fnvm.xml")
        try:
            os.makedirs(PVE_CONF_DIR, exist_ok=True)
            Path(tmp).write_text(content, encoding="utf-8")
        except Exception as e:
            return {"ok": False, "error": f"写临时 XML 失败: {e}"}
        rc, out, err = virsh(["define", tmp])
        if rc != 0:
            return {"ok": False, "error": f"virsh define 失败: {err or out}"}
        mname = re.search(r"<name>\s*([^<\s]+)\s*</name>", content)
        if mname and managed_mark(mname.group(1), "created"):
            pass
        return {"ok": True, "vmid": vmid, "mode": "libvirt",
                "name": mname.group(1) if mname else None,
                "disk": disk_path, "install": install or None,
                "note": "已创建系统盘并注册 domain，可在控制台启动安装 macOS。"}

    # PVE .conf 模板：写入 qemu-server 配置目录
    os.makedirs(PVE_CONF_DIR, exist_ok=True)
    conf_path = os.path.join(PVE_CONF_DIR, f"{vmid}.conf")
    if os.path.exists(conf_path):
        return {"ok": False, "error": f"VMID {vmid} 的配置已存在"}
    # USB 直通留空时去掉 usb0 行，避免生成 `usb0: host=` 非法配置
    if not str(subs.get("USB", "")).strip():
        content = re.sub(r"^\s*usb0:.*$", "", content, flags=re.M)
    try:
        Path(conf_path).write_text(content, encoding="utf-8")
    except Exception as e:
        return {"ok": False, "error": f"写配置失败（是否以 root 运行 / 目录只读？）: {e}"}
    return {
        "ok": True,
        "vmid": vmid,
        "mode": "pve",
        "conf_path": conf_path,
        "note": "配置已写入；飞牛/PVE 体系请用 `qm start <vmid>` 或刷新虚拟机列表使其生效。",
    }


# ---------- 黄金镜像 qcow2 overlay 派生（0.4.0） ----------
# 目标：不动 52GB 黄金镜像，用 qcow2 backing file 派生一份轻量副本用于测试。
# 源域 XML 优先通过 virsh dumpxml 读取（真机上已跑通的配置，无需猜测/脱敏），
# 读不到时回退到内置的 macOS-golden.xml 模板。
def _parse_disk_size(text, min_gib=10):
    """把磁盘大小写成 qemu-img 可接受的尺寸串（如 120G / 64G / 1T）。

    接受纯数字（按 GiB）、数字+单位（K/M/G/T/P，可带 B 后缀）；
    折算成 GiB 后不得小于 min_gib。返回 (size_str, None) 或 (None, 中文错误)。
    """
    s = str(text or "").strip()
    if not s:
        return None, "请填写磁盘大小"
    m = re.match(r"^(\d+(?:\.\d+)?)\s*([KMGTP]?B?)$", s, re.I)
    if not m:
        return None, "磁盘大小写成 数字+单位，如 120G"
    num, unit = m.group(1), m.group(2).upper()
    unit = unit.rstrip("B") or "G"
    if unit not in ("K", "M", "G", "T", "P"):
        return None, "磁盘大小单位仅支持 K/M/G/T/P"
    _gib = {"K": 1 / 1024 / 1024, "M": 1 / 1024, "G": 1, "T": 1024, "P": 1024 * 1024}
    gib = float(num) * _gib[unit]
    if gib < min_gib:
        return None, "系统盘至少 %.0f GiB（约 %dG），当前 %.1fG 偏小，macOS 装不进去" % (min_gib, min_gib, gib)
    return num + unit, ""


# 内存(MB)与 CPU 核数的合理范围，前后端口径一致
MEM_MIN, MEM_MAX = 1024, 131072
CORES_MIN, CORES_MAX = 1, 32

def _num_spec(raw, lo, hi, label, unit):
    """校验单个规格项为正整数且在 [lo, hi] 内；返回 (值, 错误)。"""
    s = str(raw or "").strip()
    if not re.match(r"^\d+$", s):
        return None, "%s需填正整数" % label
    v = int(s)
    if not lo <= v <= hi:
        return None, "%s需在 %d-%d %s之间" % (label, lo, hi, unit)
    return v, ""

def _validate_spec(mem, cores):
    """校验内存(MB)与核数；返回 (mem_val, cores_val, 错误)。"""
    mv, e1 = _num_spec(mem, MEM_MIN, MEM_MAX, "内存", "MB")
    if e1:
        return None, None, e1
    cv, e2 = _num_spec(cores, CORES_MIN, CORES_MAX, "CPU 核数", "核")
    if e2:
        return None, None, e2
    return mv, cv, ""


def _resolve_bridge(bridge):
    """网桥留空时取宿主机首个真实网桥；返回 (bridge, None) 或 (None, 错误)。"""
    b = str(bridge or "").strip()
    if b:
        return b, ""
    names = _bridge_names()
    if names:
        return names[0], ""
    return None, "未检测到可用网桥，请在存储/网络设置里填写网桥名称"


def _rand_mac():
    return "52:54:00:" + ":".join("%02x" % b for b in os.urandom(3))


def _set_attr(xml, tag, attr, value):
    """替换某个标签的第一个同名属性值，保留引号风格与其余属性。"""
    pat = r"(<%s\b[^>]*?\b%s\s*=\s*)(['\"])([^'\"]*)(\2)" % (tag, attr)
    return re.sub(pat, lambda m: m.group(1) + m.group(2) + str(value) + m.group(4),
                  xml, count=1, flags=re.S)


def _tag_body(xml, tag, value):
    """替换标签正文，保留其属性。"""
    pat = r"(<%s\b[^>]*>)\s*[^<]*\s*(</%s>)" % (tag, tag)
    return re.sub(pat, lambda m: m.group(1) + str(value) + m.group(2),
                  xml, count=1, flags=re.S)


def _source_files(xml):
    """域 XML 里所有属于该域的镜像文件。

    0.5.9：黄金域把「安装盘/系统盘」挂在 <qemu:commandline> 的 -drive 参数里，
    只扫 <source file=> 会漏掉它们 —— 副本少几块盘、OpenCore 里连引导项都没有。
    这里同时解析 <qemu:arg value='-drive'/> 后面的参数串与自带 file= 的 -drive。
    """
    files = re.findall(r"<source\s+file\s*=\s*['\"]([^'\"]+)['\"]", xml)
    args = re.findall(r"<qemu:arg\s+value\s*=\s*['\"]([^'\"]*)['\"]", xml)
    for i, a in enumerate(args):
        spec = ""
        if a.strip() == "-drive" and i + 1 < len(args):
            spec = args[i + 1]
        elif a.strip().startswith("-drive"):
            spec = a.strip()[len("-drive"):].lstrip(",")
        if not spec:
            continue
        m = re.search(r"(?:^|,)\s*file=([^,]*)", spec)
        if m and m.group(1).strip():
            files.append(m.group(1).strip())
    out = []
    for f in files:
        if f and f not in out:
            out.append(f)
    return out


def _port_free(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("0.0.0.0", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def _pick_ports(count, avoid=(), start=2300, end=2899):
    """0.5.9：给副本重分配 -netdev hostfwd 端口。

    源域的 hostfwd（如 2222/2223 SSH）会被原样复制进副本，副本启动时
    qemu 报 "Could not set up host forwarding rule" 直接起不来。
    """
    picks = []
    avoid = set(int(a) for a in avoid if str(a).isdigit())
    p = start
    while len(picks) < count and p <= end:
        if p not in avoid and _port_free(p):
            picks.append(p)
        p += 1
    while len(picks) < count:      # 兜底：端口池耗尽时仍给出确定值
        picks.append(start + len(picks))
    return picks


def _set_video_model(out, mtype, vram):
    """只改 <video> 块里的 <model>，不动 <interface> 下的 <model>。"""
    m = re.search(r"<video\b.*?</video>", out, flags=re.S)
    if not m:
        if "</devices>" not in out:
            return out
        blk = ("    <video>\n"
               "      <model type='%s' vram='%s' heads='1' primary='yes'/>\n"
               "    </video>\n" % (mtype, vram))
        return out.replace("</devices>", blk + "  </devices>", 1)
    blk = m.group(0)
    new_model = "<model type='%s' vram='%s' heads='1' primary='yes'/>" % (mtype, vram)
    if re.search(r"<model\b", blk):
        nb = re.sub(r"<model\b[^>]*/>", new_model, blk, count=1)
    else:
        nb = blk.replace("</video>", "  " + new_model + "\n  </video>")
    return out.replace(blk, nb)


def _golden_template():
    path = os.path.join(TEMPLATE_DIR, "macOS-golden.xml")
    if not os.path.isfile(path):
        return None
    return Path(path).read_text(encoding="utf-8")


def _render_golden_template(ctx):
    """内置模板 fallback：把 {{KEY}} 占位符替换为实际值。"""
    tpl = _golden_template()
    if tpl is None:
        return None
    for k, v in ctx.items():
        if SAFE_NAME.match(k or ""):
            tpl = tpl.replace("{{" + k + "}}", str(v))
    return tpl


def _bind_loopback(xml):
    """把 qemu 对外直连端口（VNC / 串口 / SSH hostfwd）的绑定地址收窄到回环。

    这些端口若绑 0.0.0.0 会旁路应用鉴权层被同网段直连；后端网页控制台与
    客机连接都走本机 127.0.0.1，收窄不影响现有功能，仅砍掉外部独立客户端直连。
    """
    if not xml:
        return xml
    # VNC <graphics ... listen='0.0.0.0'>
    xml = re.sub(r"(listen\s*=\s*)(['\"])0\.0\.0\.0(\2)",
                 lambda m: m.group(1) + m.group(2) + "127.0.0.1" + m.group(3), xml)
    # <listen type='address' address='0.0.0.0'/>
    xml = re.sub(r"(<listen\b[^>]*\baddress\s*=\s*)(['\"])0\.0\.0\.0(\2)",
                 lambda m: m.group(1) + m.group(2) + "127.0.0.1" + m.group(3), xml)
    # serial/console <source mode='bind' host='0.0.0.0'/>
    xml = re.sub(r"(<source\b[^>]*?\bhost\s*=\s*)(['\"])0\.0\.0\.0(\2)",
                 lambda m: m.group(1) + m.group(2) + "127.0.0.1" + m.group(3), xml)
    # -netdev user hostfwd=tcp:0.0.0.0:<port>-:<guest>
    xml = xml.replace("hostfwd=tcp:0.0.0.0:", "hostfwd=tcp:127.0.0.1:")
    return xml


def derive_domain_xml(xml, ctx):
    """从源域 XML 派生一份独立配置：换名/UUID/MAC/磁盘/NVRAM/VNC/串口。

    用字符串级替换而非 XML 解析重写，避免破坏 qemu:commandline 命名空间与
    libvirt 对原始格式的容忍度；未命中的字段保持原样。
    """
    out = xml
    out = _tag_body(out, "name", ctx["name"])
    out = _tag_body(out, "uuid", ctx["uuid"])
    out = _tag_body(out, "memory", ctx["memory_kib"]) if ctx.get("memory_kib") else out
    out = _tag_body(out, "vcpu", ctx["cores"]) if ctx.get("cores") else out
    out = _set_attr(out, "mac", "address", ctx["mac"])
    out = _set_attr(out, "graphics", "port", ctx["vnc_port"])
    # 0.5.2：真机黄金域是 <graphics type='vnc' port='-1' autoport='yes'/>，
    # 端口在启动那一刻才由 libvirt 分配。只改 port 而不锁 autoport，副本每次
    # 启动拿到的端口都可能不同（cmd1 曾 5902、cmd2 5903 纯属碰巧），外部 VNC
    # 客户端和派生表单里填的端口就对不上。define 前必须同时把 autoport 固定。
    out = _set_attr(out, "graphics", "autoport", "no")
    if not re.search(r"<graphics\b[^>]*\bautoport\s*=", out, flags=re.S):
        out = re.sub(r"<graphics\b", "<graphics autoport='no'", out, count=1)
    # serial tcp：libvirt 用 <source mode='bind' ... service='4555'/>
    # 0.4.2：源域通常有 <serial> 与 <console> 两个 tcp chardev（同一 alias），
    # 只改第一个会让 console 残留原端口，与原域抢占 4555。两个都要改。
    out = re.sub(r"(<source\b[^>]*?\bservice\s*=\s*)(['\"])([^'\"]*)(\2)",
                 lambda m: m.group(1) + m.group(2) + str(ctx["serial_port"]) + m.group(4),
                 out, flags=re.S)
    # 0.4.2：真机实测——沿用源域 seclabel 会让 libvirt 拒绝启动副本：
    # "Setting different DAC user or group on <复制盘> which is already in use"
    # （复制盘属主为 root，而源域 imagelabel 是 +64055:+64055；AppArmor 也会复用
    # libvirt-<原UUID> profile）。后端以 root 运行，复制盘属主恒为 root，故用 +0:+0
    # 静态标签并关闭 relabel，AppArmor 改为 none。该组合已在真机 define+start 验证。
    out = re.sub(r"<seclabel\b[^>]*\bmodel\s*=\s*(['\"])apparmor\1[^>]*>.*?</seclabel>",
                 "<seclabel type='none' model='apparmor'/>", out, flags=re.S)
    out = re.sub(r"<seclabel\b[^>]*\bmodel\s*=\s*(['\"])dac\1[^>]*>.*?</seclabel>",
                 "<seclabel type='static' model='dac' relabel='no'>\n"
                 "    <label>+0:+0</label>\n    <imagelabel>+0:+0</imagelabel>\n"
                 "  </seclabel>", out, flags=re.S)
    # NVRAM（macOS 引导变量必须每个域独立，不能共享）
    if re.search(r"<nvram\b[^>]*>", out):
        out = _set_attr(out, "nvram", "file", ctx["nvram"]) if re.search(
            r"<nvram\b[^>]*\bfile\s*=", out) else _tag_body(out, "nvram", ctx["nvram"])
    # 0.5.9：显示模型。真机实测 macOS 26(Tahoe) 在 vmvga 下 WindowServer 满核
    # 空转、画面冻帧；换成标准 VGA（64MB vgamem）后桌面正常渲染。
    video = (ctx.get("video") or "vga").lower()
    if video in ("vga", "std"):
        out = _set_video_model(out, "vga", "65536")
    elif video in ("vmvga", "vmware"):
        out = _set_video_model(out, "vmvga", "16384")
    # 0.5.9：-netdev user hostfwd 端口不能与源域撞车（2222/2223 会直接启动失败）
    ports = ctx.get("hostfwd_ports") or []
    if ports:
        box = {"i": 0}

        def _nextport(m):
            i = box["i"]
            if i >= len(ports):
                return m.group(1) + m.group(2)
            box["i"] = i + 1
            return m.group(1) + str(ports[i])

        out = re.sub(r"(hostfwd=tcp:0\.0\.0\.0:)(\d+)", _nextport, out)
    # 磁盘：黄金镜像盘 → overlay；小盘 → 复制后的副本
    def repl(m):
        quote, path, end = m.group(2), m.group(3), m.group(4)
        new = ctx["disk_map"].get(path)
        if path == ctx["golden"]:
            new = ctx["overlay"]
        return m.group(1) + quote + (new or path) + end
    out = re.sub(r"(<source\s+file\s*=\s*)(['\"])([^'\"]*)(['\"])", repl, out)
    # VNC / 串口 / SSH hostfwd 绑定地址统一收窄到回环，旁路直连不再对外
    out = _bind_loopback(out)
    return out


# ---------- 0.12.30：母机固化为黄金镜像 ----------
# 把一台已装通、关机的母机系统盘拍平成独立、可作 overlay backing file 的黄金 qcow2，
# 供「派生副本」批量复制；引导/安装小盘不作为黄金母盘，派生时仍从源域复制。
_BOOT_DISK_RE = re.compile(r"(esp|efi|boot|opencore|opencode|install|ins|recovery|opnik)", re.I)


def _pick_golden_disk(files, size_of=None):
    """从域磁盘里挑适合固化成黄金母盘的那块：优先数据大盘，排除引导/安装小盘。

    size_of(path)->int 可注入便于自测；缺省按文件实际大小。返回 (path, size)，找不到返回 (None, 0)。
    """
    def _size(p):
        try:
            return size_of(p) if size_of else os.path.getsize(p)
        except OSError:
            return -1

    scored = []
    for p in files:
        if not p or not os.path.isfile(p):
            continue
        scored.append((p, _size(p)))
    data = [(p, s) for p, s in scored if not _BOOT_DISK_RE.search(os.path.basename(p))]
    pool = data or scored
    pool = [x for x in pool if x[1] >= 0]
    if not pool:
        return None, 0
    pool.sort(key=lambda x: x[1], reverse=True)
    return pool[0]


def vm_goldenize(payload):
    """POST /api/vm/goldenize：把关机母机的系统盘拍平成黄金 qcow2（后台任务）。

    payload:
      source      源母机域名/UUID（必填，必须存在且已关机）
      disk        要固化的源盘绝对路径（可选，留空自动选最大数据盘）
      outdir      黄金镜像输出目录（/volN 白名单，必填）
      name        黄金镜像文件名（可选，默认 <source>-golden.qcow2）
      compress    是否 -c 压缩（可选，默认 false）
      set_default 固化后是否设为默认黄金镜像（可选，默认 true）
    """
    res = {"ok": False}
    payload = payload or {}
    source = str(payload.get("source", "")).strip()
    if not SAFE_NAME.match(source):
        res["error"] = "非法母机名称（仅允许字母数字 _ . -，1-64 位）"; return res
    rc, _, _ = virsh(["dominfo", source], timeout=15)
    if rc != 0:
        res["error"] = "母机域不存在: " + source; return res
    state = _domain_running(source)
    if state is None:
        res["error"] = "无法读取母机运行状态，请确认 libvirtd 正常后重试"; return res
    if state:
        res["error"] = "固化要求母机处于关机状态（运行中直接读盘会得到不一致的镜像）"; return res

    xml = vm_xml(source)
    if xml is None:
        res["error"] = "读不到母机域 XML"; return res
    files = [p for p in _source_files(xml) if os.path.isfile(p)]
    if not files:
        res["error"] = "母机没有可固化的磁盘文件"; return res

    # 指定源盘：必须属于该母机，避免把别的域/系统盘拍进去
    disk = str(payload.get("disk", "") or "").strip()
    if disk:
        if _safe_volume_path(disk, must_file=True) is None:
            res["error"] = "指定源盘路径不在 /volN 数据卷白名单或越界"; return res
        if os.path.realpath(disk) not in (os.path.realpath(f) for f in files):
            res["error"] = "指定源盘不属于该母机域"; return res
        src_disk, src_size = disk, _size_or_zero(disk)
    else:
        src_disk, src_size = _pick_golden_disk(files)
        if not src_disk:
            res["error"] = "未能识别母机可固化的磁盘，请在高级选项里手动指定源盘路径"; return res

    outdir = str(payload.get("outdir", "") or "").strip().rstrip("/")
    if not outdir:
        res["error"] = "请填写黄金镜像输出目录（/volN 数据卷下）"; return res
    if _safe_volume_path(outdir) is None:
        res["error"] = "输出目录必须位于 /volN 数据卷下，且不能越界"; return res

    fname = str(payload.get("name", "") or "").strip()
    if not fname:
        fname = "%s-golden.qcow2" % source
    if not re.match(r"^[A-Za-z0-9_\-.]{1,120}$", fname) or not fname.lower().endswith(".qcow2"):
        res["error"] = "黄金镜像文件名仅允许字母数字 _ . -，须以 .qcow2 结尾"; return res
    dst = os.path.join(outdir, fname)
    if _safe_volume_path(dst) is None:
        res["error"] = "黄金镜像目标路径越界"; return res
    if os.path.exists(dst):
        res["error"] = "目标黄金镜像已存在，避免覆盖: " + dst; return res

    compress = bool(payload.get("compress", False))
    set_default = str(payload.get("set_default", "true")).lower() not in ("0", "false", "no", "off", "")
    tid = _transfer_new("goldenize", source)
    th = threading.Thread(target=_vm_goldenize_work, name="fnvm-goldenize",
                          args=(tid, source, src_disk, dst, compress, set_default, fname), daemon=True)
    th.start()
    return {"ok": True, "task": tid, "source": source, "disk": src_disk,
            "golden": dst, "compress": compress, "set_default": set_default}


def _size_or_zero(p):
    try:
        return os.path.getsize(p)
    except OSError:
        return 0


def _vm_goldenize_work(tid, source, src_disk, dst, compress, set_default, fname):
    job = _TRANSFER.get(tid)
    outdir = os.path.dirname(dst)
    try:
        os.makedirs(outdir, exist_ok=True)
        src_size = _size_or_zero(src_disk)
        _transfer_update(tid, total=1, bytes_total=src_size, bytes_done=0, pct=0)
        _transfer_step(tid, "拍平母机系统盘 → 黄金镜像（%s）" % os.path.basename(src_disk))
        argv = [QEMU_IMG, "convert", "-O", "qcow2"]
        if compress:
            argv.append("-c")
        argv += [src_disk, dst]
        rc, out, err = run_cmd(argv, timeout=6 * 3600)
        if rc != 0:
            if os.path.exists(dst):
                try:
                    os.remove(dst)
                except OSError:
                    pass
            raise RuntimeError("qemu-img convert 失败: " + (err or out)[:200])
        info = _qemu_img_size(dst) or {}
        dst_size = info.get("actual") or _size_or_zero(dst)
        if set_default:
            sr = golden_cfg_save({"golden": dst, "dir": outdir})
            if not sr.get("ok"):
                log("goldenize: 设为默认黄金镜像失败: " + sr.get("error", ""))
        result = {"ok": True, "golden": dst, "source": source, "disk": src_disk,
                  "fname": fname, "size": dst_size, "human": human_size(dst_size),
                  "virtual": info.get("virtual", 0), "compress": compress,
                  "set_default": set_default,
                  "note": "黄金镜像保持只读；派生副本写入全部落在 overlay。"}
        _transfer_update(tid, bytes_done=dst_size, pct=100, result=result, finished=int(time.time()))
        log("goldenize ok: %s → %s" % (src_disk, dst))
    except Exception as exc:
        if os.path.exists(dst):
            try:
                os.remove(dst)
            except OSError:
                pass
        err = "固化黄金镜像失败: " + str(exc)
        if job:
            _transfer_update(tid, result={"ok": False, "error": err},
                             error=err, finished=int(time.time()))
        log("goldenize failed: " + err)


def _drop_missing_disks(xml, missing_paths):
    """1.5.9：派生前剔除 XML 中指向不存在文件的磁盘块与 -drive 参数。"""
    for p in missing_paths or []:
        if not p:
            continue
        ep = re.escape(p)
        xml = re.sub(r"<disk\b[^>]*>(?:(?!</disk>).)*?<source\s+file\s*=\s*['\"]"
                     + ep + r"['\"][^>]*/?>(?:(?!</disk>).)*?</disk>\s*",
                     "", xml, flags=re.S)
        xml = re.sub(r"<qemu:arg\s+value\s*=\s*['\"]-drive['\"]\s*/>\s*"
                     r"<qemu:arg\s+value\s*=\s*['\"][^'\"]*" + ep
                     + r"[^'\"]*['\"]\s*/>\s*", "", xml, flags=re.S)
        xml = re.sub(r"<qemu:arg\s+value\s*=\s*['\"][^'\"]*" + ep
                     + r"[^'\"]*['\"]\s*/>\s*", "", xml, flags=re.S)
    return xml


def _pick_esp_near(golden, outdir, name):
    """在黄金镜像同目录找一个可用的 OpenCore/ESP 小盘，派生时副本化。"""
    gdir = os.path.dirname(golden)
    cands = []
    try:
        for fn in sorted(os.listdir(gdir)):
            if fn == os.path.basename(golden):
                continue
            if not re.search(r"\.(img|raw)$", fn, re.I):
                continue
            if re.search(r"(esp|efi|opencore|opencode|oc)", fn, re.I):
                cands.append(os.path.join(gdir, fn))
    except OSError:
        pass
    if not cands:
        return ""
    src = cands[0]
    dst = os.path.join(outdir, name + "-esp.img")
    try:
        if os.path.abspath(src) != os.path.abspath(dst):
            shutil.copy2(src, dst)
        return dst
    except Exception as exc:
        log("copy esp %s failed: %s" % (src, exc))
        return ""


# ---------- 1.7.0：一键下载/安装 macOS ----------
_PCI_CLASS_NAMES = {
    "01": "存储控制器", "02": "网络控制器", "03": "显示控制器",
    "04": "多媒体设备", "06": "桥设备", "0c": "串行总线控制器",
    "0d": "无线控制器", "0f": "加密控制器", "80": "其他设备",
}


def host_limits():
    """返回宿主可用于虚拟机的内存/核数，供前端给默认值与校验提示。"""
    mem_mb = 0
    try:
        pages = os.sysconf("SC_PHYS_PAGES")
        page_size = os.sysconf("SC_PAGE_SIZE")
        mem_mb = int(pages * page_size // (1024 * 1024))
    except Exception:
        pass
    cpus = os.cpu_count() or 0
    usable = max(0, mem_mb - 768) if mem_mb else 0
    return {"memory_mb": mem_mb, "usable_memory_mb": usable, "cpus": cpus}


def host_arch():
    """返回标准化宿主架构：x86_64 / arm64 / 其它原样。"""
    m = (_host_platform.machine() or "").strip().lower()
    if m in ("x86_64", "amd64", "x64"):
        return "x86_64"
    if m in ("aarch64", "arm64"):
        return "arm64"
    return m or "unknown"


def macos_host_support():
    """当前宿主架构对应的 macOS 支撑状态（1.8.0 起 x86 / ARM 分包）。"""
    arch = host_arch()
    if arch == "x86_64":
        return {
            "arch": arch, "supported": True, "version": "26",
            "name": "macOS 26 Tahoe（x86_64）", "reason": "",
        }
    if arch == "arm64":
        return {
            "arch": arch, "supported": False, "version": "27",
            "name": "macOS 27 Golden Gate（arm64）",
            "reason": "ARM 版 macOS 27 需要 Apple Silicon 的 vmapple 虚拟化环境，当前版本暂未开放一键安装",
        }
    return {
        "arch": arch, "supported": False, "version": "", "name": "",
        "reason": "不支持的宿主架构：%s" % arch,
    }


def _read_text(path, default=""):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read().strip()
    except OSError:
        return default


def _iommu_group_of(pci_base, bdf):
    link = os.path.join(pci_base, bdf, "iommu_group")
    try:
        if os.path.islink(link):
            return os.path.basename(os.path.realpath(link))
    except OSError:
        pass
    groups = os.environ.get("FNVM_IOMMU_GROUPS", "/sys/kernel/iommu_groups")
    try:
        for g in os.listdir(groups):
            if os.path.exists(os.path.join(groups, g, "devices", bdf)):
                return g
    except OSError:
        pass
    return ""


def hardware_devices():
    """枚举可供直通的 PCI/GPU 与 USB 设备（只读 /sys，不修改宿主绑定）。"""
    warnings = []
    pci, usb = [], []
    pci_base = os.environ.get("FNVM_SYSFS_PCI", "/sys/bus/pci/devices")
    if os.path.isdir(pci_base):
        for bdf in sorted(os.listdir(pci_base)):
            if not _BDF_RE.match(bdf):
                continue
            full = os.path.join(pci_base, bdf)
            class_id = _read_text(os.path.join(full, "class")).lower()
            if not class_id.startswith("0x"):
                class_id = "0x" + class_id
            ccode = class_id[2:4] if len(class_id) >= 6 else ""
            # 宿主桥/PCIe 桥不能直通，也不建议展示，避免误选后宿主失联
            if ccode == "06":
                continue
            vendor = _read_text(os.path.join(full, "vendor")).lower()
            product = _read_text(os.path.join(full, "device")).lower()
            drv = ""
            try:
                if os.path.islink(os.path.join(full, "driver")):
                    drv = os.path.basename(os.path.realpath(os.path.join(full, "driver")))
            except OSError:
                pass
            grp = _iommu_group_of(pci_base, bdf)
            cname = _PCI_CLASS_NAMES.get(ccode, "PCI 设备")
            label = "%s [%s:%s] %s" % (cname, vendor.replace("0x", ""), product.replace("0x", ""), bdf)
            if ccode == "03":
                warn = "显卡直通：宿主会失去该 GPU 输出；macOS 仅部分 AMD 显卡可驱动，建议保留虚拟显卡兜底"
            elif ccode == "02":
                warn = "网卡直通：宿主将失去这块网卡，请确认不是管理口"
            elif ccode == "01":
                warn = "存储控制器直通可能导致宿主磁盘不可用，通常不要选"
            elif not grp:
                warn = "未检测到 IOMMU 分组，请先在 BIOS 开启 VT-d/AMD-Vi 并确认内核启用 IOMMU"
            elif drv == "vfio-pci":
                warn = "已绑定 vfio-pci，可直接直通"
            else:
                warn = "当前由 %s 驱动，启动时由 libvirt 尝试托管解绑；失败需手动绑定 vfio-pci" % (drv or "宿主驱动")
            pci.append({
                "type": "pci", "address": bdf, "vendor": vendor, "product": product,
                "class_id": class_id, "class_name": cname, "label": label,
                "driver": drv, "iommu_group": grp, "warning": warn,
                "recommended": bool(ccode == "03" and (vendor.lower() in ("0x1002",))),
            })
    else:
        warnings.append("未找到 /sys/bus/pci/devices，无法枚举 PCI 设备")
    if not any(x.get("iommu_group") for x in pci):
        warnings.append("未检测到可用的 IOMMU 分组；使用 PCI/GPU 直通前请开启 VT-d/AMD-Vi 并启用 iommu")
    if pci and not any(x.get("class_id", "").startswith("0x03") for x in pci):
        warnings.append("未检测到显示控制器；仍可使用网页虚拟显卡")

    usb_base = os.environ.get("FNVM_SYSFS_USB", "/sys/bus/usb/devices")
    if os.path.isdir(usb_base):
        for dev in sorted(os.listdir(usb_base)):
            full = os.path.join(usb_base, dev)
            if not os.path.isdir(full):
                continue
            v = _read_text(os.path.join(full, "idVendor")).lower()
            pr = _read_text(os.path.join(full, "idProduct")).lower()
            if not v or not pr:
                continue
            bclass = _read_text(os.path.join(full, "bDeviceClass"))
            prodname = _read_text(os.path.join(full, "product")) or "USB 设备"
            vendor_name = _read_text(os.path.join(full, "manufacturer")) or ""
            if bclass == "09" or re.search(r"root hub|usb hub", prodname, re.I):
                continue
            label = ("%s %s" % (vendor_name, prodname)).strip() + " [%s:%s]" % (v, pr)
            usb.append({
                "type": "usb", "vendor": v, "product": pr,
                "busnum": _read_text(os.path.join(full, "busnum")),
                "devnum": _read_text(os.path.join(full, "devnum")),
                "label": label, "warning": "", "recommended": False,
            })
    else:
        warnings.append("未找到 /sys/bus/usb/devices，无法枚举 USB 设备；可在高级栏手填 usb:VENDOR:PRODUCT")
    return {"ok": True, "pci": pci, "usb": usb, "warnings": warnings}


def _ovmf_files():
    """定位 OVMF CODE/VARS 模板；可用环境变量覆盖（自测或特殊固件路径）。"""
    env_code = os.environ.get("FNVM_OVMF_CODE", "")
    env_vars = os.environ.get("FNVM_OVMF_VARS", "")
    if env_code and env_vars and os.path.isfile(env_code) and os.path.isfile(env_vars):
        return env_code, env_vars
    pairs = [
        ("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"),
        ("/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/OVMF/OVMF_VARS.fd"),
        ("/usr/share/edk2/ovmf/OVMF_CODE.fd", "/usr/share/edk2/ovmf/OVMF_VARS.fd"),
        ("/usr/share/edk2-ovmf/x64/OVMF_CODE.fd", "/usr/share/edk2-ovmf/x64/OVMF_VARS.fd"),
        ("/usr/share/qemu/OVMF_CODE.fd", "/usr/share/qemu/OVMF_VARS.fd"),
    ]
    for c, v in pairs:
        if os.path.isfile(c) and os.path.isfile(v):
            return c, v
    if env_code and os.path.isfile(env_code):
        for _, v in pairs:
            if os.path.isfile(v):
                return env_code, v
    return "", ""


def _free_bytes(path):
    probe = os.path.abspath(path)
    while probe and not os.path.exists(probe):
        parent = os.path.dirname(probe)
        if parent == probe:
            break
        probe = parent
    try:
        return shutil.disk_usage(probe).free
    except Exception:
        return 0


def _mark_disk_readonly(xml, path):
    """给指向 path 的 <disk> 块补 <readonly/>，避免多个 VM 共写同一恢复镜像。"""
    if not xml or not path:
        return xml
    pat = r"<disk\b[^>]*>(?:(?!</disk>).)*?</disk>"
    def repl(m):
        blk = m.group(0)
        if path not in blk:
            return blk
        if re.search(r"<readonly\b", blk):
            return blk
        return blk.replace("</disk>", "      <readonly/>\n    </disk>", 1)
    return re.sub(pat, repl, xml, flags=re.S)


def _set_disk_format(xml, path, fmt):
    """把指向 path 的 <disk> 驱动的 type 改为 fmt（例如安装盘用 qcow2 overlay）。"""
    if not xml or not path:
        return xml
    pat = r"<disk\b[^>]*>(?:(?!</disk>).)*?</disk>"
    def repl(m):
        blk = m.group(0)
        if path not in blk:
            return blk
        return re.sub(r"(<driver\b[^>]*\btype=['\"])[^'\"]+(['\"])", r"\g<1>" + fmt + r"\g<2>", blk, count=1)
    return re.sub(pat, repl, xml, flags=re.S)


def _quick_bool(v, default=True):
    if v is None:
        return default
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def quick_install(payload):
    """POST /api/vm/quick-install：一键准备 macOS 安装（后台任务）。

    payload:
      name, mode=recovery|golden, memory_mb, cores, disk_size/disk_gb,
      storage_dir, bridge, os_type=latest|default, passthrough=[...], start
    """
    p = payload or {}
    res = {"ok": False}
    name = str(p.get("name") or "").strip()
    if not SAFE_NAME.match(name):
        res["error"] = "非法虚拟机名称（仅允许字母数字 _ . -，1-64 位）"
        return res
    mode = str(p.get("mode") or p.get("source_mode") or "recovery").strip().lower()
    if mode in ("golden", "local", "existing", "golden-image"):
        mode = "golden"
    else:
        mode = "recovery"

    support = macos_host_support()
    if not support["supported"]:
        res["error"] = support["reason"]
        return res

    host = host_limits()
    default_mem = 8192
    mem_raw = p.get("memory_mb") if p.get("memory_mb") is not None else (p.get("mem") or default_mem)
    mem, err = _num_spec(mem_raw, 8192, MEM_MAX, "内存", "MB")
    if err:
        res["error"] = err
        return res
    if host["memory_mb"] and mem > host["memory_mb"] - 768:
        res["error"] = "内存最多可分配 %d MB（宿主共 %d MB，需预留至少 768 MB）" % (
            host["memory_mb"] - 768, host["memory_mb"])
        return res
    cores_raw = p.get("cores") if p.get("cores") is not None else (p.get("vcpus") or DEFAULTS.get("cores") or "4")
    cores, err = _num_spec(cores_raw, 2, CORES_MAX, "CPU 核数", "核")
    if err:
        res["error"] = err
        return res

    disk_raw = p.get("disk_size") if p.get("disk_size") is not None else (
        p.get("disk_gb") if p.get("disk_gb") is not None else (p.get("disk") or DEFAULTS.get("disksize") or "120G"))
    disk_raw = str(disk_raw).strip()
    if re.fullmatch(r"\d+(?:\.\d+)?", disk_raw):
        disk_raw += "G"
    disk_size, err = _parse_disk_size(disk_raw, min_gib=40)
    if err:
        res["error"] = err
        return res

    storage_dir = str(p.get("storage_dir") or p.get("dir") or DEFAULTS.get("storage") or "").strip().rstrip("/")
    if not storage_dir:
        res["error"] = "请选择 macOS 虚拟机存储目录（/volN 下）"
        return res
    if _safe_volume_path(storage_dir) is None:
        res["error"] = "存储目录必须位于 /volN 数据卷下，且不能越界"
        return res
    if os.path.exists(storage_dir) and not os.path.isdir(storage_dir):
        res["error"] = "存储目录不是文件夹: " + storage_dir
        return res
    if _free_bytes(storage_dir) and _free_bytes(storage_dir) < 1024 * 1024 * 1024:
        res["error"] = "存储卷剩余空间不足 1 GB，无法安装 macOS"
        return res

    # 一键安装模板使用 QEMU user 网络（NAT），无需宿主机网桥，也不因无网桥而拒绝创建
    bridge = ""

    raw_hw = p.get("passthrough") if p.get("passthrough") is not None else (p.get("hostdevs") or p.get("usb") or [])
    hostdevs, err = _parse_hostdevs(raw_hw)
    if err:
        res["error"] = err
        return res

    golden = ""
    if mode == "golden":
        golden = str(p.get("golden") or _golden_default() or "").strip()
        if not golden:
            res["error"] = "没有可用的黄金镜像；请先固化一台母机，或改用苹果官方恢复安装"
            return res
        if _safe_volume_path(golden, must_file=True) is None:
            res["error"] = "黄金镜像必须是 /volN 数据卷下已存在的 qcow2 文件"
            return res

    os_type = str(p.get("os_type") or "latest").strip().lower()
    if os_type not in ("latest", "default"):
        os_type = "latest"

    # 同名域 / 同名输出目录直接拒绝，避免覆盖
    rc, _, _ = virsh(["dominfo", name], timeout=12)
    if rc == 0:
        res["error"] = "虚拟机 %s 已存在，请换一个名称" % name
        return res
    vm_dir = os.path.join(storage_dir, name)
    if _safe_volume_path(vm_dir) is None:
        res["error"] = "虚拟机目录路径非法或过长: " + vm_dir
        return res
    if os.path.isdir(vm_dir) and os.listdir(vm_dir):
        res["error"] = "存储目录下已存在同名文件夹且非空: %s" % vm_dir
        return res

    used = _used_guest_ports()
    vnc_port = _pick_vnc_port(used)
    used.add(vnc_port)
    serial_port = _pick_tcp_port(used)

    params = {
        "name": name, "mode": mode, "memory_mb": mem, "cores": cores,
        "disk_size": disk_size, "storage_dir": storage_dir, "bridge": bridge,
        "hostdevs": hostdevs, "golden": golden, "os_type": os_type,
        "vnc_port": vnc_port, "serial_port": serial_port,
        "start": _quick_bool(p.get("start"), True),
    }
    tid = _transfer_new("quick-install", name)
    _transfer_update(tid, total=100, pct=0, step="准备开始…")
    _transfer_step(tid, "开始一键安装 " + name)
    threading.Thread(target=_quick_install_work, args=(tid, params), daemon=True).start()
    res.update({"ok": True, "task": tid, "name": name,
                "vnc_port": vnc_port, "serial_port": serial_port,
                "mode": mode, "disk_size": disk_size,
                "passthrough_count": len(hostdevs)})
    return res


def _vga_is_oc_menu(name):
    """判断当前虚拟屏是否停在 OpenCore 文本菜单。

    OpenCore 菜单的特征是文字集中在画面左上角、其余全黑：左上 25%×20% 区域非黑
    像素密度 ≥1%，整屏占比 ≤2%。OVMF 启动图/Apple logo 不在左上角，内核 verbose
    日志整屏铺满，都会被排除，避免在菜单出现前误发按键。
    """
    tmp = "/tmp/fnvm-oc-%s.png" % re.sub(r"[^A-Za-z0-9]", "", name)[:16]
    try:
        rc, _, _ = run_cmd(["virsh", "screenshot", name, tmp], timeout=25)
        if rc != 0 or not os.path.isfile(tmp):
            return False
        total = _png_ink(tmp)
        top = _png_ink(tmp, box=(0.0, 0.0, 0.25, 0.2))
        return top >= 0.01 and total <= 0.02
    except Exception:
        return False
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


def _quick_recovery_autoboot(name, initial_wait=2.0, deadline=45.0):
    """等待 OpenCore 菜单出现并自动选择第二项 macOS Base System。

    发键后确认菜单已消失；若菜单仍在则重试（最多 3 次）。返回 (是否成功, 说明)。
    """
    time.sleep(initial_wait)
    end = time.time() + deadline
    attempts = 0
    while time.time() < end:
        rc, out, _ = virsh(["domstate", name], timeout=10)
        state = (out or "").strip().lower()
        if rc != 0 or (state and state != "running"):
            return False, "虚拟机未在运行"
        if _vga_is_oc_menu(name):
            attempts += 1
            virsh(["send-key", name, "--codeset", "linux", "KEY_DOWN"], timeout=15)
            time.sleep(0.3)
            virsh(["send-key", name, "--codeset", "linux", "KEY_ENTER"], timeout=15)
            # 确认菜单确实消失（进入内核启动画面/黑屏），避免按键发早了还停在菜单
            leave_end = time.time() + 5.0
            while time.time() < leave_end:
                time.sleep(1.0)
                if not _vga_is_oc_menu(name):
                    return True, "已在 OpenCore 菜单选择 macOS Base System"
            if attempts >= 3:
                return False, "检测到 OpenCore 菜单但自动选择未生效"
        time.sleep(1.0)
    return False, "等待 OpenCore 菜单超时"


def _quick_recovery_nudge_mouse(name, delays=(55, 70, 85, 100, 115, 130)):
    """恢复模式进入图形界面后轻推一下 USB 平板指针。

    macOS Recovery 会停在「Connect a Mouse」等待鼠标移动；这一步在后台按时间点
    切换 QEMU 活动鼠标到绝对定位平板并移动一下，用户无需手动晃动鼠标。
    """
    last = 0
    log("quick nudge %s: thread started" % name)
    for delay in delays:
        time.sleep(max(1, delay - last))
        last = delay
        try:
            rc, out, _ = virsh(["domstate", name], timeout=10)
            log("quick nudge %s: +%ss domstate rc=%s out=%r" % (name, delay, rc, (out or "").strip()[:40]))
            if rc != 0 or "running" not in (out or "").lower():
                return
            idx = None
            rc, info, err = virsh(["qemu-monitor-command", name, "--hmp", "info mice"], timeout=15)
            blob = (info or "") + "\n" + (err or "")
            m = re.search(r"Mouse #(\d+):[^\n]*Tablet", blob, re.I)
            log("quick nudge %s: info rc=%s match=%s blob=%r" % (name, rc, m.group(1) if m else None, blob[:200]))
            if m:
                idx = m.group(1)
                r2, o2, e2 = virsh(["qemu-monitor-command", name, "--hmp", "mouse_set " + idx], timeout=15)
                log("quick nudge %s: mouse_set rc=%s err=%r" % (name, r2, (e2 or "")[:120]))
            elif rc != 0:
                continue
            # HMP 的绝对平板位移按 0..32767 归一，位移要大一点才能在 1280 屏上真正看到指针移动
            r3, o3, e3 = virsh(["qemu-monitor-command", name, "--hmp", "mouse_move 9000 6000"], timeout=15)
            log("quick nudge %s: move1 rc=%s err=%r" % (name, r3, (e3 or "")[:120]))
            time.sleep(0.2)
            r4, o4, e4 = virsh(["qemu-monitor-command", name, "--hmp", "mouse_move -3000 -2000"], timeout=15)
            log("quick nudge %s: move2 rc=%s err=%r" % (name, r4, (e4 or "")[:120]))
        except Exception as exc:
            log("quick nudge %s: exception %s" % (name, exc))
            continue


def _quick_install_work(tid, p):
    name = p["name"]
    mode = p["mode"]
    vm_dir = os.path.join(p["storage_dir"], name)
    created = []
    defined = False
    vm_dir_was_new = not os.path.exists(vm_dir)
    last_step = {"text": ""}

    def say(text, pct=None):
        if not text:
            return
        if pct is not None:
            _transfer_update(tid, pct=max(0, min(99, int(pct))))
        if text != last_step["text"]:
            last_step["text"] = text
            _transfer_step(tid, text)
            _transfer_update(tid, step=text)

    def track(path):
        if path and os.path.abspath(path).startswith(os.path.abspath(vm_dir) + os.sep):
            if path not in created:
                created.append(path)

    try:
        say("检查并准备存储目录…", 3)
        os.makedirs(p["storage_dir"], exist_ok=True)
        if os.path.isdir(vm_dir) and os.listdir(vm_dir) and vm_dir_was_new is False:
            raise RuntimeError("存储目录下已有同名文件夹且非空: " + vm_dir)
        os.makedirs(vm_dir, exist_ok=True)

        install_path = ""
        base_image = ""
        if mode == "golden":
            say("基于黄金镜像创建增量系统盘…", 10)
            disk = os.path.join(vm_dir, name + ".qcow2")
            track(disk)
            rc, out, err = run_cmd([QEMU_IMG, "create", "-f", "qcow2", "-F", "qcow2",
                                     "-b", p["golden"], disk, p["disk_size"]], timeout=180)
            if rc != 0:
                raise RuntimeError("创建增量盘失败（磁盘大小不能小于黄金镜像虚拟容量）: " + (err or out))
            say("准备 OpenCore 引导盘…", 20)
            esp = _pick_esp_near(p["golden"], vm_dir, name)
            if esp:
                track(esp)
            else:
                esp = os.path.join(vm_dir, name + "-esp.img")
                track(esp)
                say("生成独立 OpenCore ESP 与 SMBIOS…", 22)
                macos_bootkit.build_esp(esp, verbose=False)
            base_image = p["golden"]
            # 安装盘留空：渲染后由 _drop_missing_disks 删除 sdb 块
            install_path = os.path.join(vm_dir, "__fnvm_no_install_disk__.img")
        else:
            cache_dir = os.path.join(p["storage_dir"], ".fnvm-recovery")
            stage_seen = {"stage": None}
            def rec_progress(stage, done, total, text):
                pct = 35
                if total:
                    pct = 5 + int(min(done, total) * 55 / max(total, 1))  # 下载/校验占 5%-60%
                if stage == "cached":
                    pct = 30
                elif stage == "convert":
                    pct = 62
                elif stage == "done":
                    pct = 68
                _transfer_update(tid, bytes_done=done, bytes_total=total, pct=max(0, min(70, pct)))
                if stage != stage_seen["stage"]:
                    stage_seen["stage"] = stage
                    if text:
                        _transfer_step(tid, text)
                if text and stage in ("query", "chunklist", "verify-chunklist", "convert", "cached", "done"):
                    _transfer_update(tid, step=text)
                elif text and stage in ("download", "verify"):
                    _transfer_update(tid, step=text)
            say("向苹果恢复服务申请并下载 macOS Recovery…", 5)
            rec = macos_recovery.prepare_recovery_image(
                cache_dir, os_type=p["os_type"], progress=rec_progress, qemu_img=QEMU_IMG)
            install_base = rec["img"]
            install_path = os.path.join(vm_dir, name + "-install.qcow2")
            track(install_path)
            say("创建安装盘增量层…", 71)
            rc, out, err = run_cmd([QEMU_IMG, "create", "-f", "qcow2", "-F", "raw",
                                     "-b", install_base, install_path], timeout=180)
            if rc != 0:
                raise RuntimeError("qemu-img 创建安装盘层失败: " + (err or out))
            base_image = install_base
            say("创建系统盘…", 72)
            disk = os.path.join(vm_dir, name + ".qcow2")
            track(disk)
            rc, out, err = run_cmd([QEMU_IMG, "create", "-f", "qcow2", disk, p["disk_size"]], timeout=180)
            if rc != 0:
                raise RuntimeError("qemu-img 创建系统盘失败: " + (err or out))
            say("生成独立 OpenCore ESP 与 SMBIOS…", 76)
            esp = os.path.join(vm_dir, name + "-esp.img")
            track(esp)
            macos_bootkit.build_esp(esp)

        say("准备 OVMF NVRAM 与虚拟机 XML…", 80)
        code_fw, vars_fw = _ovmf_files()
        if not code_fw or not vars_fw:
            raise RuntimeError("未找到 OVMF 固件（OVMF_CODE/VARS）；请安装 edk2-ovmf 后重试")
        nvram = os.path.join(vm_dir, name + "_VARS.fd")
        track(nvram)
        shutil.copy2(vars_fw, nvram)
        try:
            os.chmod(nvram, 0o600)
        except OSError:
            pass

        ctx = {
            "NAME": name, "UUID": str(uuid.uuid4()), "MAC": _rand_mac(),
            "MEMORY": str(int(p["memory_mb"]) * 1024), "CORES": str(int(p["cores"])),
            "DISK": disk, "ESP": esp, "INSTALL": install_path, "NVRAM": nvram,
            "VNC_PORT": str(p["vnc_port"]), "SERIAL_PORT": str(p["serial_port"]),
            "OVMF_CODE": code_fw, "BRIDGE": p.get("bridge", ""),
        }
        xml = _render_golden_template(ctx)
        if not xml:
            raise RuntimeError("内置 macOS 模板缺失: templates/macOS-golden.xml")
        xml = _inject_hostdevs(xml, p["hostdevs"])
        if mode == "golden":
            xml = _drop_missing_disks(xml, [install_path])
        else:
            # 模板里的磁盘总线是 SATA，libvirt 不支持 SATA readonly；
            # 安装盘改用 qcow2 overlay 挂载，backing 文件由 QEMU 只读打开。
            xml = _set_disk_format(xml, install_path, "qcow2")
        xml_path = os.path.join(vm_dir, name + ".xml")
        track(xml_path)
        Path(xml_path).write_text(xml, encoding="utf-8")

        say("注册虚拟机定义…", 86)
        rc, out, err = virsh(["define", xml_path], timeout=60)
        if rc != 0:
            raise RuntimeError("virsh define 失败: " + (err or out))
        defined = True

        recovery_selected = False
        if p["start"]:
            say("启动虚拟机并连接控制台…", 92)
            rc, out, err = virsh(["start", name], timeout=120)
            if rc != 0:
                raise RuntimeError("虚拟机已注册但启动失败: " + (err or out))
            if mode == "recovery":
                say("自动进入 macOS 恢复模式（选择 macOS Base System）…", 95)
                recovery_selected, sel_msg = _quick_recovery_autoboot(name)
                _transfer_step(tid, sel_msg)
                if recovery_selected:
                    threading.Thread(target=_quick_recovery_nudge_mouse, args=(name,), daemon=True).start()

        managed_mark(name, "created")
        try:
            _managed_patch(name, quick_mode=mode, quick_image=base_image, quick_disk=disk)
        except Exception:
            pass

        if mode == "recovery":
            if p["start"] and recovery_selected:
                hint = ("已自动选择 macOS Base System 并启动，约 1–2 分钟进入 macOS 恢复界面（会自动唤醒鼠标，无需手动操作）。"
                        "进入恢复后打开「磁盘工具」抹掉 sdc 系统盘为 APFS，再返回安装 macOS；"
                        "若停留在 OpenCore 菜单，请在控制台用方向键选 macOS Base System 并回车。安装包由苹果官方源在客机内下载。")
            elif p["start"]:
                hint = ("已启动到 OpenCore 引导菜单，但自动选择未确认。打开控制台，按数字键 2 选择 macOS Base System（方向键选择后回车也可以）；"
                        "进入恢复后打开「磁盘工具」抹掉 sdc 系统盘为 APFS，再返回安装 macOS。安装包由苹果官方源在客机内下载。")
            else:
                hint = ("虚拟机已创建。启动后等待 OpenCore 菜单，在控制台选择 macOS Base System 进入恢复模式；"
                        "进入恢复后打开「磁盘工具」抹掉 sdc 系统盘为 APFS，再返回安装 macOS。安装包由苹果官方源在客机内下载。")
        else:
            hint = ("已基于黄金镜像创建增量系统盘。打开控制台，在 OpenCore 菜单用方向键选择 Macintosh（或系统盘名称）并回车，"
                    "即可进入桌面；系统盘为增量 overlay，黄金镜像保持只读。")
        msg = "虚拟机 %s 已创建并启动" % name if p["start"] else "虚拟机 %s 已创建（未启动）" % name
        _transfer_update(tid, running=False, finished=int(time.time()), pct=100,
                         step=msg, result={
                             "ok": True, "name": name, "mode": mode, "started": bool(p["start"]),
                             "recovery_selected": bool(recovery_selected),
                             "disk": disk, "esp": esp, "xml": xml_path,
                             "vnc_port": p["vnc_port"], "serial_port": p["serial_port"],
                             "hint": hint,
                         })
        log("quick install %s (%s) ok" % (name, mode))
    except Exception as exc:
        err = str(exc)
        log("quick install %s failed: %s" % (name, err))
        # 回滚：先停/删域，再清本次创建的文件（保留 .fnvm-recovery 共用的恢复镜像缓存）
        try:
            if defined or virsh(["dominfo", name], timeout=8)[0] == 0:
                virsh(["destroy", name], timeout=20)
                rc_u, _, _ = virsh(["undefine", name, "--nvram"], timeout=30)
                if rc_u != 0:
                    virsh(["undefine", name], timeout=30)
                managed_unmark(name)
        except Exception:
            pass
        for path in reversed(created):
            try:
                if os.path.isfile(path):
                    os.unlink(path)
            except OSError:
                pass
        try:
            if os.path.isdir(vm_dir) and (vm_dir_was_new or not os.listdir(vm_dir)):
                os.rmdir(vm_dir)
        except OSError:
            pass
        _transfer_update(tid, running=False, finished=int(time.time()), error=err,
                         result={"ok": False, "error": err})


def clone_overlay(payload):
    """基于黄金镜像派生独立测试副本，并注册/启动新域。

    payload:
      source       源域名/UUID（可选，默认取向导里的黄金镜像域）
      name         新域名称（必填）
      golden       黄金镜像路径（默认 /vol3/vm/macos/tahoe-26-golden.qcow2）
      outdir       副本输出目录（默认 /vol3/vm/macos/overlay）
      vnc_port     VNC 端口（默认 5901）
      serial_port  串口 TCP 端口（默认 4556）
      memory_mb    内存 MB（可选，默认沿用源域）
      cores        CPU 核数（可选，默认沿用源域）
      start        是否立即启动（默认 false）
    """
    res = {"ok": False}
    try:
        name = str(payload.get("name", "")).strip()
        source = str(payload.get("source", "") or DEFAULTS["source"]).strip()
        golden = str(payload.get("golden", "") or _golden_default()).strip()
        outdir = str(payload.get("outdir", "") or _golden_dir_default()).rstrip("/")
        def _port_opt(key, lo, hi, label):
            raw = str(payload.get(key, "") or "").strip()
            if not raw:
                return "auto", ""
            try:
                v = int(raw)
            except Exception:
                return None, "%s必须是数字（%d-%d）" % (label, lo, hi)
            if not lo <= v <= hi:
                return None, "%s需在 %d-%d 之间" % (label, lo, hi)
            return v, ""
        vnc_port, vnc_err = _port_opt("vnc_port", 5900, 5999, "VNC 端口")
        serial_port, ser_err = _port_opt("serial_port", 1024, 65535, "串口端口")
        mem_raw = str(payload.get("memory_mb") or "").strip()
        core_raw = str(payload.get("cores") or "").strip()
        if mem_raw:
            _, e = _num_spec(mem_raw, MEM_MIN, MEM_MAX, "内存", "MB")
            if e:
                res["error"] = e; return res
        if core_raw:
            _, e = _num_spec(core_raw, CORES_MIN, CORES_MAX, "CPU 核数", "核")
            if e:
                res["error"] = e; return res

        if not SAFE_NAME.match(name):
            res["error"] = "非法新域名称（仅允许字母数字 _ . -，1-64 位）"; return res
        if source and not SAFE_NAME.match(source):
            res["error"] = "非法源域名称"; return res
        if not golden:
            res["error"] = "请填写黄金镜像路径（qcow2，位于 /volN 数据卷下）"; return res
        if _safe_volume_path(golden, must_file=True) is None:
            res["error"] = "黄金镜像路径必须位于 /volN 数据卷下，且不能越界"; return res
        if not outdir:
            res["error"] = "请填写副本输出目录（/volN 数据卷下）"; return res
        if _safe_volume_path(outdir) is None:
            res["error"] = "输出目录必须位于 /volN 数据卷下，且不能越界"; return res
        if vnc_port is None:
            res["error"] = vnc_err; return res
        if serial_port is None:
            res["error"] = ser_err; return res
        if name == source:
            res["error"] = "新域名称不能与源域相同"; return res

        # 幂等保护：已存在的域或 overlay 一律不覆盖
        rc, _, _ = virsh(["dominfo", name], timeout=15)
        if rc == 0:
            res["error"] = "域 %s 已存在，避免重复派生（可先删除定义或换名）" % name
            return res
        os.makedirs(outdir, exist_ok=True)
        overlay = os.path.join(outdir, name + "-overlay.qcow2")
        if os.path.exists(overlay):
            res["error"] = "overlay 已存在: " + overlay; return res

        # 源文件配置：优先真机 virsh dumpxml，失败则回退内置模板
        src_xml, origin = "", ""
        if source:
            rc, out, err = virsh(["dumpxml", source], timeout=30)
            if rc == 0 and "<domain" in out:
                src_xml, origin = out, "virsh dumpxml " + source
        skipped_disks = []
        if not src_xml:
            try:
                os.makedirs(outdir, exist_ok=True)
            except Exception:
                pass
            esp_path = _pick_esp_near(golden, outdir, name)
            ctx0 = {
                "NAME": name, "UUID": str(uuid.uuid4()), "MAC": _rand_mac(),
                "MEMORY": str(int(payload.get("memory_mb") or 8192) * 1024),
                "CORES": str(payload.get("cores") or 4),
                "DISK": overlay,
                "ESP": esp_path or os.path.join(outdir, name + "-esp.img"),
                "INSTALL": os.path.join(outdir, name + "-ins.img"),
                "NVRAM": os.path.join(outdir, name + "_VARS.fd"),
                "VNC_PORT": str(vnc_port), "SERIAL_PORT": str(serial_port),
                "OVMF_CODE": "/usr/share/OVMF/OVMF_CODE_4M.fd",
                "BRIDGE": DEFAULTS["bridge"],
            }
            src_xml = _render_golden_template(ctx0)
            origin = "templates/macOS-golden.xml"
            if src_xml is None:
                res["error"] = "源域 XML 读取失败且内置模板缺失"; return res
            if not esp_path:
                skipped_disks.append(ctx0["ESP"])
            skipped_disks.append(ctx0["INSTALL"])
            if skipped_disks:
                src_xml = _drop_missing_disks(src_xml, skipped_disks)

        # 创建 overlay 盘（backing file = 黄金镜像，原盘只读、不占 52GB）
        rc, out, err = run_cmd([QEMU_IMG, "create", "-f", "qcow2", "-F", "qcow2",
                                "-b", golden, overlay], timeout=120)
        if rc != 0:
            res["error"] = "qemu-img 创建 overlay 失败: " + (err or out); return res

        # 复制 NVRAM 与引导/安装小盘，保证新域与原域完全解耦；缺失的辅助盘从 XML 剔除
        disk_map = {}
        for p in _source_files(src_xml):
            if p == golden or p == overlay:
                continue
            base = os.path.basename(p)
            if not SAFE_PATH.match(p):
                continue
            dst = os.path.join(outdir, name + "-" + base)
            try:
                if os.path.isfile(p):
                    shutil.copy2(p, dst)
                    disk_map[p] = dst
                elif p not in skipped_disks:
                    skipped_disks.append(p)
            except Exception as exc:
                log("copy %s failed: %s" % (p, exc))
                if p not in skipped_disks:
                    skipped_disks.append(p)
        if skipped_disks:
            src_xml = _drop_missing_disks(src_xml, skipped_disks)
        nvram = os.path.join(outdir, name + "_VARS.fd")
        m = re.search(r"<nvram\b[^>]*>([^<]+)</nvram>", src_xml)
        if m and SAFE_PATH.match(m.group(1)) and os.path.isfile(m.group(1)):
            try:
                shutil.copy2(m.group(1), nvram)
            except Exception as exc:
                log("copy nvram failed: %s" % exc)

        new_uuid = str(uuid.uuid4())
        # 留空的 VNC / 串口端口自动分配，避免多台副本端口撞车
        used = _used_guest_ports()
        if vnc_port == "auto":
            vnc_port = _pick_vnc_port(used)
        if serial_port == "auto":
            serial_port = _pick_tcp_port(used)
        # 0.5.9：源域的 hostfwd 端口（如 2222/2223）在副本里会撞车，重新分配
        src_ports = re.findall(r"hostfwd=tcp:0\.0\.0\.0:(\d+)", src_xml)
        fwd_ports = _pick_ports(len(src_ports), avoid=src_ports + [vnc_port, serial_port]) if src_ports else []
        ctx = {
            "name": name, "uuid": new_uuid, "mac": _rand_mac(),
            "golden": golden, "overlay": overlay, "disk_map": disk_map,
            "nvram": nvram, "vnc_port": vnc_port, "serial_port": serial_port,
            "hostfwd_ports": fwd_ports,
            "video": payload.get("video") or "vga",
            "memory_kib": str(int(payload["memory_mb"]) * 1024) if str(payload.get("memory_mb") or "").isdigit() else None,
            "cores": str(payload["cores"]) if str(payload.get("cores") or "").isdigit() else None,
        }
        new_xml = derive_domain_xml(src_xml, ctx)
        new_xml, _boot_notes = _ensure_macos_boot_args(new_xml)
        xml_path = os.path.join(outdir, name + ".xml")
        if not SAFE_PATH.match(xml_path):
            res["error"] = "非法 XML 输出路径"; return res
        Path(xml_path).write_text(new_xml, encoding="utf-8")

        rc, out, err = virsh(["define", xml_path], timeout=60)
        res["define_output"] = out or err
        if rc != 0:
            res["error"] = "virsh define 失败: " + (err or out)
            return res
        res["ok"] = True
        managed_mark(name, "clone")
        res.update({
            "origin": origin, "name": name, "uuid": new_uuid,
            "golden": golden, "overlay": overlay, "xml": xml_path,
            "nvram": nvram, "copied_disks": list(disk_map.values()),
            "vnc_port": vnc_port, "serial_port": serial_port,
            "hostfwd_ports": fwd_ports,
            "skipped_disks": skipped_disks,
            "note": "黄金镜像保持只读；测试写入全部落在 overlay 副本。" +
                    ("；已跳过源域缺失的盘：" + "、".join(os.path.basename(x) for x in skipped_disks[:3]) if skipped_disks else ""),
        })
        if str(payload.get("start", "")).lower() in ("1", "true", "yes", "on"):
            rc2, out2, err2 = virsh(["start", name], timeout=120)
            res["start_ok"] = rc2 == 0
            res["start_output"] = out2 or err2
        _write_empty_marker("CLONE_%s_OK_vnc%d_ser%d.txt" % (_pathcode(name), vnc_port, serial_port))
        return res
    except Exception as exc:
        res["error"] = "派生异常: " + str(exc)
        log("clone_overlay failed: " + str(exc))
        return res
    finally:
        if not res.get("ok"):
            _write_empty_marker("CLONE_ERR_%s.txt" % _pathcode(res.get("error", "")))


# ---------- 客机显示控制（控制台「显示器」菜单） ----------
# 思路：QEMU 的 VNC 只能看到模拟显卡那一帧，直通 GPU 的画面拿不到；
# 所以「切换显示器」不是切画面源，而是改客机自己的显示布局/分辨率/镜像，
# 由客机里的 dispctl 助手执行（经 SSH，无需装任何第三方组件）。
GUEST_USER = _env("FNVM_GUEST_USER", "rock")
GUEST_CTL = _env("FNVM_GUEST_CTL", "/tmp/fnvm-dispctl")
DISPCTL_BIN = os.path.join(SERVER_DIR, "assets", "dispctl")
# 0.6.5：摘掉 mirror/unmirror —— 在 GT730 直通 + macOS 26 上执行镜像/取消镜像会让
# WindowServer 崩掉、客机直接退回登录界面（fnscr 随之死亡、虚拟屏从布局里消失）。
DISPLAY_OPS = ("refresh", "set", "main")
DISPLAY_RES = [(1280, 800), (1440, 900), (1600, 900), (1920, 1080), (2560, 1440)]


def _guest_key():
    """SSH 私钥路径；首次使用时自动生成，便于把公钥交给客机。"""
    path = _env("FNVM_GUEST_SSH_KEY", "")
    if not path and PKG_VAR:
        path = os.path.join(PKG_VAR, "guest_ed25519")
    if not path:
        return ""
    if not os.path.isfile(path) and PKG_VAR and os.path.isdir(PKG_VAR):
        rc, _, err = run_cmd(["ssh-keygen", "-t", "ed25519", "-N", "", "-C", "fnvm-guest", "-f", path], timeout=20)
        if rc != 0:
            log("ssh-keygen failed: " + err)
            return ""
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return path if os.path.isfile(path) else ""


def _guest_pubkey():
    key = _guest_key()
    if not key:
        return ""
    try:
        return Path(key + ".pub").read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def _ssh_opts():
    opts = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=6",
            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR"]
    key = _guest_key()
    if key:
        opts += ["-i", key]
    return opts


def _ip_cache_path():
    return os.path.join(PKG_VAR, "guest_ip.json") if PKG_VAR else ""


def _ip_cache(name, ip=None):
    path = _ip_cache_path()
    if not path:
        return ""
    data = {}
    try:
        if os.path.isfile(path):
            data = json.loads(Path(path).read_text(encoding="utf-8")) or {}
    except Exception:
        data = {}
    if ip:
        data[name] = ip
        try:
            Path(path).write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        except OSError:
            pass
        return ip
    data.pop(name, None)
    try:
        Path(path).write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass
    return ""


def _probe_guest(ip):
    """用 fnvm 的密钥试探某 IP 是否是本域客机。"""
    if not _guest_key():
        return False
    rc, out, _ = _guest_ssh(ip, "id -un", timeout=6)
    return rc == 0 and (out or "").strip() == GUEST_USER


# SSH 试探结果缓存：热路径（鼠标/键盘注入）每条事件都解析客机 IP，不能每条都 SSH 一次
# 握手（局域网下也要 1 秒上下）；30 秒内复用上次结论，掉线/换 IP 再重新试探。
_IP_PROBE = {}


def _probe_guest_cached(ip, ttl=30):
    now = time.time()
    hit = _IP_PROBE.get(ip)
    if hit and hit[0] > now:
        return hit[1]
    ok = _probe_guest(ip)
    _IP_PROBE[ip] = (now + ttl, ok)
    return ok


def _arp_candidates():
    """本机邻居表里的 (ip, mac)：该域的网络是 qemu:arg 裸 netdev，XML 里没有 MAC，只能靠邻居表 + 试探。"""
    cands, seen = [], set()
    try:
        with open("/proc/net/arp", encoding="utf-8") as fh:
            for line in fh.read().splitlines()[1:]:
                p = line.split()
                if len(p) >= 4 and p[2] != "0x0" and p[3] != "00:00:00:00:00:00":
                    if p[0] not in seen:
                        seen.add(p[0]); cands.append((p[0], p[3].lower()))
    except OSError:
        pass
    rc, out, _ = run_cmd(["ip", "neigh", "show"], timeout=6)
    for line in (out or "").splitlines():
        m = re.search(r"^([0-9.]+).*\blladdr ([0-9a-f:]{17})", line, re.I)
        if m and m.group(1) not in seen:
            seen.add(m.group(1)); cands.append((m.group(1), m.group(2).lower()))
    return cands


def _mac_match(ip, macs):
    """某 IP 是否仍对应本域 XML 里的某个 MAC（邻居表 / ARP 双向核对）。"""
    if not macs:
        return False
    for c_ip, mac in _arp_candidates():
        if c_ip == ip and mac in macs:
            return True
    return False


def _guest_ip_resolve(name):
    """定位客机 IP：先取 libvirt 域内专属地址，再按 XML MAC 严格匹配邻居表。

    只有本应用管理的 macOS 客机才在邻居表里逐个试探；外部域不猜邻居，
    避免把同一网段里别的客机 IP 当成自己的（跨域串台）。缓存 IP 必须仍
    属于本域（在 libvirt 地址里或仍与 XML MAC 对应）才复用，过期即丢弃。
    """
    xml = vm_xml(name) or ""
    macs = {x.lower() for x in re.findall(r"mac address='([0-9a-fA-F:]{17})'", xml)}
    managed = managed_is(name)

    # 1. libvirt 给的域内地址（域专属，最可靠）
    libvirt_ips = []
    for args in (["domifaddr", name, "--source", "arp"], ["domifaddr", name]):
        rc, out, _ = virsh(args, timeout=10)
        if rc == 0:
            for m in re.finditer(r"ipv4\s+([0-9]{1,3}(?:\.[0-9]{1,3}){3})/", out or ""):
                libvirt_ips.append(m.group(1))

    cached = _ip_cache(name)
    if cached:
        still_ours = cached in libvirt_ips or _mac_match(cached, macs)
        # libvirt 已报该地址就直接信任；只有缓存地址脱离 libvirt 时才用（带缓存的）SSH 试探
        if still_ours and (cached in libvirt_ips or _probe_guest_cached(cached)):
            return cached
        # 缓存已不属于本域，清掉不再复用
        _ip_cache(name, "")

    if libvirt_ips:
        return _ip_cache(name, libvirt_ips[0])

    cands = _arp_candidates()
    # 2. XML MAC 严格匹配（外部域也走这一步，只要 XML 里有 MAC）
    if macs:
        for ip, mac in cands:
            if mac in macs:
                return _ip_cache(name, ip)

    # 3. 邻居表逐个试探：仅管理的 macOS 客机；外部域到此为止，不猜邻居
    if not managed:
        return ""
    for ip, mac in [c for c in cands if c[1].startswith("52:54:00")]:
        if _probe_guest(ip):
            return _ip_cache(name, ip)
    for ip, _ in cands[:10]:
        if _probe_guest(ip):
            return _ip_cache(name, ip)
    return ""


# 内存短缓存：解析客机 IP 内部要跑 dumpxml + 两次 domifaddr 三条 virsh 子进程，
# 每条鼠标/键盘事件都解析一遍会白等 1 秒多（virsh 每次都要连一次 libvirtd）。
# 控制台会话里 IP 不会变，10 秒内复用上次结论；掉线/换 IP 由 TTL 自然过期。
_GUEST_IP_MEM = {}


def guest_ip(name, ttl=10):
    now = time.time()
    hit = _GUEST_IP_MEM.get(name)
    if hit and hit[0] > now:
        return hit[1]
    ip = _guest_ip_resolve(name)
    _GUEST_IP_MEM[name] = (now + ttl, ip)
    return ip


def _guest_ip_invalidate(name):
    _GUEST_IP_MEM.pop(name, None)


def _guest_ssh(ip, remote_cmd, timeout=15):
    return run_cmd(["ssh"] + _ssh_opts() + ["%s@%s" % (GUEST_USER, ip), remote_cmd], timeout=timeout)


def _ensure_ctl(ip):
    """客机上没有助手就推一份过去；返回 (ok, err)。"""
    rc, _, _ = _guest_ssh(ip, "test -x %s" % GUEST_CTL, timeout=10)
    if rc == 0:
        return True, ""
    if not os.path.isfile(DISPCTL_BIN):
        return False, "服务端缺少 dispctl 助手（server/assets/dispctl）"
    rc, _, err = run_cmd(["scp", "-q"] + _ssh_opts() +
                         [DISPCTL_BIN, "%s@%s:%s" % (GUEST_USER, ip, GUEST_CTL)], timeout=40)
    if rc != 0:
        return False, "助手推送失败：" + (err or "scp rc=%d" % rc)
    rc, _, err = _guest_ssh(ip, "chmod +x %s" % GUEST_CTL, timeout=10)
    if rc != 0:
        return False, "助手授权失败：" + (err or "rc=%d" % rc)
    return True, ""


def _no_guest_hint(ip):
    pub = _guest_pubkey()
    hint = ("客机未就绪：请确认虚拟机已启动、能上网（SSH 端口可达）。"
            "首次使用需要把 fnvm 的公钥加到客机用户 %s 的 ~/.ssh/authorized_keys。" % GUEST_USER)
    if pub:
        hint += "\n公钥：" + pub
        hint += ("\n客机里执行：mkdir -p ~/.ssh && echo '%s' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys" % pub)
    return hint


def display_state(name):
    res = {"ok": False, "ops": list(DISPLAY_OPS), "resolutions": DISPLAY_RES}
    rc, _, _ = virsh(["domstate", name], timeout=10)
    if rc != 0:
        res["error"] = "域不存在：%s" % name
        return res
    ip = guest_ip(name)
    if not ip:
        res["error"] = "找不到客机 IP：域未启动，或客机网络还没就绪"
        res["hint"] = _no_guest_hint("")
        return res
    res["guest_ip"] = ip
    ok, err = _ensure_ctl(ip)
    if not ok:
        res["error"] = err
        res["hint"] = _no_guest_hint(ip)
        return res
    rc, out, err = _guest_ssh(ip, "%s json" % GUEST_CTL, timeout=15)
    if rc != 0:
        res["error"] = "客机执行失败：" + (err or out or "rc=%d" % rc)
        res["hint"] = _no_guest_hint(ip)
        return res
    try:
        data = json.loads((out or "").splitlines()[-1])
    except Exception:
        res["error"] = "无法解析客机返回：" + (out or "")[:200]
        return res
    if not data.get("ok"):
        res["error"] = data.get("error", "客机助手返回失败")
        return res
    data["guest_ip"] = ip
    data["ctl"] = GUEST_CTL
    data["ops"] = list(DISPLAY_OPS)
    data["resolutions"] = DISPLAY_RES
    if not data.get("physical") or not data.get("virtual"):
        data["hint"] = ("客机现在只报了一块屏（%s）。0.6.5 起控制台不再提供镜像开关，"
                        "因为 macOS 26 + 直通显卡上做镜像会把 WindowServer 拖崩、会话退回登录界面；"
                        "如果确实少了虚拟屏，重启客机就会重新枚举出来。"
                        % ("虚拟屏" if data.get("virtual") else "实体屏"))
    return data


def display_action(name, payload):
    op = str(payload.get("op", "")).strip()
    if op not in DISPLAY_OPS:
        return {"ok": False, "error": "不支持的操作：%s" % (op or "(空)"), "ops": list(DISPLAY_OPS)}
    ip = guest_ip(name)
    if not ip:
        return {"ok": False, "error": "找不到客机 IP：域未启动，或客机网络还没就绪",
                "hint": _no_guest_hint("")}
    ok, err = _ensure_ctl(ip)
    if not ok:
        return {"ok": False, "error": err, "hint": _no_guest_hint(ip)}
    if op == "refresh":
        return display_state(name)
    if op == "set":
        try:
            w, h = int(payload.get("w", 0)), int(payload.get("h", 0))
        except (TypeError, ValueError):
            return {"ok": False, "error": "分辨率不合法"}
        if (w, h) not in DISPLAY_RES:
            return {"ok": False, "error": "只允许 %s" % "、".join("%dx%d" % r for r in DISPLAY_RES)}
        remote = "%s set %d %d" % (GUEST_CTL, w, h)
    elif op == "main":
        target = str(payload.get("target", "real")).strip()
        if target not in ("real", "qemu"):
            return {"ok": False, "error": "target 只能是 real 或 qemu"}
        remote = "%s layout %s" % (GUEST_CTL, target)
    else:
        # 0.6.5：不再有会改镜像状态的兜底分支，未列出的操作一律拒绝
        return {"ok": False, "error": "不支持的操作：%s" % op, "ops": list(DISPLAY_OPS)}
    rc, out, err = _guest_ssh(ip, remote, timeout=25)
    if rc != 0 and not out:
        return {"ok": False, "error": "客机执行失败：" + (err or "rc=%d" % rc), "guest_ip": ip}
    detail = {}
    try:
        detail = json.loads((out or "").strip().splitlines()[-1])
    except Exception:
        detail = {"raw": (out or "")[:200]}
    res = {"ok": bool(detail.get("ok")), "op": op, "guest_ip": ip, "result": detail}
    if not res["ok"]:
        res["error"] = detail.get("error") or "客机拒绝执行"
    res["state"] = display_state(name)
    return res


# ---------- 客机会话体检 + 一键重启进 macOS（0.6.6） ----------
# 0.6.5 的教训：镜像/登出之后客机会停在登录界面，fnscr 随之死亡，控制台只知道「断开」，
# 用户看不出发生了什么、更不知道要重启 + 在 OpenCore 菜单选 Macintosh。这里把这一步做成按钮。
OC_MENU_INK = 0.0005   # virsh screenshot 里非黑像素占比 ≥ 这个值，就认为停在固件/OpenCore 菜单
_STAGE_TEXT = {"macos": "macOS 桌面", "loginwindow": "登录界面", "bootmenu": "OpenCore 启动菜单",
               "booting": "开机中", "off": "已关机", "external": "外部系统", "unknown": "未知"}

# 0.9.5：阶段 → 人话说明（为什么会卡在这一步、下一步该干什么）
_STAGE_EXPLAIN = {
    "macos": "已经进到 macOS 桌面，正常。",
    "loginwindow": "卡在登录界面：已经进到系统但没到桌面，多半是显卡 / USB 直通或显示器握手问题；先一键恢复，不行就核对直通设备与磁盘路径。",
    "bootmenu": "停在引导菜单：盘认到了但没进系统，多半是启动顺序、引导盘或快照链问题；先看这台磁盘有没有缺失。",
    "booting": "正在启动中，再等一下；超过两分钟还这样就点一键修复。",
    "crashed": "域已经崩溃：之前被强停过或客机内核 panic，先重新开机起一份新的。",
    "paused": "被暂停了，恢复就能继续，不用重启。",
    "off": "处于关机状态，点开机就走；起不来会自动转一键修复。",
    "external": "这是应用外创建的虚拟机，不做 macOS 会话判定；控制台直接看它自己的系统状态。",
    "unknown": "客机会话看不出来：可能没装交流工具、客机掉线或还在开机；先看运行状态和磁盘是否缺失。",
}


def stage_explain(stage):
    return _STAGE_EXPLAIN.get(stage or "unknown", _STAGE_EXPLAIN["unknown"])


def _png_ink(path, box=None):
    """纯标准库解 PNG（8bit RGB/RGBA）算非黑像素占比，不为一张判定图引入 Pillow。

    box=(x0, y0, x1, y1) 为归一化区域，只统计该区域内的占比；缺省统计整图。
    """
    import zlib
    data = open(path, "rb").read()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return 0.0
    pos, w, h, bd, ct, idat = 8, 0, 0, 0, 0, b""
    while pos < len(data):
        ln = struct.unpack(">I", data[pos:pos + 4])[0]
        typ = data[pos + 4:pos + 8]
        chunk = data[pos + 8:pos + 8 + ln]
        pos += 12 + ln
        if typ == b"IHDR":
            w, h, bd, ct = struct.unpack(">IIBB", chunk[:10])
        elif typ == b"IDAT":
            idat += chunk
        elif typ == b"IEND":
            break
    if bd != 8 or ct not in (2, 6) or not w or not h:
        return 0.0
    bpp = 3 if ct == 2 else 4
    raw = zlib.decompress(idat)
    stride = w * bpp
    prev = bytearray(stride)
    ink, p = 0, 0
    if box:
        bx0 = max(0, min(w, int(box[0] * w)))
        by0 = max(0, min(h, int(box[1] * h)))
        bx1 = max(bx0 + 1, min(w, int(box[2] * w)))
        by1 = max(by0 + 1, min(h, int(box[3] * h)))
    else:
        bx0, by0, bx1, by1 = 0, 0, w, h
    for row in range(h):
        f = raw[p]; p += 1
        line = bytearray(raw[p:p + stride]); p += stride
        if f == 1:
            for i in range(bpp, stride):
                line[i] = (line[i] + line[i - bpp]) & 0xFF
        elif f == 2:
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 0xFF
        elif f == 3:
            for i in range(stride):
                a = line[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + ((a + prev[i]) >> 1)) & 0xFF
        elif f == 4:
            for i in range(stride):
                a = line[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - 2 * c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                line[i] = (line[i] + pr) & 0xFF
        if by0 <= row < by1:
            for x in range(bx0, bx1):
                off = x * bpp
                if line[off] > 40 or line[off + 1] > 40 or line[off + 2] > 40:
                    ink += 1
        prev = line
    return ink / float((bx1 - bx0) * (by1 - by0))


def _vga_has_gui(name):
    """虚拟屏是否已经显示成片的系统画面（桌面/登录/安装助手）。

    直通显卡场景下 VGA 全黑，不参与判定；QEMU 显卡控制台里 OpenCore 菜单和
    Apple logo 启动画面只占很小区域（实测 ≤2% 非黑像素），而 macOS 图形界面
    壁纸/窗口占满全屏（实测 >90%）。用 5% 阈值把两者分开，避免把能正常显示
    的 macOS 桌面当成 OpenCore 启动菜单。
    """
    tmp = "/tmp/fnvm-guivga-%s.png" % re.sub(r"[^A-Za-z0-9]", "", name)[:16]
    try:
        rc, _, _ = run_cmd(["virsh", "screenshot", name, tmp], timeout=25)
        if rc != 0 or not os.path.isfile(tmp):
            return False
        return _png_ink(tmp) >= 0.05
    except Exception:
        return False
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


# 0.6.7：会话阶段历史——「它到底什么时候自己掉回登录界面的」不必再翻日志。
_HIST_LOCK = threading.Lock()
_HIST_CACHE = {}
_HIST_MAX = 50


def _hist_path():
    return os.path.join(PKG_VAR, "session_history.json") if PKG_VAR else ""


def _hist_read(name):
    global _HIST_CACHE
    if not _HIST_CACHE:
        p = _hist_path()
        if p and os.path.isfile(p):
            try:
                _HIST_CACHE = json.loads(Path(p).read_text(encoding="utf-8")) or {}
            except Exception:
                _HIST_CACHE = {}
    return list(_HIST_CACHE.get(name) or [])


def _hist_note(name, stage, trigger="ui"):
    if not name or stage in ("", "unknown"):
        return
    with _HIST_LOCK:
        items = _hist_read(name)
        if items and items[-1].get("stage") == stage:
            return
        items.append({"t": int(time.time()), "stage": stage, "trigger": trigger or "ui"})
        items = items[-_HIST_MAX:]
        _HIST_CACHE[name] = items
        p = _hist_path()
        if not p:
            return
        try:
            Path(p).write_text(json.dumps(_HIST_CACHE, ensure_ascii=False), encoding="utf-8")
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass
        except OSError:
            pass


def _hist_view(name, n=20):
    now = int(time.time())
    with _HIST_LOCK:
        items = _hist_read(name)[-n:]
    out = []
    for it in items:
        st = it.get("stage")
        t = int(it.get("t") or now)
        out.append({"t": t, "stage": st, "text": _STAGE_TEXT.get(st, st),
                    "trigger": it.get("trigger", ""), "ago": max(0, now - t)})
    return out


_SESS_LOCK = threading.Lock()
_SESS_CACHE = {}
_SESS_TTL = 3.0     # 秒：页面每几秒轮询一次，重复的 SSH + screenshot 没必要重跑


def _sess_store(name, res):
    with _SESS_LOCK:
        _SESS_CACHE[name] = (time.time(), dict(res))


def _sess_cached(name):
    with _SESS_LOCK:
        hit = _SESS_CACHE.get(name)
        if hit and time.time() - hit[0] < _SESS_TTL:
            return hit[0], hit[1]
    return None, None


def guest_session(name, trigger="ui"):
    if trigger == "ui":
        ts, cached = _sess_cached(name)
        if cached:
            res = dict(cached)
            res["cached"] = round(time.time() - ts, 1)
            res["history"] = _hist_view(name)
            return res
    res = {"ok": False, "stage": "unknown"}
    rc, out, _ = virsh(["domstate", name], timeout=10)
    if rc != 0:
        res["error"] = "域不存在：%s" % name
        return res
    state = (out or "").strip()
    res["state"] = state
    if state != "running":
        _hist_note(name, "off", trigger)
        res.update(ok=True, stage="off", stage_text=_STAGE_TEXT["off"], history=_hist_view(name))
        _sess_store(name, res)
        return res
    ip = guest_ip(name)
    res["guest_ip"] = ip
    if not managed_is(name):
        # 外部域：不做 macOS 专属 SSH / 桌面判定，避免把别的系统误判成登录界面
        res.update(ssh=False, gui=False, console_user="", boot_menu=False)
        stage = "external"
        _hist_note(name, stage, trigger)
        res.update(ok=True, stage=stage, stage_text=_STAGE_TEXT[stage], history=_hist_view(name))
        _sess_store(name, res)
        return res
    ssh_ok, gui, console_user = False, False, ""
    if ip:
        # 图形会话要按「当前控制台用户」的 uid 查：SSH 登录用户（rock）不一定等于
        # 一键安装里创建的桌面用户（fnvm），不能用 SSH 自己的 uid 判断 gui。
        rc2, o2, _ = _guest_ssh(ip, "u=$(stat -f %Su /dev/console 2>/dev/null); echo \"$u\"; "
                                    "uid=$(id -u \"$u\" 2>/dev/null); "
                                    "[ -n \"$uid\" ] && launchctl print gui/$uid >/dev/null 2>&1 && echo gui-ok || echo no-gui",
                                timeout=10)
        if rc2 == 0:
            ssh_ok = True
            lines = [l.strip() for l in (o2 or "").splitlines() if l.strip()]
            console_user = lines[0] if lines else ""
            gui = "gui-ok" in lines
    res.update(ssh=ssh_ok, gui=gui, console_user=console_user)
    # 只有真正的 OpenCore 文本菜单（左上角文字、其余全黑）才算 bootmenu；
    # 不能把任意非黑画面都当启动菜单，否则 QEMU 显卡显示 macOS 桌面时会误报。
    oc_menu = _vga_is_oc_menu(name)
    screen_gui = False if oc_menu else _vga_has_gui(name)
    res["boot_menu"] = oc_menu
    if oc_menu:
        stage = "bootmenu"
    elif gui and console_user and not console_user.startswith("_"):
        stage = "macos"
    elif ssh_ok:
        stage = "loginwindow"
    elif screen_gui:
        # VNC 画面已经是成片的 macOS 界面（FileVault/登录/安装助手），
        # 即使客机 NAT 没开 SSH 也不能当成正在开机或停在启动菜单。
        stage = "macos"
    else:
        stage = "booting"
    _hist_note(name, stage, trigger)
    res.update(ok=True, stage=stage, stage_text=_STAGE_TEXT[stage], history=_hist_view(name))
    if stage == "loginwindow":
        res["hint"] = ("客机退回登录界面了：图形会话不在，屏幕助手也就起不来。"
                       "点「一键重启进 macOS」会重启并在 OpenCore 菜单替你选 Macintosh。")
    elif stage == "bootmenu":
        res["hint"] = "客机停在 OpenCore 启动菜单，点「一键重启进 macOS」直接替你选 Macintosh。"
    elif stage == "booting":
        res["hint"] = "客机正在开机，稍等一下；一直不动的话点「一键重启进 macOS」。"
    _sess_store(name, res)
    return res


def _oc_pick_macos(name):
    """在 OpenCore 菜单直接回车启动当前高亮项（安装完成后默认即 macOS 系统卷）。

    不能按固定数字键：安装完成后菜单项会从「macOS Installer/Untitled - Data」
    变为「Untitled」等系统卷名，写死数字会选到恢复菜单甚至残余安装卷。
    """
    virsh(["send-key", name, "--codeset", "linux", "KEY_ENTER"], timeout=15)
    return True


def _guest_sudo():
    """客机里 sudo 用的一次性口令：优先读应用数据目录下的 guest_sudo（600），其次环境变量。

    没有口令时只能靠 ACPI 重启；这台 macOS 26 会忽略 ACPI reboot，所以想全自动就得配这个文件。
    """
    path = os.path.join(PKG_VAR, "guest_sudo") if PKG_VAR else ""
    try:
        if path and os.path.isfile(path):
            return Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        pass
    return _env("FNVM_GUEST_SUDO", "")


def _guest_shutdown(ip, mode="reboot"):
    """经 SSH 让客机自己重启/关机（走 sudo，需要 guest_sudo 或 FNVM_GUEST_SUDO）。"""
    pw = _guest_sudo()
    if not pw:
        return False, "未配置客机 sudo 口令（应用数据目录 guest_sudo 或 FNVM_GUEST_SUDO）"
    cmd = "printf '%%s\\n' %s | sudo -S shutdown -%s now" % (shlex.quote(pw), "r" if mode == "reboot" else "h")
    rc, out, err = _guest_ssh(ip, cmd, timeout=20)
    blob = ((out or "") + (err or ""))
    # 客机真开始关机时 SSH 会被直接掐断（rc=255），这不是失败
    if rc == 0:
        return True, "已让客机自己重启"
    if "closed by remote host" in blob or "Connection to " in blob:
        return True, "已让客机自己重启（SSH 随关机断开，属正常）"
    if "Sorry" in blob or "incorrect password" in blob.lower():
        return False, "客机 sudo 口令不对（应用数据目录 guest_sudo）"
    return False, (blob.strip()[:160] or "rc=%d" % rc)


def _wait_leave_macos(name, ip, seconds, steps=None, allow_sudo=True):
    """等客机真的离开桌面（或直接进入 OpenCore 菜单）。返回 (stage, 是否已选 Macintosh)。"""
    deadline = time.time() + seconds
    tried_sudo = False
    while time.time() < deadline:
        time.sleep(3)
        sess = guest_session(name, "recboot")
        stage = sess.get("stage")
        if stage == "bootmenu":
            _oc_pick_macos(name)
            if steps is not None:
                steps.append("检测到 OpenCore 菜单，已选 Macintosh")
            return stage, True
        if stage in ("booting", "off"):
            if steps is not None:
                steps.append("客机已开始重启（%s）" % _STAGE_TEXT.get(stage, stage))
            return stage, False
        if allow_sudo and not tried_sudo and ip and _guest_sudo():
            tried_sudo = True
            ok, msg = _guest_shutdown(ip, "reboot")
            if steps is not None:
                steps.append("ACPI 没反应，改让客机自己重启：%s" % msg)
    return "macos", False


def guest_reboot_to_macos(name, wait=300, steps=None, trigger="recboot"):
    steps = steps if steps is not None else []
    sess = guest_session(name)
    stage = sess.get("stage")
    ip = sess.get("guest_ip") or ""
    steps.append("初始：%s" % _STAGE_TEXT.get(stage, stage))
    picked = False
    left_desktop = stage != "macos"

    if stage == "off":
        try:
            _bchanged, boot_note = _repair_domain_macos_args(name)
            if _bchanged:
                steps.append("已自动修复 macOS 启动配置：" + boot_note)
        except Exception:
            pass
        rc, _, err = virsh(["start", name], timeout=60)
        steps.append("开机：%s" % ("OK" if rc == 0 else (err or "失败")))
        left_desktop = True
    elif stage == "bootmenu":
        _oc_pick_macos(name)
        steps.append("已在 OpenCore 菜单选 Macintosh")
        picked = True
    else:
        rc, out, err = virsh(["reboot", name], timeout=40)
        steps.append("ACPI 重启：%s" % ("OK" if rc == 0 else (err or out or "rc=%d" % rc)))
        got_stage, pk = _wait_leave_macos(name, ip, 45, steps)
        picked = pk
        left_desktop = got_stage != "macos"
        if not left_desktop:
            # 0.6.6：这台 macOS 26 会忽略 ACPI reboot，退回「让客机自己重启」。
            ok, msg = _guest_shutdown(ip, "reboot")
            steps.append("退回客机自重启：%s" % msg if ok else "客机自重启失败：" + msg)
            if not ok and stage == "loginwindow":
                # 登录界面没有可丢的数据，硬重来风险最小
                virsh(["destroy", name], timeout=30)
                time.sleep(2)
                rc2, _, err2 = virsh(["start", name], timeout=60)
                steps.append("登录界面硬重启：%s" % ("OK" if rc2 == 0 else (err2 or "失败")))
                left_desktop = True
            elif ok:
                got_stage, pk = _wait_leave_macos(name, ip, 90, steps, allow_sudo=False)
                picked = picked or pk
                left_desktop = got_stage != "macos"

    deadline = time.time() + wait
    stage = "unknown"
    while time.time() < deadline:
        time.sleep(4)
        sess = guest_session(name)
        stage = sess.get("stage")
        if stage == "bootmenu" and not picked:
            _oc_pick_macos(name)
            picked = True
            steps.append("检测到 OpenCore 菜单，已选 Macintosh")
            continue
        if stage == "macos" and left_desktop:
            steps.append("已进 macOS 桌面")
            return {"ok": True, "stage": stage, "steps": steps, "session": sess}
    if stage == "macos":
        return {"ok": False, "stage": stage, "steps": steps, "session": sess,
                "error": "客机一直没重启（ACPI 与客机自重启都没生效），当前仍在桌面"}
    return {"ok": False, "stage": stage, "steps": steps, "session": sess,
            "error": "超时仍未进 macOS 桌面（当前：%s）" % _STAGE_TEXT.get(stage, stage)}


# 0.6.7：recboot 改成后台任务 + 进度轮询——按钮不必挂着等两分钟，steps 一条条往上长。
_REBOOT_TASKS = {}
_REBOOT_LOCK = threading.Lock()
_REBOOT_TTL = 1800


def recboot_start(name, wait=300):
    with _REBOOT_LOCK:
        for tid in [k for k, v in _REBOOT_TASKS.items() if time.time() - v["started"] > _REBOOT_TTL]:
            _REBOOT_TASKS.pop(tid, None)
        tid = uuid.uuid4().hex[:12]
        steps = []
        task = {"id": tid, "name": name, "started": time.time(), "done": False,
                "ok": None, "steps": steps, "error": "", "stage": "", "session": None}
        _REBOOT_TASKS[tid] = task

    def worker():
        try:
            res = guest_reboot_to_macos(name, wait=wait, steps=steps, trigger="recboot")
            task.update(ok=bool(res.get("ok")), error=res.get("error", ""),
                        stage=res.get("stage", ""), session=res.get("session"))
        except Exception as e:      # 后台线程不能静默死掉
            task.update(ok=False, error="恢复过程异常：%s" % e)
        finally:
            task["done"] = True
            task["elapsed"] = int(time.time() - task["started"])

    threading.Thread(target=worker, daemon=True).start()
    return {"ok": True, "task": tid, "async": True,
            "hint": "已在后台处理，页面会自动刷新进度。"}


def recboot_status(name, tid=""):
    with _REBOOT_LOCK:
        task = _REBOOT_TASKS.get(tid or "")
        if not task or task.get("name") != name:
            # 没带 task 或任务已被清理：给最近一个本域的任务，页面刷新后还能接上
            cand = [v for v in _REBOOT_TASKS.values() if v.get("name") == name]
            task = max(cand, key=lambda v: v["started"]) if cand else None
        if not task:
            return {"ok": False, "error": "没有找到该域的重启任务"}
        return {"ok": True, "task": task["id"], "done": task["done"], "result_ok": task["ok"],
                "error": task.get("error", ""), "stage": task.get("stage", ""),
                "steps": list(task["steps"]), "elapsed": int(time.time() - task["started"])}


# ---------- 客机屏幕（fnscr 助手） ----------
# 0.6.1：QEMU 的 VNC 只看得见模拟显卡那一帧，直通显卡接管后就是黑的。
# 改由客机自己的 fnscr 用 ScreenCaptureKit 实时编码任意一块显示器，经后端转成
# MJPEG 推给控制台；鼠标键盘用 CGEvent 按该显示器坐标系注回客机。
GUEST_SCR = _env("FNVM_GUEST_SCR", "/usr/local/bin/fnscr")
GUEST_SCR_FALLBACK = "/tmp/fnscr"
SCR_PORT = int(_env("FNVM_SCR_PORT", "9021"))
FNSCR_BIN = os.path.join(SERVER_DIR, "assets", "fnscr")
SCR_INPUT_KEYS = ("op", "id", "x", "y", "btn", "x2", "y2", "dy", "text", "code", "flags", "times", "hold")


def _screen_hint(ip):
    return ("客机要允许屏幕助手：系统设置 → 隐私与安全性 → 屏幕录制 / 辅助功能 里把 fnscr 打开"
            "（客机第一次被抓帧时也会弹一次「允许」）。授权后回到控制台点「刷新屏幕列表」即可。"
            "客机 IP：" + (ip or "未知"))


def _scr_get(ip, path_qs, timeout=8):
    """直连客机 fnscr 的最小 HTTP 客户端（不走 urllib，避免 NAS 上的代理环境变量干扰）。"""
    t0 = time.monotonic()
    s = socket.create_connection((ip, SCR_PORT), timeout=timeout)
    t1 = time.monotonic()
    try:
        # 关掉 Nagle：小输入请求别被延迟 ACK 攒住，局域网下这一段会白等最多几十毫秒
        try:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        req = "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n" % (path_qs, ip)
        s.sendall(req.encode("utf-8"))
        chunks = []
        while True:
            d = s.recv(65536)
            if not d:
                break
            chunks.append(d)
        raw = b"".join(chunks)
    finally:
        try:
            s.close()
        except OSError:
            pass
    t2 = time.monotonic()
    # 诊断：慢于 200ms 时拆分「建连 / 等客机回包」两段，定位是 SYN 重传还是客机处理慢
    if t2 - t0 > 0.2:
        log("scr-diag %s connect=%.0fms read=%.0fms total=%.0fms" %
            (path_qs.split("?")[0], (t1 - t0) * 1000, (t2 - t1) * 1000, (t2 - t0) * 1000))
    head, _, payload = raw.partition(b"\r\n\r\n")
    m = re.match(rb"HTTP/1\.[01]\s+(\d+)", head or b"")
    return (int(m.group(1)) if m else 0), payload


def _scr_alive(ip):
    try:
        st, _ = _scr_get(ip, "/info", timeout=3)
        return st == 200
    except OSError:
        return False


# 输入热路径上不能每个鼠标事件都先 probe 一次 /info（那等于每条事件多开一条到客机
# 的短连接）。缓存 8 秒存活状态，探测/失败时再回落到 _scr_heal 恢复。
_SCR_ALIVE = {}


def _scr_alive_cached(ip, ttl=8):
    now = time.time()
    hit = _SCR_ALIVE.get(ip)
    if hit and hit[0] > now:
        return hit[1]
    alive = _scr_alive(ip)
    _SCR_ALIVE[ip] = (now + ttl, alive)
    return alive


def _scr_invalidate(ip):
    _SCR_ALIVE.pop(ip, None)


def _ensure_scr(ip):
    """确保客机上的 fnscr 在跑；没有就推一份过去并拉起。"""
    if _scr_alive(ip):
        return True, ""
    src = GUEST_SCR
    rc, _, _ = _guest_ssh(ip, "test -x %s" % src, timeout=8)
    if rc != 0:
        if not os.path.isfile(FNSCR_BIN):
            return False, "服务端缺少屏幕助手（server/assets/fnscr）"
        rc, _, err = run_cmd(["scp", "-q"] + _ssh_opts() +
                             [FNSCR_BIN, "%s@%s:%s" % (GUEST_USER, ip, GUEST_SCR_FALLBACK)], timeout=90)
        if rc != 0:
            return False, "屏幕助手推送失败：" + (err or "scp rc=%d" % rc)
        rc, _, err = _guest_ssh(ip, "chmod +x %s" % GUEST_SCR_FALLBACK, timeout=10)
        if rc != 0:
            return False, "屏幕助手授权失败：" + (err or "rc=%d" % rc)
        src = GUEST_SCR_FALLBACK
    cmd = ("nohup %s -p %d >/tmp/fnscr.log 2>&1 </dev/null & sleep 1.2; "
           "curl -s -m 3 -o /dev/null -w '%%{http_code}' http://127.0.0.1:%d/info"
           % (src, SCR_PORT, SCR_PORT))
    rc, out, err = _guest_ssh(ip, cmd, timeout=25)
    if (out or "").strip().endswith("200"):
        return True, ""
    return False, "客机屏幕助手未就绪：" + ((err or out or "").strip()[:200] or "无响应")


_SCR_HEAL_AT = {}


def _scr_heal(ip, min_gap=15):
    """客机屏幕助手掉线时自动拉起：先 kickstart LaunchAgent，再退回推包重拉。

    0.6.5：以前只有「/info 不通 → 推包」这一条路，而 macOS 26 上会话被杀后
    LaunchAgent 也已经不在，推包起的是裸进程（下次登录又丢），所以这里先让
    launchd 起，起不来再退回原来的 _ensure_scr。
    """
    if _scr_alive(ip):
        return True, ""
    now = time.time()
    last = _SCR_HEAL_AT.get(ip, 0)
    if now - last < min_gap:
        return False, "屏幕助手刚重启过（%.0f 秒前），稍等一下再试" % (now - last)
    _SCR_HEAL_AT[ip] = now
    _guest_ssh(ip, "launchctl kickstart -k gui/$(id -u)/local.fnscr >/dev/null 2>&1 || true", timeout=15)
    for _ in range(4):
        time.sleep(0.7)
        if _scr_alive(ip):
            return True, ""
    return _ensure_scr(ip)


def screen_state(name):
    res = {"ok": False}
    rc, _, _ = virsh(["domstate", name], timeout=10)
    if rc != 0:
        res["error"] = "域不存在：%s" % name
        return res
    ip = guest_ip(name)
    if not ip:
        res["error"] = "找不到客机 IP：域未启动，或客机网络还没就绪"
        res["hint"] = _no_guest_hint("")
        return res
    ok, err = _scr_heal(ip)
    if not ok:
        res["error"] = err
        res["guest_ip"] = ip
        res["hint"] = _screen_hint(ip)
        return res
    try:
        st, payload = _scr_get(ip, "/info", timeout=6)
    except OSError as e:
        res["error"] = "连接客机屏幕服务失败：%s" % e
        res["guest_ip"] = ip
        return res
    if st != 200:
        res["error"] = "客机屏幕服务返回 HTTP %s" % st
        res["guest_ip"] = ip
        return res
    try:
        data = json.loads(payload.decode("utf-8", "replace"))
    except Exception:
        res["error"] = "无法解析客机屏幕信息"
        res["guest_ip"] = ip
        return res
    data["ok"] = True
    data["guest_ip"] = ip
    return data


def screen_input(name, payload):
    t0 = time.monotonic()
    ip = guest_ip(name)
    t_ip = time.monotonic()
    if not ip:
        return {"ok": False, "error": "找不到客机 IP"}
    # 存活状态走缓存：不在每条鼠标/键盘事件上额外 probe 一次 /info
    if not _scr_alive_cached(ip):
        ok, err = _scr_heal(ip)
        if not ok:
            return {"ok": False, "error": err, "hint": _screen_hint(ip)}
    t_alive = time.monotonic()
    args = []
    for k in SCR_INPUT_KEYS:
        v = payload.get(k)
        if v is None or v == "":
            continue
        args.append((k, str(v)))
    qs = urlencode(args)
    try:
        st, body = _scr_get(ip, "/input?" + qs, timeout=10)
    except OSError as e:
        _scr_invalidate(ip)
        return {"ok": False, "error": "注入失败：%s" % e}
    if st != 200:
        _scr_invalidate(ip)
        return {"ok": False, "error": "客机返回 HTTP %s" % st}
    t_done = time.monotonic()
    if t_done - t0 > 0.2:
        log("input-diag guest_ip=%.0fms alive=%.0fms inject=%.0fms total=%.0fms" %
            ((t_ip - t0) * 1000, (t_alive - t_ip) * 1000, (t_done - t_alive) * 1000, (t_done - t0) * 1000))
    try:
        return json.loads(body.decode("utf-8", "replace"))
    except Exception:
        return {"ok": True}


def screen_stream(handler, name, query):
    """把客机 fnscr 的 MJPEG 原样转给浏览器（同源，手机端也不用额外开端口）。"""
    ip = guest_ip(name)
    handler.close_connection = True
    if not ip:
        return handler._send(503, {"ok": False, "error": "找不到客机 IP"})
    ok, err = _scr_heal(ip)
    if not ok:
        return handler._send(503, {"ok": False, "error": err, "hint": _screen_hint(ip)})
    allow = ("id", "maxw", "q", "fps")
    parts = [(k, v[0]) for k, v in parse_qs(query).items() if k in allow and v]
    path = "/stream" + ("?" + urlencode(parts) if parts else "")
    try:
        up = socket.create_connection((ip, SCR_PORT), timeout=10)
        try:
            up.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
    except OSError as e:
        return handler._send(503, {"ok": False, "error": "连接客机失败：%s" % e})
    try:
        up.sendall(("GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n" % (path, ip)).encode("utf-8"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            d = up.recv(4096)
            if not d:
                raise OSError("客机没回响应头")
            buf += d
        head, _, rest = buf.partition(b"\r\n\r\n")
        status_line = (head.split(b"\r\n")[0] or b"").decode("latin-1")
        if " 200 " not in status_line:
            handler.send_response(502)
            body = json.dumps({"ok": False, "error": "客机拒绝推流：" + status_line}, ensure_ascii=False).encode("utf-8")
            handler.send_header("Content-Type", "application/json; charset=utf-8")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)
            return
        handler.send_response(200)
        handler.send_header("Content-Type", "multipart/x-mixed-replace; boundary=fnscrframe")
        handler.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        handler.send_header("Pragma", "no-cache")
        handler.send_header("Access-Control-Allow-Origin", "*")
        handler.end_headers()
        if rest:
            handler.wfile.write(rest)
            handler.wfile.flush()
        up.settimeout(30)
        while True:
            d = up.recv(65536)
            if not d:
                break
            handler.wfile.write(d)
            handler.wfile.flush()
    except (OSError, BrokenPipeError, ConnectionResetError):
        pass
    finally:
        try:
            up.close()
        except OSError:
            pass


# ---------- HTTP 处理 ----------
class Handler(BaseHTTPRequestHandler):
    server_version = "fnvm/" + VERSION

    def log_message(self, fmt, *args):
        # Unix socket 下 client_address 可能是空字符串，address_string() 会越界
        try:
            client = self.client_address[0] if self.client_address else "unix"
        except (IndexError, AttributeError):
            client = "unix"
        log("%s - %s" % (client, fmt % args))

    def _raw_prefix(self):
        raw = self.path.split("?", 1)[0]
        for pre in ("/app/FNVMac", "/app/fnvm"):
            if raw == pre or raw.startswith(pre + "/"):
                return pre
        return ""

    def _session_token(self):
        raw = self.headers.get("Cookie") or ""
        m = re.search(r"(?:^|;\s*)fnvm_session=([A-Za-z0-9_\-]+)", raw)
        return m.group(1) if m else ""

    def _send_login_page(self):
        base = json.dumps(self._raw_prefix() or "")
        body = LOGIN_PAGE.replace("__BASE__", base).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.end_headers()
        self.wfile.write(body)

    def _auth_login(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = 0
        if length > 4096:
            return self._send(413, {"ok": False, "error": "请求过大"})
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            return self._send(400, {"ok": False, "error": "请求格式错误"})
        if self._is_unix():
            return self._send(200, {"ok": True})
        ip = self._client_ip()
        if not _login_rate_ok(ip):
            return self._send(429, {"ok": False, "error": "尝试过于频繁，请 1 分钟后再试"})
        if not passcode_enabled():
            return self._send(403, {"ok": False, "error": "尚未设置访问口令，请先通过 fnOS 应用入口在设置页设置"})
        if not passcode_verify(payload.get("passcode", "")):
            _login_fail_add(ip)
            time.sleep(0.35)
            return self._send(401, {"ok": False, "error": "访问口令不正确"})
        tok = _session_new()
        body = json.dumps({"ok": True}, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        ck = "fnvm_session=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d" % (tok, _SESSION_TTL)
        if (self.headers.get("X-Forwarded-Proto") or "").lower() == "https":
            ck += "; Secure"
        self.send_header("Set-Cookie", ck)
        self.end_headers()
        self.wfile.write(body)

    def _auth_logout(self):
        m = re.search(r"(?:^|;\s*)fnvm_session=([A-Za-z0-9_\-]+)", self.headers.get("Cookie") or "")
        if m:
            _SESSIONS.pop(m.group(1), None)
        body = json.dumps({"ok": True}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Set-Cookie", "fnvm_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")
        self.end_headers()
        self.wfile.write(body)

    def _prefix(self):
        """剥离统一网关前缀 /app/FNVMac（兼容旧 /app/fnvm）。"""
        p = self.path.split("?", 1)[0]
        for pre in ("/app/FNVMac", "/app/fnvm"):
            if p == pre:
                return "/"
            if p.startswith(pre + "/"):
                return p[len(pre):]
        return p

    # ---------- 鉴权 ----------
    def _is_unix(self):
        """请求来自飞牛统一网关的 Unix socket，还是独立 TCP 端口。"""
        return isinstance(self.server, socketserver.UnixStreamServer)

    def _gateway_user(self):
        """解析网关转发的可信身份上下文（浏览器不会自带这些头）。"""
        return {
            "userid": (self.headers.get("X-Trim-Userid") or "").strip(),
            "username": (self.headers.get("X-Trim-Username") or "").strip(),
            "isadmin": (self.headers.get("X-Trim-Isadmin") or "").lower() == "true",
        }

    def _client_ip(self):
        try:
            return self.client_address[0] if self.client_address else ""
        except (IndexError, AttributeError):
            return ""

    def _auth(self, write=False):
        """统一鉴权入口。返回 (ok, code, error)。
        - 网关 Unix 通道：必须携带已登录用户身份；写/管理操作要求管理员。
        - 独立 TCP 通道：按 FNVM_TCP_POLICY 收口，默认仅本机可达。
          FNVM_TCP_POLICY: loopback(默认, 仅本机) / lan(私网/回环放行) / open(不限制)。
        """
        user = self._gateway_user()
        if self._is_unix():
            if not user["userid"]:
                return False, 403, "未通过应用入口登录，缺少用户身份"
            if write and not user["isadmin"]:
                return False, 403, "需要管理员权限执行该操作"
            return True, 200, ""
        # 独立 TCP 直连通道：策略收口 + 访问口令门
        ip = self._client_ip()
        if not _policy_allows(ip):
            if _tcp_policy() == "loopback":
                return False, 403, "该端口仅允许本机访问"
            return False, 403, "局域网外不可直连，请通过应用入口访问"
        if passcode_enabled():
            if not _session_ok(self._session_token()):
                return False, 401, "需要访问口令"
            return True, 200, ""
        # 未设置口令：只允许真回环（本机），非回环（含经反代）拒绝
        if ip in ("127.0.0.1", "::1", ""):
            return True, 200, ""
        return False, 403, "未设置访问口令，已拒绝直连；请先通过 fnOS 应用入口在设置页设置访问口令"

    def _deny(self, code, msg):
        return self._send(code, {"ok": False, "error": msg})

    def _send(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self._prefix()
        # 1.5.5 安全收口：除健康检查/版本号外，所有页面与只读接口都要求管理员身份。
        # 原因：非管理员登录用户此前可读取状态/日志/导出包下载，并经 GET /console WebSocket 控制客机。
        if path == "/login":
            if self._auth(write=True)[0]:
                base = self._raw_prefix()
                self.send_response(302)
                self.send_header("Location", (base or "") + "/")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            return self._send_login_page()
        if path not in ("/api/version", "/api/health"):
            ok, code, msg = self._auth(write=True)
            if not ok:
                if code == 401 and path in ("/", "/index.html", "/wall", "/wall/", "/console"):
                    return self._send_login_page()
                return self._deny(code, msg)
        if path == "/api/security/passcode":
            return self._send(200, {"ok": True, "enabled": passcode_enabled()})
        if path == "/api/whoami":
            return self._send(200, {"ok": True, "unix": self._is_unix(),
                                    "ip": self._client_ip(), "user": self._gateway_user()})
        if path == "/console":
            query = self.path.split("?", 1)[1] if "?" in self.path else ""
            name = (parse_qs(query).get("name") or [""])[0]
            if (self.headers.get("Upgrade") or "").lower() != "websocket" or not SAFE_NAME.match(name or ""):
                return self._send(400, {"ok": False, "error": "需要 WebSocket 升级与合法域名"})
            self.close_connection = True   # 升级后连接由代理独占，不再复用做 HTTP keep-alive
            return ws_console(self, name)
        if path == "/api/version":
            return self._send(200, {"ok": True, "version": VERSION, "arch": host_arch()})
        if path == "/api/config":
            defaults = dict(DEFAULTS)
            gc = golden_cfg_load()
            if gc.get("golden"):
                defaults["golden"] = gc["golden"]
            if gc.get("dir"):
                defaults["overlay_dir"] = gc["dir"]
            host = host_limits()
            qmem = 8192
            if host.get("memory_mb"):
                qmem = max(8192, min(16384, (host["usable_memory_mb"] // 512) * 512))
            return self._send(200, {"ok": True, "defaults": defaults,
                                     "bridges": _bridge_names(), "host": host,
                                     "arch": host_arch(),
                                     "macos": macos_host_support(),
                                     "quick": {"memory_mb": qmem,
                                               "cores": min(4, max(2, host.get("cpus") or 4)),
                                               "disk_size": "120G"}})
        if path == "/api/hardware":
            return self._send(200, hardware_devices())
        if path == "/api/health":
            ok, ver = check_virsh()
            return self._send(200, {"ok": True, "virsh": ok, "version": ver})
        # 0.8.0：首屏一眼看懂（四条结论句）
        if path == "/api/insight":
            return self._send(200, vm_insight())
        if path == "/api/report.html":
            body = build_report_html().encode("utf-8")
            if "download=1" in self.path:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Disposition",
                                 'attachment; filename="fnvm-report-%s.html"' % time.strftime("%Y%m%d-%H%M"))
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return
            return self._send_bytes(200, body, "text/html; charset=utf-8")
        if path == "/api/selfheal":
            return self._send(200, selfheal_status())
        # 0.9.3：装机前只读体检 / 报告对比历史 / 修复记录 CSV
        if path == "/api/preflight":
            return self._send(200, preflight())
        # 0.9.4：总览大屏 / 状态快照列表
        if path in ("/wall", "/wall/"):
            wall = os.path.join(SERVER_DIR, "..", "ui", "wall.html")
            if not os.path.isfile(wall):
                return self._send(404, {"ok": False, "error": "wall.html 未找到"})
            return self._send_bytes(200, Path(wall).read_bytes(), "text/html; charset=utf-8")
        if path == "/api/wall":
            return self._send(200, wall_data())
        if path == "/api/snapshots/diff":
            query = self.path.split("?", 1)[1] if "?" in self.path else ""
            qs = parse_qs(query)
            return self._send(200, snap_diff((qs.get("vm") or [""])[0],
                                             (qs.get("a") or ["0"])[0],
                                             (qs.get("b") or ["1"])[0]))
        if path == "/api/snapshots":
            query = self.path.split("?", 1)[1] if "?" in self.path else ""
            qs = parse_qs(query)
            return self._send(200, snap_list((qs.get("vm") or [""])[0],
                                             int(_diag_num((qs.get("limit") or ["12"])[0], 1, 50, 12))))
        if path == "/api/report/snapshots":
            query = self.path.split("?", 1)[1] if "?" in self.path else ""
            qs = parse_qs(query)
            return self._send(200, report_snap_list(
                int(_diag_num((qs.get("limit") or ["5"])[0], 1, 30, 5))))
        if path == "/api/export/fix-history.csv":
            body = fix_history_csv().encode("utf-8-sig")
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition",
                             'attachment; filename="fnvm-fix-history-%s.csv"'
                             % time.strftime("%Y%m%d-%H%M"))
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/fix/stats":
            query = self.path.split("?", 1)[1] if "?" in self.path else ""
            qs = parse_qs(query)
            return self._send(200, fix_stats(int(_diag_num((qs.get("days") or ["30"])[0], 1, 365, 30))))
        if path == "/api/fix/history":
            query = self.path.split("?", 1)[1] if "?" in self.path else ""
            qs = parse_qs(query)
            return self._send(200, fix_history((qs.get("limit") or ["20"])[0],
                                               (qs.get("vm") or [""])[0]))
        if path == "/api/vms":
            query = self.path.split("?", 1)[1] if "?" in self.path else ""
            m = re.search(r"(?:^|&)filter=([A-Za-z]+)", query)
            return self._send(200, list_vms(show_all=("all=1" in query),
                                            mode=(m.group(1) if m else "")))
        if path == "/api/vms/action_status":
            query = self.path.split("?", 1)[1] if "?" in self.path else ""
            tid = (parse_qs(query).get("task") or [""])[0]
            return self._send(200, vm_action_status(tid))
        if path == "/api/relays":
            return self._send(200, relay_list())
        if path == "/api/cleanup":
            return self._send(200, cleanup_scan())
        if path.startswith("/api/vm/"):
            # 0.6.1：客机屏幕（ScreenCaptureKit 采集）——列表 / MJPEG 流 / 输入注入
            m = re.match(r"^/api/vm/([^/]+)/(screen|screen-stream)$", path)
            if m:
                vname = unquote(m.group(1))
                if m.group(2) == "screen":
                    return self._send(200, screen_state(vname))
                query = self.path.split("?", 1)[1] if "?" in self.path else ""
                return screen_stream(self, vname, query)
            tail = path[len("/api/vm/"):].strip("/")
            m = re.match(r"^([^/]+)/(\w+)$", tail)
            if m:
                name = unquote(m.group(1))
                if m.group(2) == "detail":
                    return self._send(200, vm_detail(name))
                if m.group(2) == "snapshots":
                    return self._send(200, snapshot_list(name))
                # 0.7.0：快照占了多少 / 单台体检
                if m.group(2) == "snapspace":
                    return self._send(200, snapshot_space(name))
                if m.group(2) == "diag":
                    return self._send(200, vm_diag(name))
                if m.group(2) == "preview":
                    data, err = vm_preview(name)
                    if data is None:
                        return self._send(503, {"ok": False, "error": err})
                    return self._send_bytes(200, data, "image/png")
                if m.group(2) == "display":
                    return self._send(200, display_state(name))
                if m.group(2) == "disk":
                    query = self.path.split("?", 1)[1] if "?" in self.path else ""
                    return self._send(200, vm_disk_usage(name, force="refresh=1" in query))
                if m.group(2) == "session":
                    return self._send(200, guest_session(name, "ui"))
                if m.group(2) == "recboot_status":
                    query = self.path.split("?", 1)[1] if "?" in self.path else ""
                    tid = (parse_qs(query).get("task") or [""])[0]
                    return self._send(200, recboot_status(name, tid))
                if m.group(2) == "xml":
                    xml = vm_xml(name)
                    return self._send_text(200, xml, "application/xml; charset=utf-8") if xml is not None \
                        else self._send(404, {"ok": False, "error": "域 XML 读取失败"})
            return self._send(200, vm_info(unquote(tail)))
        if path == "/api/diag":
            return self._send(200, diag_latest())
        if path == "/api/exports":
            return self._send(200, export_list())
        if path == "/api/exports/preview":
            q = parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            return self._send(200, export_preview((q.get("file") or [""])[0],
                                             (q.get("name") or [""])[0],
                                             (q.get("outdir") or [""])[0]))
        if path == "/api/exports/browse":
            q = parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            exts = [x for x in (q.get("exts") or [""])[0].split(",") if x]
            return self._send(200, export_browse((q.get("dir") or [""])[0], exts))
        if path == "/api/export/schedule":
            return self._send(200, export_sched_status())
        if path == "/api/exports/info":
            q = parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            return self._send(200, {"ok": True, "info": export_info((q.get("file") or [""])[0])})
        if path == "/api/exports/download":
            q = parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            fp = export_path((q.get("file") or [""])[0])
            if not fp or not os.path.isfile(fp):
                return self._send(404, {"ok": False, "error": "导出文件不存在"})
            return self._send_download(fp)
        if path == "/api/transfer/status":
            q = parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            return self._send(200, transfer_status((q.get("task") or [""])[0]))
        if path == "/api/notify":
            return self._send(200, notify_overview())
        if path == "/api/notify/history":
            q = parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            return self._send(200, notify_history((q.get("limit") or ["20"])[0],
                                                 (q.get("offset") or ["0"])[0],
                                                 (q.get("level") or [""])[0],
                                                 (q.get("vm") or [""])[0]))
        if path == "/api/diag/status":
            return self._send(200, diag_status())
        if path == "/api/diag/history":
            query = self.path.split("?", 1)[1] if "?" in self.path else ""
            return self._send(200, diag_history((parse_qs(query).get("name") or [""])[0]))
        if path == "/api/capability":
            # 0.4.3：非阻塞；?refresh=1 强制后台重算
            query = self.path.split("?", 1)[1] if "?" in self.path else ""
            refresh = "refresh=1" in query
            return self._send(200, capability_state(refresh=refresh))
        if path == "/api/templates":
            return self._send(200, list_templates())
        if path.startswith("/api/template/"):
            name = path[len("/api/template/"):].strip("/")
            return self._send(200, get_template(name))
        # 静态页面
        if path in ("/", "/index.html"):
            return self._serve_index()
        return self._serve_static(path)

    def do_POST(self):
        path = self._prefix()
        if path == "/api/auth/login":
            return self._auth_login()
        if path == "/api/auth/logout":
            return self._auth_logout()
        ok, code, msg = self._auth(write=True)
        if not ok:
            return self._deny(code, msg)
        length = int(self.headers.get("Content-Length", 0))
        # 0.7.4：上传导出包是裸字节流，必须在读完 body 之前接走
        if path == "/api/exports/upload":
            q = parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
            return self._send(200, export_save_upload((q.get("name") or [""])[0], length, self.rfile))
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            payload = {}
        if path == "/api/security/passcode":
            if payload.get("clear"):
                return self._send(200, passcode_clear())
            return self._send(200, passcode_set(payload.get("passcode", "")))
        if path == "/api/notify":
            return self._send(200, notify_cfg_save(payload))
        if path == "/api/notify/test":
            idx = payload.get("channel")
            return self._send(200, notify_test(idx if idx is not None else None))
        if path == "/api/diag":
            return self._send(200, diag_cfg_save(payload))
        if path == "/api/diag/run":
            return self._send(200, diag_run_async(str(payload.get("trigger") or "manual")))
        if path == "/api/vms/diag":
            return self._send(200, vm_diag_many(payload.get("names")))
        if path == "/api/vms/action":
            if payload.get("async"):
                return self._send(200, vm_action_many_async(payload.get("names"), str(payload.get("action", ""))))
            return self._send(200, vm_action_many(payload.get("names"), str(payload.get("action", ""))))
        if path == "/api/vm/adopt":
            return self._send(200, vm_adopt_many(payload.get("names")))
        if path == "/api/vm/create":
            return self._send(200, create_vm(payload))
        if path == "/api/vm/quick-install":
            return self._send(200, quick_install(payload))
        if path == "/api/vm/clone-overlay":
            return self._send(200, clone_overlay(payload))
        if path == "/api/vm/goldenize":
            return self._send(200, vm_goldenize(payload))
        # 0.7.4：导入导出
        if path == "/api/export/schedule":
            return self._send(200, export_sched_save(payload))
        if path == "/api/export/schedule/run":
            return self._send(200, export_sched_run("manual"))
        if path == "/api/exports/delete":
            return self._send(200, export_delete(payload.get("file", "")))
        if path == "/api/exports/config":
            return self._send(200, export_cfg_save(payload))
        if path == "/api/vm/import":
            return self._send(200, vm_import(payload))
        m = re.match(r"^/api/vm/([^/]+)/screen-input$", path)
        if m:
            return self._send(200, screen_input(unquote(m.group(1)), payload))
        m = re.match(r"^/api/vm/([^/]+)/([\w.-]+)$", path)
        if m:
            name, action = unquote(m.group(1)), m.group(2)
            if action in ("start", "shutdown", "destroy", "reboot", "suspend", "resume"):
                return self._send(200, vm_action(name, action))
            if action == "snapshot":
                return self._send(200, snapshot_action(name, str(payload.get("op", "")),
                                                      str(payload.get("name", ""))))
            if action == "snap-prune":
                return self._send(200, snapshot_prune(
                    name,
                    payload.get("keep", 3),
                    payload.get("older_days", 0),
                    bool(payload.get("dry_run", True))))
            if action == "xml":
                return self._send(200, vm_set_xml(name, payload.get("xml", "")))
            if action == "display":
                return self._send(200, display_action(name, payload))
            if action == "autostart":
                return self._send(200, vm_autostart(name, payload.get("enable")))
            if action == "fix":
                res = vm_fix(name)
                fix_hist_note(name, res)
                return self._send(200, res)
            if action == "recboot":
                if payload.get("sync"):
                    return self._send(200, guest_reboot_to_macos(name))
                return self._send(200, recboot_start(name))
            # 0.5.4：UI 的「删除」走 POST /api/vm/<name>/undefine，
            # 以前只实现了 POST /api/vm/undefine（带 body）与 DELETE /api/vm/<name>，
            # 于是页面点删除永远是 404 "not found"。
            if action == "undefine":
                return self._send(200, vm_undefine(name))
            # 0.5.5：给 unix socket 型 VNC 开一个对外 TCP 端口
            if action == "vnc-tcp":
                return self._send(200, vnc_tcp_set(name, payload.get("port", 0)))
            # 0.5.6：连磁盘一起删
            if action == "purge":
                return self._send(200, vm_purge(name, str(payload.get("confirm", ""))))
            # 0.5.7：纳入 / 移出本应用的管理清单（都不动域定义与磁盘）
            if action == "adopt":
                return self._send(200, vm_adopt(name))
            if action == "release":
                return self._send(200, vm_release(name))
            # 0.7.4：把域导出成 tar.gz（后台任务）
            if action == "export":
                return self._send(200, vm_export(name, payload))
        if path == "/api/report/save":
            return self._send(200, report_save())
        if path == "/api/selfheal":
            return self._send(200, self_cfg_save(payload))
        if path == "/api/selfheal/run":
            return self._send(200, selfheal_once("manual"))
        if path == "/api/selfheal/policy":
            return self._send(200, policy_set(payload))
        if path == "/api/selfheal/policy/bulk":
            return self._send(200, policy_bulk(payload))
        if path == "/api/selfheal/daily/run":
            return self._send(200, daily_report_once(True))
        if path == "/api/rollback":
            return self._send(200, snap_rollback(str(payload.get("vm") or ""),
                                                 payload.get("index", 0)))
        if path == "/api/disk/guard":
            return self._send(200, disk_guard_once(bool(payload.get("force"))))
        if path == "/api/cleanup":
            return self._send(200, cleanup_apply() if payload.get("apply") else cleanup_scan())
        if path == "/api/vm/undefine":
            return self._send(200, vm_undefine(payload.get("name", "")))
        self._send(404, {"ok": False, "error": "not found"})

    def do_DELETE(self):
        path = self._prefix()
        ok, code, msg = self._auth(write=True)
        if not ok:
            return self._deny(code, msg)
        m = re.match(r"^/api/vm/([^/]+)$", path)
        if m:
            return self._send(200, vm_undefine(m.group(1)))
        self._send(404, {"ok": False, "error": "not found"})

    def _send_bytes(self, code, body, ctype, cache="no-store"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.end_headers()
        self.wfile.write(body)

    def _send_download(self, path, ctype="application/gzip"):
        """0.7.4：导出包可能几十 GB，按块流式发出，不整文件读进内存。"""
        try:
            size = os.path.getsize(path)
            fh = open(path, "rb")
        except Exception:
            return self._send(404, {"ok": False, "error": "导出文件不可读"})
        name = os.path.basename(path)
        try:
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(size))
            self.send_header("Content-Disposition",
                             "attachment; filename=\"%s\"; filename*=UTF-8''%s"
                             % (re.sub(r'[^A-Za-z0-9_.-]', '_', name), quote_plus(name)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            left = size
            while left > 0:
                chunk = fh.read(min(1024 * 1024, left))
                if not chunk:
                    break
                self.wfile.write(chunk)
                left -= len(chunk)
        except Exception as exc:
            log("download %s aborted: %s" % (name, exc))
        finally:
            try:
                fh.close()
            except Exception:
                pass

    def _send_text(self, code, text, ctype="text/plain; charset=utf-8", cache="no-store"):
        body = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.end_headers()
        self.wfile.write(body)

    def _serve_static(self, path):
        """服务 ui/ 下的静态资源（console.html 与 noVNC 模块）。"""
        rel = unquote(path).lstrip("/")
        if not rel or ".." in rel.split("/") or rel.startswith("/"):
            return self._send(404, {"ok": False, "error": "not found"})
        base = os.path.abspath(os.path.join(SERVER_DIR, "..", "ui"))
        target = os.path.abspath(os.path.join(base, rel))
        if not target.startswith(base + os.sep) or not os.path.isfile(target):
            return self._send(404, {"ok": False, "error": "not found"})
        ctype = mimetypes.guess_type(target)[0] or "application/octet-stream"
        if target.endswith(".js"):
            ctype = "text/javascript; charset=utf-8"
        elif ctype.startswith("text/"):
            ctype += "; charset=utf-8"
        try:
            body = Path(target).read_bytes()
        except Exception:
            return self._send(404, {"ok": False, "error": "not found"})
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        # 0.6.3：页面与脚本一律不缓存。以前这里给 1 小时，升级后浏览器直接拿旧
        # console.html，用户「刷新了还是旧版」，误以为装包没生效。
        if target.endswith((".html", ".js", ".css")):
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        else:
            self.send_header("Cache-Control", "max-age=3600")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def _serve_index(self):
        index = os.path.join(SERVER_DIR, "..", "ui", "index.html")
        index = os.path.abspath(index)
        if not os.path.isfile(index):
            return self._send(200, {"ok": True, "msg": "fnvm backend up; UI 文件未找到"})
        body = Path(index).read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        # 0.4.0：iframe 缓存旧前端会让 API 路径修复看起来"没生效"，根治办法是禁用缓存
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        self.end_headers()
        self.wfile.write(body)


class ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class ThreadingUnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def serve():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=9011)
    ap.add_argument("--socket", default="")
    ap.add_argument("--server-dir", default="")
    ap.add_argument("--appdest", default="")
    ap.add_argument("--pkgvar", default="")
    args = ap.parse_args()

    global SERVER_DIR, APPDEST, PKG_VAR
    if args.server_dir:
        SERVER_DIR = args.server_dir
    if args.appdest:
        APPDEST = args.appdest
    PKG_VAR = args.pkgvar

    log(f"server_dir={SERVER_DIR} appdest={APPDEST}")
    # 0.5.7：首次运行时把既有域按命名约定/黄金镜像归属纳入管理清单
    try:
        managed_bootstrap()
    except Exception as exc:
        log("managed_bootstrap failed: " + str(exc))
    # 0.10.0：开机对账托管域的自启/持久化状态（后台线程，不阻塞启动）
    try:
        threading.Thread(target=reconcile_managed, name="fnvm-reconcile", daemon=True).start()
    except Exception as exc:
        log("reconcile start failed: " + str(exc))
    ok, ver = check_virsh()
    log(f"virsh check: {ok} {ver}")
    # 0.7.1：后台自动巡检（配置里 enabled=false 就只是空转，不碰磁盘）
    try:
        selfheal_start()
        disk_guard_start()
        if diag_loop_start():
            log("diag loop started: every %s min" % diag_cfg_load().get("interval_min"))
    except Exception as exc:
        log("diag loop start failed: " + str(exc))

    threads = []
    # TCP 端口仅用于局域网直连；网关模式不依赖它。
    # 必须非致命：端口被占用时不能连累 Unix socket（桌面图标入口）无法创建。
    try:
        tcp = ThreadingTCPServer((BIND_ADDR, args.port), Handler)
        tcp.daemon_threads = True
        threads.append(threading.Thread(target=tcp.serve_forever, daemon=True))
        log(f"TCP listening on {BIND_ADDR}:{args.port}")
    except Exception as e:
        log(f"TCP 端口 {args.port} 绑定失败（不影响网关入口）: {e}")

    # Unix socket 是桌面图标入口，必须尽最大努力创建
    if args.socket:
        try:
            if os.path.exists(args.socket):
                os.unlink(args.socket)
            unix = ThreadingUnixServer(args.socket, Handler)
            unix.daemon_threads = True
            try:
                os.chmod(args.socket, 0o666)
            except Exception:
                pass
            threads.append(threading.Thread(target=unix.serve_forever, daemon=True))
            log(f"Unix socket listening on {args.socket}")
        except Exception as e:
            log(f"unix socket 创建失败: {e}")

    if not threads:
        log("无可监听的通道，退出")
        return

    for t in threads:
        t.start()
    log("READY: 服务已就绪")
    # 启动后自动跑一次自检 + 精准诊断并落盘，便于无 token 通道核对真机能力。
    if PKG_VAR:
        # 0.4.3：预热走带锁的后台刷新，避免与首次 GET 触发的自检并发
        _start_capability_refresh()
        try:
            export_sched_loop_start()
        except Exception as exc:
            log("export schedule start failed: %s" % exc)
        threading.Thread(target=deep_diag, daemon=True).start()
        threading.Thread(target=watchdog, daemon=True).start()
        threading.Thread(target=relay_boot, daemon=True).start()
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        log("bye")


if __name__ == "__main__":
    serve()
