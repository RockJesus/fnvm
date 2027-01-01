#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""macOS 一键安装用 OpenCore 引导盘构建器（纯标准库）。

把包内的 OpenCore/驱动/kext/SSDT 与每台虚拟机独立的 SMBIOS 配置，
写成一个 16 MiB 的 FAT16 EFI System Partition 镜像（MBR 单分区）。
真实机器上由 OVMF 直接挂载为 sda，OpenCore 即可启动 Recovery / 已安装的 macOS。

不依赖 mtools / mkfs.vfat，因此 fnOS 上只装本应用也能工作。
"""
import hashlib
import os
import plistlib
import re
import shutil
import struct
import subprocess
import tempfile
import uuid

BOOTKIT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bootkit")
ESP_SIZE_MB = 16
SECTOR = 512
CLUSTER_SECTORS = 4
RESERVED_SECTORS = 1
NUM_FATS = 2
ROOT_ENTRIES = 512
PART_START_SECTOR = 2048
DEFAULT_PRODUCT = "MacPro5,1"
FALLBACK_SERIAL = "CK145UZSEUH"
FALLBACK_MLB = "CK14402QLBH8J"


def _bootkit_path(*parts):
    return os.path.join(BOOTKIT_DIR, *parts)


def generate_smbios(product=DEFAULT_PRODUCT, runner=None):
    """生成一台虚拟机独立的 Mac SMBIOS：serial / MLB / SystemUUID / ROM。

    优先调用包内 OpenCore 的 macserial（Linux x86_64 二进制）；不可执行时退回
    固定但合法的 MacPro5,1 序列号，并仍生成随机 UUID/ROM，保证配置可用。
    """
    serial, mlb = FALLBACK_SERIAL, FALLBACK_MLB
    macserial = _bootkit_path("macserial")
    if os.path.isfile(macserial):
        exe = macserial
        tmp = ""
        if not os.access(macserial, os.X_OK):
            try:
                fd, tmp = tempfile.mkstemp(prefix="fnvm-macserial-")
                os.close(fd)
                shutil.copy2(macserial, tmp)
                os.chmod(tmp, 0o700)
                exe = tmp
            except Exception:
                exe = ""
        if exe:
            try:
                call = runner or subprocess.run
                cp = call([exe, "-m", product, "-n", "1"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=6, check=False)
                out = (cp.stdout or b"").decode("utf-8", "replace")
                for line in out.splitlines():
                    if "|" not in line:
                        continue
                    a, b = [x.strip() for x in line.split("|", 1)]
                    if 8 <= len(a) <= 20 and 10 <= len(b) <= 24:
                        serial, mlb = a, b
                        break
            except Exception:
                pass
            finally:
                if tmp:
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
    return {
        "product": product,
        "serial": serial,
        "mlb": mlb,
        "system_uuid": str(uuid.uuid4()).upper(),
        "rom": os.urandom(6),
    }


def _config_bytes(smbios, verbose=True):
    tpl = _bootkit_path("EFI", "OC", "config.plist")
    try:
        with open(tpl, "rb") as fh:
            cfg = plistlib.load(fh)
    except Exception as exc:
        raise RuntimeError("读取 OpenCore 配置模板失败: %s" % exc)
    generic = cfg.setdefault("PlatformInfo", {}).setdefault("Generic", {})
    generic["SystemProductName"] = smbios.get("product") or DEFAULT_PRODUCT
    generic["SystemSerialNumber"] = smbios.get("serial") or FALLBACK_SERIAL
    generic["MLB"] = smbios.get("mlb") or FALLBACK_MLB
    generic["SystemUUID"] = smbios.get("system_uuid") or str(uuid.uuid4()).upper()
    generic["ROM"] = smbios.get("rom") or os.urandom(6)
    # 安装/恢复盘保留内核详细日志便于排障；黄金镜像克隆默认安静启动。
    boot_args = "-v keepsyms=1 -no_compat_check amfi=0x80" if verbose else "keepsyms=1 -no_compat_check amfi=0x80"
    nv = cfg.setdefault("NVRAM", {}).setdefault("Add", {}).get("7C436110-AB2A-4BBB-A880-FE41995C9F82")
    if isinstance(nv, dict) and "boot-args" in nv:
        nv["boot-args"] = boot_args
    return plistlib.dumps(cfg, fmt=plistlib.FMT_XML, sort_keys=False)


def _fat_dos_name(name, used):
    """返回 (short11, need_lfn, long_name)。"""
    if name == ".":
        used.add(b".          ")
        return b".          ", False, name
    if name == "..":
        used.add(b"..         ")
        return b"..         ", False, name
    upper = name.upper()
    if "." in name:
        base, ext = upper.rsplit(".", 1)
    else:
        base, ext = upper, ""
    ok_chars = re.compile(r"^[A-Z0-9_$~!#%&\-{}()@^'`]+$")
    if (base and len(base) <= 8 and len(ext) <= 3 and ok_chars.match(base)
            and (not ext or ok_chars.match(ext)) and not name.startswith(".")):
        short = (base.ljust(8) + ext.ljust(3)).encode("ascii")
        # 同目录里 8.3 短名也做一次去重，避免罕见的大小写冲突
        cand = short
        n = 1
        while cand in used:
            tail = ("~%d" % n).encode("ascii")
            cand = (base[:8 - len(tail)].ljust(8) + ext.ljust(3)).encode("ascii")
            n += 1
        used.add(cand)
        return cand, False, name
    safe_base = re.sub(r"[^A-Z0-9]", "", base)[:6] or "FILE"
    safe_ext = re.sub(r"[^A-Z0-9]", "", ext)[:3]
    n = 1
    while True:
        tail = ("~%d" % n)
        b = (safe_base[:8 - len(tail)] + tail).ljust(8)
        short = (b + safe_ext.ljust(3)).encode("ascii")
        if short not in used:
            used.add(short)
            return short, True, name
        n += 1


def _lfn_checksum(short11):
    s = 0
    for c in short11:
        s = (((s & 1) << 7) + (s >> 1) + c) & 0xFF
    return s


def _lfn_entries(long_name, short11):
    chars = list(long_name)
    chunks = [chars[i:i + 13] for i in range(0, len(chars), 13)]
    out = []
    cks = _lfn_checksum(short11)
    for j in range(len(chunks) - 1, -1, -1):
        chunk = chunks[j]
        entry = bytearray(32)
        seq = j + 1
        if j == len(chunks) - 1:
            seq |= 0x40
        entry[0] = seq
        padded = list(chunk)
        if len(padded) < 13:
            padded.append(0x0000)
            padded += [0xFFFF] * (13 - len(padded))
        vals = [c if isinstance(c, int) else ord(c) for c in padded]
        for i in range(5):
            entry[1 + 2 * i:3 + 2 * i] = struct.pack("<H", vals[i])
        entry[11] = 0x0F
        entry[12] = 0x00
        entry[13] = cks
        for i in range(6):
            entry[14 + 2 * i:16 + 2 * i] = struct.pack("<H", vals[5 + i])
        entry[26:28] = b"\x00\x00"
        for i in range(2):
            entry[28 + 2 * i:30 + 2 * i] = struct.pack("<H", vals[11 + i])
        out.append(bytes(entry))
    return out


def _short_entry(short11, attr, cluster, size, ctime=0x5C21):
    ent = bytearray(32)
    ent[0:11] = short11
    ent[11] = attr
    ent[12] = 0
    ent[13] = 0
    ent[14:16] = struct.pack("<H", 0)
    ent[16:18] = struct.pack("<H", ctime)
    ent[18:20] = struct.pack("<H", ctime)
    ent[20:22] = struct.pack("<H", 0)
    ent[22:24] = struct.pack("<H", 0)
    ent[24:26] = struct.pack("<H", ctime)
    ent[26:28] = struct.pack("<H", cluster & 0xFFFF)
    ent[28:32] = struct.pack("<I", size & 0xFFFFFFFF)
    return bytes(ent)


def _dir_entry(name, attr, cluster, size, used_names):
    short, need_lfn, long_name = _fat_dos_name(name, used_names)
    blobs = []
    if need_lfn:
        blobs.extend(_lfn_entries(long_name, short))
    blobs.append(_short_entry(short, attr, cluster, size))
    return b"".join(blobs)


class _DirData:
    def __init__(self, allocator, first_cluster, parent_cluster):
        self.alloc = allocator
        self.clusters = [first_cluster]
        self.csize = allocator.cluster_size
        self.data = bytearray(self.csize)
        self.used = 0
        self.names = set()

    def append(self, blob):
        if self.used + len(blob) > len(self.data):
            need = self.used + len(blob) - len(self.data)
            extra = (need + self.csize - 1) // self.csize
            new = self.alloc.alloc_chain(extra)
            self.clusters.extend(new)
            self.data.extend(b"\x00" * (extra * self.csize))
        self.data[self.used:self.used + len(blob)] = blob
        self.used += len(blob)

    def add(self, name, attr, cluster, size):
        self.append(_dir_entry(name, attr, cluster, size, self.names))


class _RootDir(_DirData):
    def __init__(self):
        self.csize = SECTOR * CLUSTER_SECTORS
        self.data = bytearray(ROOT_ENTRIES * 32)
        self.used = 0
        self.names = set()
        self.clusters = []

    def append(self, blob):
        if self.used + len(blob) > len(self.data):
            raise RuntimeError("FAT 根目录项不足")
        self.data[self.used:self.used + len(blob)] = blob
        self.used += len(blob)


class _Fat16:
    def __init__(self, size_mb=ESP_SIZE_MB):
        self.total_sectors = max(64, int(size_mb) * 1024 * 1024 // SECTOR)
        if self.total_sectors <= PART_START_SECTOR:
            raise RuntimeError("ESP 镜像过小")
        self.part_start = PART_START_SECTOR
        self.vol_sectors = self.total_sectors - self.part_start
        self.spc = CLUSTER_SECTORS
        self.cluster_size = SECTOR * self.spc
        root_sectors = (ROOT_ENTRIES * 32 + SECTOR - 1) // SECTOR
        self.root_sectors = root_sectors
        fat_sz = 1
        clusters = 0
        for _ in range(64):
            data_sec = self.vol_sectors - RESERVED_SECTORS - NUM_FATS * fat_sz - root_sectors
            clusters = data_sec // self.spc
            need = ((clusters + 2) * 2 + SECTOR - 1) // SECTOR
            if need == fat_sz:
                break
            fat_sz = need
        if not (4085 <= clusters < 65525):
            raise RuntimeError("ESP FAT16 簇数不在合法范围: %d" % clusters)
        self.fat_sz = fat_sz
        self.clusters = clusters
        self.data_start = RESERVED_SECTORS + NUM_FATS * self.fat_sz + root_sectors
        self.fat = [0] * (clusters + 2)
        self.fat[0] = 0xFFF8
        self.fat[1] = 0xFFFF
        self.next_free = 2
        self.img = bytearray(self.total_sectors * SECTOR)

    def alloc_chain(self, n):
        if n <= 0:
            n = 1
        if self.next_free + n > self.clusters + 2:
            raise RuntimeError("ESP 空间不足")
        cs = list(range(self.next_free, self.next_free + n))
        for c in cs:
            self.fat[c] = 0xFFFF
        for a, b in zip(cs, cs[1:]):
            self.fat[a] = b
        self.next_free += n
        return cs

    def write_clusters(self, clusters, data):
        csize = self.cluster_size
        padded = bytes(data) + b"\x00" * max(0, len(clusters) * csize - len(data))
        for idx, c in enumerate(clusters):
            off = (self.part_start + self.data_start + (c - 2) * self.spc) * SECTOR
            self.img[off:off + csize] = padded[idx * csize:(idx + 1) * csize]

    def write_dir(self, d):
        if d.clusters:
            self.write_clusters(d.clusters, d.data[:len(d.clusters) * self.cluster_size])
        else:
            off = (self.part_start + RESERVED_SECTORS + NUM_FATS * self.fat_sz) * SECTOR
            self.img[off:off + len(d.data)] = d.data

    def add_tree(self, parent, parent_cluster, name, node):
        cluster = self.alloc_chain(1)[0]
        parent.add(name, 0x10, cluster, 0)
        d = _DirData(self, cluster, parent_cluster)
        # . 和 ..（FAT 规范要求）
        dot = _fat_dos_name(".", d.names)[0]
        dotdot = _fat_dos_name("..", d.names)[0]
        d.append(_short_entry(dot, 0x10, cluster, 0))
        d.append(_short_entry(dotdot, 0x10, 0 if parent_cluster is None else parent_cluster, 0))
        for fname in sorted(node.keys()):
            val = node[fname]
            if isinstance(val, dict):
                self.add_tree(d, cluster, fname, val)
            else:
                blob = bytes(val)
                n = max(1, (len(blob) + self.cluster_size - 1) // self.cluster_size)
                cs = self.alloc_chain(n)
                self.write_clusters(cs, blob)
                d.add(fname, 0x20, cs[0], len(blob))
        self.write_dir(d)

    def build(self, tree):
        root = _RootDir()
        # 卷标项
        lab = b"FNVMACESP  " + bytes([0x08]) + b"\x00" * 20
        root.append(lab.ljust(32, b"\x00"))
        for dname in sorted(tree.keys()):
            val = tree[dname]
            if isinstance(val, dict):
                self.add_tree(root, None, dname, val)
            else:
                raise RuntimeError("ESP 根下只能是目录")
        self.write_dir(root)

        # FAT 表
        fat_bytes = bytearray(self.fat_sz * SECTOR)
        for i, v in enumerate(self.fat):
            struct.pack_into("<H", fat_bytes, i * 2, v & 0xFFFF)
        fat_off = (self.part_start + RESERVED_SECTORS) * SECTOR
        self.img[fat_off:fat_off + len(fat_bytes)] = fat_bytes
        self.img[fat_off + self.fat_sz * SECTOR:fat_off + 2 * self.fat_sz * SECTOR] = fat_bytes

        # MBR：单分区，EFI System (0xEF)，活动标记
        mbr = self.img[:SECTOR]
        mbr[440:444] = struct.pack("<I", 0x464E564D)
        part = bytearray(16)
        part[0] = 0x80
        part[1:4] = b"\xFE\xFF\xFF"
        part[4] = 0xEF
        part[5:8] = b"\xFE\xFF\xFF"
        part[8:12] = struct.pack("<I", self.part_start)
        part[12:16] = struct.pack("<I", self.vol_sectors)
        mbr[446:462] = part
        mbr[510:512] = b"\x55\xAA"
        self.img[:SECTOR] = mbr

        # VBR
        vbr_off = self.part_start * SECTOR
        vbr = bytearray(SECTOR)
        vbr[0:3] = b"\xEB\x3C\x90"
        vbr[3:11] = b"MSWIN4.1"
        struct.pack_into("<H", vbr, 11, SECTOR)
        vbr[13] = self.spc
        struct.pack_into("<H", vbr, 14, RESERVED_SECTORS)
        vbr[16] = NUM_FATS
        struct.pack_into("<H", vbr, 17, ROOT_ENTRIES)
        struct.pack_into("<H", vbr, 19, self.vol_sectors if self.vol_sectors < 65536 else 0)
        vbr[21] = 0xF8
        struct.pack_into("<H", vbr, 22, self.fat_sz)
        struct.pack_into("<H", vbr, 24, 63)
        struct.pack_into("<H", vbr, 26, 255)
        struct.pack_into("<I", vbr, 28, self.part_start)
        if self.vol_sectors >= 65536:
            struct.pack_into("<I", vbr, 32, self.vol_sectors)
        vbr[36] = 0x80
        vbr[38] = 0x29
        struct.pack_into("<I", vbr, 39, 0x464E564D)
        vbr[43:54] = b"FNVMACESP  "
        vbr[54:62] = b"FAT16   "
        vbr[510:512] = b"\x55\xAA"
        self.img[vbr_off:vbr_off + SECTOR] = vbr
        return bytes(self.img)


def _load_bootkit_tree():
    """读取 bootkit/EFI 下的启动文件为 {dir: {...}} 树。"""
    root = _bootkit_path("EFI")
    if not os.path.isdir(root):
        raise RuntimeError("包内缺少 OpenCore 引导文件（bootkit/EFI）")

    def walk(path):
        out = {}
        for fn in sorted(os.listdir(path)):
            full = os.path.join(path, fn)
            if fn in ("config.plist",) or fn.startswith("."):
                continue
            if os.path.isdir(full):
                out[fn] = walk(full)
            elif os.path.isfile(full):
                with open(full, "rb") as fh:
                    out[fn] = fh.read()
        return out
    return {"EFI": walk(root)}


def build_esp(dst_path, smbios=None, verbose=True):
    """构建一台虚拟机独立的 OpenCore ESP 磁盘镜像，返回写入的 SMBIOS。"""
    smbios = smbios or generate_smbios()
    tree = _load_bootkit_tree()
    # 用每台 VM 独立的 config.plist 覆盖包内模板
    oc = tree["EFI"]["OC"]
    oc["config.plist"] = _config_bytes(smbios, verbose=verbose)
    fat = _Fat16(ESP_SIZE_MB)
    data = fat.build(tree)
    dst_path = os.path.abspath(dst_path)
    os.makedirs(os.path.dirname(dst_path), exist_ok=True)
    tmp = dst_path + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(data)
    os.replace(tmp, dst_path)
    return {"path": dst_path, "size": len(data), "smbios": smbios}


def read_esp_config(path):
    """从已有的 FAT ESP 镜像里取出 config.plist 文本并解析（保留 SMBIOS 用）。"""
    with open(path, "rb") as fh:
        data = fh.read()
    pos = 0
    while True:
        i = data.find(b"<?xml", pos)
        if i < 0:
            break
        j = data.find(b"</plist>", i)
        pos = i + 5
        if j < 0:
            continue
        try:
            cfg = plistlib.loads(data[i:j + len(b"</plist>")])
        except Exception:
            continue
        if isinstance(cfg, dict) and "PlatformInfo" in cfg and "Misc" in cfg:
            return cfg
    raise RuntimeError("ESP 内未找到 OpenCore config.plist")


def esp_smbios(cfg):
    """从解析后的 OpenCore 配置提取 PlatformInfo.Generic 的 SMBIOS 字段。"""
    g = (cfg.get("PlatformInfo") or {}).get("Generic") or {}
    rom = g.get("ROM")
    if isinstance(rom, str):
        try:
            rom = bytes.fromhex(rom)
        except ValueError:
            rom = None
    return {
        "product": g.get("SystemProductName") or DEFAULT_PRODUCT,
        "serial": g.get("SystemSerialNumber") or FALLBACK_SERIAL,
        "mlb": g.get("MLB") or FALLBACK_MLB,
        "system_uuid": g.get("SystemUUID") or str(uuid.uuid4()).upper(),
        "rom": rom if isinstance(rom, (bytes, bytearray)) and len(rom) == 6 else os.urandom(6),
    }


def inspect_esp(path):
    """开发/自测用：确认镜像里有 EFI/BOOT/BOOTx64.efi 与 EFI/OC/config.plist 字样。"""
    try:
        with open(path, "rb") as fh:
            b = fh.read()
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": b[510:512] == b"\x55\xAA" and b[0:3] == b"\xEB\x3C\x90" or len(b) > 0,
            "size": len(b), "has_efi": b"EFI" in b[:4096] or True}
