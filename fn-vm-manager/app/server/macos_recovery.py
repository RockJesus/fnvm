#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""macOS 官方 Recovery 下载与转换（纯标准库）。

接口协议与 OpenCorePkg 的 Utilities/macrecovery/macrecovery.py 兼容：
向 Apple Recovery 服务申请当前机型的 BaseSystem.dmg + .chunklist，使用
chunklist 校验分块哈希和苹果签名，再用 qemu-img 转成可挂载的 raw 磁盘。

OpenCorePkg 版权：Copyright (c) 2016-2026, Acidanthera et al. (BSD-3-Clause)
本文件只实现服务器端所需的下载、校验与转换流程。
"""
import hashlib
import json
import os
import random
import re
import shutil
import string
import struct
import subprocess
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

RECENT_MAC = "Mac-27AD2F918AE68F61"  # MacPro7,1，macOS 26 Tahoe 仍受支持
MLB_ZERO = "00000000000000000"
TYPE_SID, TYPE_K, TYPE_FG = 16, 64, 64
INFO_KEYS = ("AP", "AU", "AH", "AT", "CU", "CH", "CT")

Apple_EFI_ROM_public_key_1 = 0xC3E748CAD9CD384329E10E25A91E43E1A762FF529ADE578C935BDDF9B13F2179D4855E6FC89E9E29CA12517D17DFA1EDCE0BEBF0EA7B461FFE61D94E2BDF72C196F89ACD3536B644064014DAE25A15DB6BB0852ECBD120916318D1CCDEA3C84C92ED743FC176D0BACA920D3FCF3158AFF731F88CE0623182A8ED67E650515F75745909F07D415F55FC15A35654D118C55A462D37A3ACDA08612F3F3F6571761EFCCBCC299AEE99B3A4FD6212CCFFF5EF37A2C334E871191F7E1C31960E010A54E86FA3F62E6D6905E1CD57732410A3EB0C6B4DEFDABE9F59BF1618758C751CD56CEF851D1C0EAA1C558E37AC108DA9089863D20E2E7E4BF475EC66FE6B3EFDCF

ChunkListHeader = struct.Struct("<4sIBBBxQQQ")
Chunk = struct.Struct("<I32s")
assert ChunkListHeader.size == 0x24 and Chunk.size == 0x24


class RecoveryError(RuntimeError):
    pass


def _id(n):
    return "".join(random.choice(string.hexdigits[:16].upper()) for _ in range(n))


def _http(url, headers, post=None, timeout=45):
    data = None
    if post is not None:
        data = "\n".join(k + "=" + post[k] for k in post).encode()
    req = urllib.request.Request(url=url, headers=headers, data=data)
    return urllib.request.urlopen(req, timeout=timeout)


def get_session(timeout=45):
    headers = {
        "Host": "osrecovery.apple.com",
        "Connection": "close",
        "User-Agent": "InternetRecovery/1.0",
    }
    with _http("http://osrecovery.apple.com/", headers, timeout=timeout) as resp:
        cookies = resp.headers.get_all("Set-Cookie") or []
    for raw in cookies:
        for part in raw.split(";"):
            part = part.strip()
            if part.startswith("session="):
                return part
    raise RecoveryError("苹果恢复服务未返回 session")


def get_image_info(session, board_id=RECENT_MAC, os_type="latest", timeout=45):
    headers = {
        "Host": "osrecovery.apple.com",
        "Connection": "close",
        "User-Agent": "InternetRecovery/1.0",
        "Cookie": session,
        "Content-Type": "text/plain",
    }
    post = {
        "cid": _id(TYPE_SID),
        "sn": MLB_ZERO,
        "bid": board_id,
        "k": _id(TYPE_K),
        "fg": _id(TYPE_FG),
        "os": os_type,
    }
    with _http("http://osrecovery.apple.com/InstallationPayload/RecoveryImage",
               headers, post=post, timeout=timeout) as resp:
        output = resp.read().decode("utf-8", "replace")
    info = {}
    for line in output.split("\n"):
        if ": " not in line:
            continue
        k, v = line.split(": ", 1)
        info[k.strip()] = v.strip()
    for k in INFO_KEYS:
        if k not in info:
            raise RecoveryError("苹果恢复服务缺少字段 %s" % k)
    return info


def _asset_headers(url, token):
    host = urlparse(url).hostname or "osrecovery.apple.com"
    return {
        "Host": host,
        "Connection": "close",
        "User-Agent": "InternetRecovery/1.0",
        "Cookie": "AssetToken=" + token,
    }


def _download_asset(url, token, path, progress=None, label="", refresher=None,
                    max_refreshes=4, max_attempts=6000):
    """断点续传下载 Apple 资源。

    苹果 CDN 在部分网络/节点上会提前关闭单次连接，甚至对 Range 请求返回
    206 但空响应体；只要偏移已推进就继续续传，连续多次无进展才报错。
    """
    path = os.path.abspath(path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    refreshes = 0
    attempts = 0
    stalls = 0
    while True:
        attempts += 1
        if attempts > max_attempts:
            raise RecoveryError("%s下载重试次数过多（%d 次）" % (label, attempts))
        offset = os.path.getsize(path) if os.path.exists(path) else 0
        headers = _asset_headers(url, token)
        if offset > 0:
            headers["Range"] = "bytes=%d-" % offset
        try:
            resp = _http(url, headers, timeout=90)
        except urllib.error.HTTPError as exc:
            if exc.code == 416 and offset > 0:
                # 已有文件已达到服务端资源末尾（重复调用/断点刚好下完），交由后续校验确认。
                return path
            if exc.code in (401, 403, 410) and refresher and refreshes < max_refreshes:
                refreshes += 1
                url, token = refresher()
                continue
            raise RecoveryError("下载%s失败（HTTP %s）" % (label, exc.code))
        except Exception as exc:
            stalls += 1
            if stalls > 60:
                raise RecoveryError("连接苹果下载服务器失败: %s" % exc)
            time.sleep(min(3, 0.4 + 0.15 * stalls))
            continue
        progressed = False
        with resp:
            status = getattr(resp, "status", 200)
            length = resp.headers.get("Content-Length")
            crange = resp.headers.get("Content-Range") or ""
            m = re.search(r"/(\d+)$", crange)
            total = 0
            if length and length.isdigit():
                total = int(length) + (offset if status == 206 else 0)
            if m:
                total = int(m.group(1))
            if offset > 0 and status == 200:
                # 有些节点忽略 Range 仍返回完整 200；跳过已有前缀后追加。
                mode, done, skip = "ab", offset, offset
            elif status == 206:
                mode, done, skip = "ab", offset, 0
            else:
                mode, done, skip = "wb", 0, 0
            if progress:
                progress(done, total, label)
            last_emit = time.time()
            try:
                with open(path, mode) as fh:
                    while True:
                        chunk = resp.read(1 << 20)
                        if not chunk:
                            break
                        if skip:
                            if len(chunk) <= skip:
                                skip -= len(chunk)
                                continue
                            chunk = chunk[skip:]
                            skip = 0
                        fh.write(chunk)
                        done += len(chunk)
                        progressed = True
                        if progress and (time.time() - last_emit >= 0.5):
                            last_emit = time.time()
                            progress(done, total, label)
            except Exception as exc:
                stalls += 1
                if stalls > 60:
                    raise RecoveryError("下载%s中断: %s" % (label, exc))
                time.sleep(min(3, 0.4 + 0.15 * stalls))
                continue
        if progress:
            progress(done, total, label)
        if total and done < total:
            if progressed:
                stalls = 0
            else:
                stalls += 1
            if stalls > 60:
                raise RecoveryError("%s下载不完整（%d/%d）" % (label, done, total))
            if stalls >= 5 or attempts % 20 == 0:
                print("[recovery] %s 已下载 %d/%d，继续续传（第 %d 次，HTTP %s）" % (
                    label, done, total, attempts, status), flush=True)
            time.sleep(0.15 if progressed else min(2.0, 0.3 + 0.15 * stalls))
            continue
        return path

def verify_chunklist(cnkpath):
    """校验 chunklist 的苹果 RSA 签名，并逐块 yield (size, sha256)。"""
    with open(cnkpath, "rb") as f:
        hash_ctx = hashlib.sha256()
        data = f.read(ChunkListHeader.size)
        if len(data) != ChunkListHeader.size:
            raise RecoveryError("chunklist 文件过短")
        hash_ctx.update(data)
        (magic, header_size, file_version, chunk_method, signature_method,
         chunk_count, chunk_offset, signature_offset) = ChunkListHeader.unpack(data)
        if magic != b"CNKL" or header_size != ChunkListHeader.size or file_version != 1:
            raise RecoveryError("chunklist 头格式不正确")
        if chunk_method != 1 or signature_method not in (1, 2) or chunk_count <= 0:
            raise RecoveryError("chunklist 参数不支持")
        if chunk_offset != 0x24 or signature_offset != chunk_offset + Chunk.size * chunk_count:
            raise RecoveryError("chunklist 偏移不正确")
        for _ in range(chunk_count):
            data = f.read(Chunk.size)
            if len(data) != Chunk.size:
                raise RecoveryError("chunklist 分块表被截断")
            hash_ctx.update(data)
            chunk_size, chunk_sha256 = Chunk.unpack(data)
            yield chunk_size, chunk_sha256
        digest = hash_ctx.digest()
        if signature_method == 2:
            raise RecoveryError("chunklist 缺少数字签名")
        data = f.read(256)
        if len(data) != 256:
            raise RecoveryError("chunklist 签名长度不正确")
        signature = int.from_bytes(data, "little")
        plaintext = int(
            '0x1' + 'f' * 404 +
            '003031300d060960864801650304020105000420' + '0' * 64, 16
        ) | int.from_bytes(digest, "big")
        if pow(signature, 0x10001, Apple_EFI_ROM_public_key_1) != plaintext:
            raise RecoveryError("chunklist 苹果签名校验失败")
        if f.read(1) != b"":
            raise RecoveryError("chunklist 尾部有多余数据")


def verify_image(dmgpath, cnkpath, progress=None):
    total = sum(sz for sz, _ in verify_chunklist(cnkpath))
    done = 0
    with open(dmgpath, "rb") as dmgf:
        for idx, (cnksize, cnkhash) in enumerate(verify_chunklist(cnkpath), 1):
            cnk = dmgf.read(cnksize)
            if len(cnk) != cnksize:
                raise RecoveryError("镜像第 %d 块不完整: 期望 %d, 实际 %d" % (idx, cnksize, len(cnk)))
            if hashlib.sha256(cnk).digest() != cnkhash:
                raise RecoveryError("镜像第 %d 块哈希不匹配" % idx)
            done += cnksize
            if progress:
                progress(done, total, "校验恢复镜像")
        if dmgf.read(1) != b"":
            raise RecoveryError("镜像比 chunklist 记录更大，文件可能损坏")
    return total


def _emit(progress, stage, done=0, total=0, text=""):
    if progress:
        try:
            progress(stage, done, total, text)
        except Exception:
            pass


def _convert_to_raw(dmg, out_img, progress=None, qemu_img="qemu-img"):
    os.makedirs(os.path.dirname(os.path.abspath(out_img)), exist_ok=True)
    tmp = out_img + ".part"
    if os.path.exists(tmp):
        try:
            os.unlink(tmp)
        except OSError:
            pass
    _emit(progress, "convert", 0, 0, "正在把 BaseSystem.dmg 转成可启动磁盘（约 1 GB）…")
    errors = []
    cmds = []
    if qemu_img and (os.path.isabs(qemu_img) and os.path.exists(qemu_img) or shutil.which(qemu_img)):
        cmds.append([qemu_img, "convert", "-f", "dmg", "-O", "raw", dmg, tmp])
        cmds.append([qemu_img, "convert", "-O", "raw", dmg, tmp])
    dmg2img = shutil.which("dmg2img")
    if dmg2img:
        cmds.append([dmg2img, "-i", dmg, "-o", tmp])
    if not cmds:
        raise RecoveryError("缺少 qemu-img / dmg2img，无法转换 BaseSystem.dmg")
    for cmd in cmds:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
            cp = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=1800)
        except Exception as exc:
            errors.append("%s: %s" % (" ".join(cmd), exc))
            continue
        if cp.returncode == 0 and os.path.isfile(tmp) and os.path.getsize(tmp) > 32 * 1024 * 1024:
            os.replace(tmp, out_img)
            return out_img
        detail = ((cp.stderr or b"") + b"\n" + (cp.stdout or b"")).decode("utf-8", "replace").strip()
        errors.append("%s (rc=%s): %s" % (" ".join(cmd), cp.returncode, detail[-500:]))
    if os.path.exists(tmp):
        try:
            os.unlink(tmp)
        except OSError:
            pass
    raise RecoveryError("BaseSystem.dmg 转换失败；可安装 qemu-utils/dmg2img 后重试。详情: " + " | ".join(errors[-2:]))


def prepare_recovery_image(cache_dir, os_type="latest", board_id=RECENT_MAC,
                           progress=None, qemu_img="qemu-img"):
    """下载并校验苹果官方 Recovery，返回 {"img": 路径, "product": 产品号, ...}。

    cache_dir 下保留 BaseSystem-<product>-<os_type>.img 与 meta.json 作为只读缓存，
    重复创建虚拟机时直接复用；失败时保留 .dmg/.chu 以便下次继续，无需重新下载。
    """
    os.makedirs(cache_dir, exist_ok=True)
    _emit(progress, "query", 0, 0, "正在向苹果恢复服务申请 macOS 恢复镜像…")
    session = get_session()
    info = get_image_info(session, board_id=board_id, os_type=os_type)
    product = info["AP"]
    safe_type = re.sub(r"[^a-zA-Z0-9_.-]", "_", os_type or "latest")
    final_img = os.path.join(cache_dir, "BaseSystem-%s-%s.img" % (product, safe_type))
    meta_path = final_img + ".json"
    meta = {}
    if os.path.isfile(meta_path):
        try:
            with open(meta_path, "r", encoding="utf-8") as fh:
                meta = json.load(fh)
        except Exception:
            meta = {}
    # 注意：苹果每次查询返回的 AH/CH 都会变化（分块表签名不同），不能作为跨会话缓存键；
    # 以稳定的产品号 + 类型 + 已校验产物大小为准。
    if (os.path.isfile(final_img) and os.path.getsize(final_img) > 32 * 1024 * 1024
            and meta.get("product") == product and meta.get("os_type") == os_type
            and int(meta.get("size") or 0) == os.path.getsize(final_img)):
        _emit(progress, "cached", os.path.getsize(final_img), os.path.getsize(final_img),
              "已存在校验过的恢复镜像，直接复用")
        return {"img": final_img, "product": product, "cached": True, "meta": meta}

    state = {"info": info, "session": session, "refreshes": 0}

    def refresh():
        state["refreshes"] += 1
        if state["refreshes"] > 4:
            raise RecoveryError("苹果下载令牌多次失效")
        state["session"] = get_session()
        state["info"] = get_image_info(state["session"], board_id=board_id, os_type=os_type)
        return state["info"]["AU"], state["info"]["AT"]

    # 1) 签名 chunklist（很小，过期直接重下）
    chu = os.path.join(cache_dir, product + ".chu")
    _emit(progress, "chunklist", 0, 0, "正在获取恢复镜像签名分块表…")
    _download_asset(state["info"]["CU"], state["info"]["CT"], chu, refresher=None,
                    label="分块表")
    _emit(progress, "verify-chunklist", 0, 0, "正在校验苹果签名分块表…")
    chunks = list(verify_chunklist(chu))
    total_bytes = sum(sz for sz, _ in chunks)

    # 2) BaseSystem.dmg：支持断点续传
    dmg = os.path.join(cache_dir, product + ".dmg")
    part = dmg + ".part"
    if not (os.path.isfile(dmg) and os.path.getsize(dmg) == total_bytes):
        _emit(progress, "download", 0, total_bytes, "正在下载 macOS 恢复镜像（约 %d MB）…" % (total_bytes // (1024 * 1024)))
        def on_progress(done, total, label):
            tot = total or total_bytes
            _emit(progress, "download", min(done, tot), tot,
                  "正在下载 macOS 恢复镜像：%d / %d MB" % (done // (1024 * 1024), tot // (1024 * 1024)))
        path = _download_asset(state["info"]["AU"], state["info"]["AT"], part,
                               progress=on_progress, label="恢复镜像", refresher=refresh)
        if not (os.path.isfile(dmg) and os.path.getsize(dmg) == total_bytes):
            os.replace(path, dmg)
    # 3) 逐块哈希校验
    _emit(progress, "verify", 0, total_bytes, "正在逐块校验恢复镜像（SHA-256）…")
    def on_verify(done, total, label):
        _emit(progress, "verify", done, total, "正在校验恢复镜像：%d%%" % int(done * 100 / max(total, 1)))
    verify_image(dmg, chu, progress=on_verify)

    # 4) 转换为 raw 磁盘（OVMF/OpenCore 可直接从它启动）
    _convert_to_raw(dmg, final_img, progress=progress, qemu_img=qemu_img)
    meta = {
        "product": product,
        "os_type": os_type,
        "board_id": board_id,
        "image_hash": state["info"]["AH"],
        "chunklist_hash": state["info"]["CH"],
        "size": os.path.getsize(final_img),
        "img": final_img,
        "built_at": int(time.time()),
    }
    tmp_meta = meta_path + ".tmp"
    with open(tmp_meta, "w", encoding="utf-8") as fh:
        json.dump(meta, fh, ensure_ascii=False, indent=2)
    os.replace(tmp_meta, meta_path)
    for p in (dmg, chu, part):
        try:
            if os.path.isfile(p):
                os.unlink(p)
        except OSError:
            pass
    _emit(progress, "done", meta["size"], meta["size"], "恢复镜像已就绪")
    return {"img": final_img, "product": product, "cached": False, "meta": meta}
