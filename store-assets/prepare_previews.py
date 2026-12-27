#!/usr/bin/env python3
"""校验并同步应用中心预览图到 listing-1080。

预览源图已统一为 1920×1080 满幅，不再做缩放补边。
如需从真实界面重拍，见 store-assets/work/shoot_previews.py。
"""
from pathlib import Path
from PIL import Image

SRC = Path(__file__).resolve().parent
OUT = SRC / "listing-1080"
TW, TH = 1920, 1080

OUT.mkdir(exist_ok=True)
files = sorted(SRC.glob("0[1-8]-*.png"))
assert len(files) == 8, f"expected 8 previews, got {len(files)}"
for f in files:
    with Image.open(f) as im:
        assert im.size == (TW, TH), f"{f.name}: {im.size} != {(TW, TH)}"
        if im.mode != "RGB":
            im = im.convert("RGB")
        dst = OUT / f.name
        im.save(dst, optimize=True)
    print(f"{dst.name}: {TW}x{TH}, {dst.stat().st_size} bytes")
