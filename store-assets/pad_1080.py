from PIL import Image
import glob, os

SRC = "/home/user/Doubao/chats/38461038766608642/fnvm/store-assets"
OUT = os.path.join(SRC, "listing-1080")
os.makedirs(OUT, exist_ok=True)
BG = (5, 7, 13)
TW, TH = 1920, 1080

for f in sorted(glob.glob(os.path.join(SRC, "0[1-7]-*.png"))):
    im = Image.open(f).convert("RGB")
    w, h = im.size
    # 等比缩放到高度铺满 1080，宽度不足则左右补边
    scale = TH / h
    nw, nh = round(w * scale), TH
    if nw > TW:
        scale = TW / w
        nw, nh = TW, round(h * scale)
    im2 = im.resize((nw, nh), Image.LANCZOS)
    canvas = Image.new("RGB", (TW, TH), BG)
    x = (TW - nw) // 2
    y = (TH - nh) // 2
    canvas.paste(im2, (x, y))
    out = os.path.join(OUT, os.path.basename(f))
    canvas.save(out)
    print(out, canvas.size)
