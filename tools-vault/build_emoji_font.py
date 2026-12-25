"""Builds the emoji font shipped with Vault Keyboard.

Google's "Noto 3D" emoji (the Android 17 emoji, OFL 1.1) come as an sbix font with outlines, which only
Android 17 QPR1 and later draws in colour. This script puts the same images in the CBDT/CBLC tables of the
classic NotoColorEmoji font, which every supported Android version draws, and reduces the PNG palettes.

usage: python build_emoji_font.py Noto-3D-128.ttf out.ttf
needs: pip install fonttools pillow imagequant
"""
import io
import struct
import sys
from concurrent.futures import ThreadPoolExecutor

import imagequant
from fontTools.ttLib import TTFont, newTable
from fontTools.ttLib.tables import C_B_D_T_, C_B_L_C_, E_B_D_T_, E_B_L_C_
from fontTools.ttLib.tables.BitmapGlyphMetrics import SmallGlyphMetrics
from fontTools.ttLib.tables.sbixGlyph import Glyph  # noqa: F401
from PIL import Image

SRC, DST = sys.argv[1], sys.argv[2]
PPEM = 109

font = TTFont(SRC)
order = font.getGlyphOrder()
upm = font["head"].unitsPerEm
strike = font["sbix"].strikes[PPEM]


def png_of(name, depth=0):
    g = strike.glyphs[name]
    if g.graphicType is None or not g.imageData:
        return None
    if g.graphicType == "dupe":
        return png_of(g.referenceGlyphName, depth + 1) if depth < 4 else None
    assert g.graphicType == "png ", g.graphicType
    return (g.imageData,)


def shrink(raw):
    im = Image.open(io.BytesIO(raw)).convert("RGBA")
    out = io.BytesIO()
    imagequant.quantize_pil_image(im, dithering_level=0.6, max_colors=256, min_quality=0, max_quality=92).save(
        out, "PNG", optimize=True)
    data = out.getvalue()
    return (data if len(data) < len(raw) else raw), im.size


sources = {n: png_of(n) for n in order}
unique = {s[0]: None for s in sources.values() if s}
with ThreadPoolExecutor() as pool:
    for raw, res in zip(list(unique), pool.map(shrink, list(unique))):
        unique[raw] = res

images = {}
max_w = max_h = 0
for name, s in sources.items():
    if not s:
        continue
    data, (w, h) = unique[s[0]]
    m = SmallGlyphMetrics()
    adv = round(font["hmtx"][name][0] * PPEM / upm)
    m.height, m.width = h, w
    # every image is 128 x 128 in a 136 px wide cell: same place on the line as in NotoColorEmoji
    m.BearingX, m.BearingY = (adv - w) // 2, 101
    m.Advance = min(255, max(adv, 1))
    g = C_B_D_T_.cbdt_bitmap_format_17(b"", font)
    del g.data
    g.metrics, g.imageData = m, data
    images[name] = g
    max_w, max_h = max(max_w, w), max(max_h, h)

cbdt = newTable("CBDT")
cbdt.version = 3.0
cbdt.strikeData = [images]
font["CBDT"] = cbdt

st = E_B_L_C_.Strike()
bst = st.bitmapSizeTable = E_B_L_C_.BitmapSizeTable()
bst.colorRef, bst.flags, bst.bitDepth = 0, 1, 32
bst.ppemX = bst.ppemY = PPEM
hhea = font["hhea"]
for which in ("hori", "vert"):
    line = E_B_L_C_.SbitLineMetrics()
    line.ascender = round(hhea.ascent * PPEM / upm)
    line.descender = round(hhea.descent * PPEM / upm)
    line.widthMax = max_w
    line.caretSlopeNumerator = line.caretSlopeDenominator = line.caretOffset = 0
    line.minOriginSB = line.minAdvanceSB = line.maxBeforeBL = line.minAfterBL = line.pad1 = line.pad2 = 0
    setattr(bst, which, line)

# runs of consecutive glyphs, so that glyphs without an image do not get an entry
runs, run = [], []
for name in order:
    if name in images:
        run.append(name)
    elif run:
        runs.append(run)
        run = []
if run:
    runs.append(run)
st.indexSubTables = []
for names in runs:
    sub = E_B_L_C_.eblc_index_sub_table_1(b"", font)
    del sub.data
    sub.indexFormat, sub.imageFormat, sub.names = 1, 17, names
    sub.firstGlyphIndex, sub.lastGlyphIndex = font.getGlyphID(names[0]), font.getGlyphID(names[-1])
    st.indexSubTables.append(sub)
ids = [font.getGlyphID(n) for n in images]
bst.startGlyphIndex, bst.endGlyphIndex, bst.numberOfIndexSubTables = min(ids), max(ids), len(runs)

cblc = newTable("CBLC")
cblc.version = 3.0
cblc.strikes = [st]
font["CBLC"] = cblc

for tag in ("sbix", "glyf", "loca", "vhea", "vmtx", "DSIG"):
    if tag in font:
        del font[tag]
font["head"].glyphDataFormat = 0
for rec in font["name"].names:
    if rec.nameID in (1, 4, 16):
        rec.string = "Vault Noto 3D Emoji"
    elif rec.nameID == 6:
        rec.string = "VaultNoto3DEmoji"
font["name"].setName("Images of Noto 3D Emoji by Google, repackaged as CBDT for Vault Keyboard. SIL OFL 1.1.", 10, 3, 1, 0x409)
font.save(DST)
print(len(images), "glyphs,", len(unique), "images, max", max_w, "x", max_h)
