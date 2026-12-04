#!/usr/bin/env python3
"""Digital footprint of the "Crimson Circuit Veil" poster, and a verifier for renders of the site.

  python3 tools/fingerprint.py build  <poster.png> <out.json> [annotated.png]
  python3 tools/fingerprint.py verify <fingerprint.json> <render.png> [report.json]

build   records identity (sha256, size), perceptual hashes, colour palette, brightness layout (grid),
        hot-glow statistics and per-element region statistics measured on the poster.
verify  measures the same things on a render of the site (any size, resized to the poster's aspect)
        and scores how closely it matches. Exit code 0 = every check passed.

Needs numpy, scipy and Pillow.
"""
import hashlib, json, os, sys
import numpy as np
from PIL import Image, ImageDraw
from scipy.fftpack import dct

# Element map of the poster, in poster pixels (1672x941). x0, y0, x1, y1.
# These boxes are annotations of where each element sits; the numbers inside them are measured, not guessed.
POSTER_SIZE = (1672, 941)
REGIONS = {
    "letters_row1_VEIL_OF_DUST":  (305, 50, 1385, 215),
    "letters_row2_TRAIL_OF_ASH":  (285, 235, 1405, 385),
    "letters_row3_HEART_OF_ICE":  (275, 405, 1420, 560),
    "ghost_head":                 (755, 225, 935, 360),
    "droid":                      (745, 350, 965, 755),
    "pit_glow":                   (770, 650, 940, 785),
    "wires_left":                 (0, 560, 600, 850),
    "wires_right":                (1000, 445, 1672, 745),
    "platform":                   (420, 775, 1210, 865),
    "rocks_left":                 (0, 835, 700, 941),
    "rocks_right":                (1240, 750, 1672, 941),
    "dark_sky_left":              (0, 0, 280, 400),
    "dark_sky_right":             (1430, 0, 1672, 400),
}
GRID = (32, 18)          # luma structure grid (w, h)
CGRID = (16, 9)          # colour grid
HOT = dict(r=200, g=110, b=130)   # hot ember bright orange not white R>200 G>110 B<130 (emissive wires pit eyes)


def luma(a):             # takes a float array 0..255 (..., 3) and returns 0..1
    return (0.2126 * a[..., 0] + 0.7152 * a[..., 1] + 0.0722 * a[..., 2]) / 255.0


def load(path, size=None):
    im = Image.open(path).convert("RGB")
    if size:
        im = im.resize(size, Image.LANCZOS)
    return im


def hashes(im):
    g = np.asarray(im.convert("L").resize((32, 32), Image.LANCZOS), dtype=np.float64)
    d = dct(dct(g, axis=0, norm="ortho"), axis=1, norm="ortho")[:8, :8]
    p = (d > np.median(d[1:].ravel())).flatten()
    a8 = np.asarray(im.convert("L").resize((8, 8), Image.LANCZOS), dtype=np.float64)
    ah = (a8 > a8.mean()).flatten()
    d9 = np.asarray(im.convert("L").resize((9, 8), Image.LANCZOS), dtype=np.float64)
    dh = (d9[:, 1:] > d9[:, :-1]).flatten()
    hx = lambda bits: "%016x" % int("".join("1" if b else "0" for b in bits), 2)
    return {"aHash": hx(ah), "dHash": hx(dh), "pHash": hx(p)}


def kmeans(px, k=8, iters=14, seed=3):
    rng = np.random.default_rng(seed)
    c = px[rng.choice(len(px), k, replace=False)].astype(np.float64)
    for _ in range(iters):
        d = ((px[:, None, :] - c[None]) ** 2).sum(-1)
        lab = d.argmin(1)
        for i in range(k):
            m = lab == i
            if m.any():
                c[i] = px[m].mean(0)
    share = np.bincount(lab, minlength=k) / len(lab)
    order = np.argsort(-share)
    return c[order], share[order]


def box_stats(arr, box, scale):
    x0, y0, x1, y1 = [int(round(v * scale)) for v in box]
    x1, y1 = max(x1, x0 + 1), max(y1, y0 + 1)
    r = arr[y0:y1, x0:x1]
    L = luma(r)
    gy, gx = np.gradient(L)
    hot = (r[..., 0] > HOT["r"]) & (r[..., 1] > HOT["g"]) & (r[..., 2] < HOT["b"])
    s = r.reshape(-1, 3).mean(0)
    return {
        "meanRGB": [round(float(v), 1) for v in s],
        "luma": round(float(L.mean()), 4),
        "lumaStd": round(float(L.std()), 4),
        "redShare": round(float(s[0] / max(s.sum(), 1e-6)), 4),
        "hot": round(float(hot.mean()), 4),
        "edge": round(float(np.hypot(gx, gy).mean()), 4),
    }


def measure(im):
    """Everything we compare, measured on an image resized to the poster's size."""
    im = im.resize(POSTER_SIZE, Image.LANCZOS) if im.size != POSTER_SIZE else im
    a = np.asarray(im, dtype=np.float64)
    L = luma(a)
    px = np.asarray(im.resize((120, 68), Image.LANCZOS), dtype=np.float64).reshape(-1, 3)
    pal, share = kmeans(px)
    g = np.asarray(im.convert("L").resize(GRID, Image.BOX), dtype=np.float64) / 255.0
    cg = np.asarray(im.resize(CGRID, Image.BOX), dtype=np.float64) / 255.0
    hot = (a[..., 0] > HOT["r"]) & (a[..., 1] > HOT["g"]) & (a[..., 2] < HOT["b"])
    ys, xs = np.mgrid[0:L.shape[0], 0:L.shape[1]]
    w = L / max(L.sum(), 1e-9)
    mean = a.reshape(-1, 3).mean(0)
    return {
        "hashes": hashes(im),
        "meanRGB": [round(float(v), 1) for v in mean],
        "meanLuma": round(float(L.mean()), 4),
        "lumaPercentiles": {str(p): round(float(np.percentile(L, p)), 4) for p in (5, 25, 50, 75, 95, 99)},
        "lumaHistogram": [round(float(v), 5) for v in np.histogram(L, bins=32, range=(0, 1))[0] / L.size],
        "redShare": round(float(mean[0] / mean.sum()), 4),
        "blackFraction": round(float((L < 0.047).mean()), 4),
        "hotFraction": round(float(hot.mean()), 5),
        "lumaCentroid": [round(float((xs * w).sum() / L.shape[1]), 4), round(float((ys * w).sum() / L.shape[0]), 4)],
        "palette": [{"rgb": [int(v) for v in c], "share": round(float(s), 4)} for c, s in zip(pal, share)],
        "lumaGrid": [[round(float(v), 4) for v in row] for row in g],
        "colorGrid": [[[round(float(v), 4) for v in c] for c in row] for row in cg],
        "regions": {n: box_stats(a, b, 1.0) for n, b in REGIONS.items()},
    }


def build(poster, out, annotated=None):
    raw = open(poster, "rb").read()
    im = load(poster)
    fp = {
        "name": os.path.basename(poster),
        "title": "Crimson Circuit Veil: Halloween Droid Poster",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "size": list(im.size),
        "aspect": round(im.size[0] / im.size[1], 4),
        "regionBoxes": {n: list(b) for n, b in REGIONS.items()},
        "hotRule": "R>%d and G>%d and B<%d" % (HOT["r"], HOT["g"], HOT["b"]),
        "thresholds": THRESHOLDS,
        "measure": measure(im),
    }
    json.dump(fp, open(out, "w"), indent=1)
    if annotated:
        an = im.copy(); d = ImageDraw.Draw(an)
        for i, (n, b) in enumerate(REGIONS.items()):
            d.rectangle(b, outline=(0, 255, 120), width=3)
            d.text((b[0] + 6, b[1] + 4), n, fill=(0, 255, 120))
        an.save(annotated)
    print("fingerprint written:", out, "| sha256", fp["sha256"][:16], "...")


# What counts as matched These are design choices a 3D render of the site can never equal an image
# pixel for pixel so we test the same composition light and colour with explicit tolerances
THRESHOLDS = {
    "structureCorrelation_min": 0.80,       # Pearson r of the 32x18 luma grids
    "colorGridRmse_max": 0.10,               # RMSE of the 16x9 colour grids (0..1)
    "lumaHistogramEmd_max": 0.045,           # earth mover's distance of luma histograms (0..1)
    "paletteDistance_max": 38.0,             # mean nearest colour RGB distance poster palette render palette
    "meanLumaDelta_max": 0.035,
    "redShareDelta_max": 0.035,
    "blackFractionDelta_max": 0.12,
    "hotFractionRatio": [0.35, 3.0],         # render hot ember share vs the poster
    "centroidDelta_max": 0.07,
    "regionLumaDelta_max": 0.10,             # per element box
    "regionRedShareDelta_max": 0.10,
    "regionRedShareMinLuma": 0.06,           # boxes darker than this in the poster are judged on brightness only hue of near black is not visible
    "regionsPassingShare_min": 0.75,         # at least this share of boxes must pass luma + red share
    "dHashHamming_info": 20,                 # reported only
}


def hamming(a, b):
    return bin(int(a, 16) ^ int(b, 16)).count("1")


def emd_1d(p, q):
    return float(np.abs(np.cumsum(p) - np.cumsum(q)).sum() / len(p))


def verify(fpath, render, report=None):
    fp = json.load(open(fpath)); T = fp["thresholds"]; P = fp["measure"]
    im = load(render)
    R = measure(im)
    out, checks = {}, []

    def check(name, value, ok, note=""):
        checks.append({"name": name, "value": value, "pass": bool(ok), "note": note})

    gp, gr = np.array(P["lumaGrid"]).ravel(), np.array(R["lumaGrid"]).ravel()
    r = float(np.corrcoef(gp, gr)[0, 1])
    check("structure: luma grid correlation", round(r, 3), r >= T["structureCorrelation_min"], ">= %.2f" % T["structureCorrelation_min"])
    cp, cr = np.array(P["colorGrid"]), np.array(R["colorGrid"])
    rm = float(np.sqrt(((cp - cr) ** 2).mean()))
    check("colour grid RMSE", round(rm, 3), rm <= T["colorGridRmse_max"], "<= %.2f" % T["colorGridRmse_max"])
    # luma histograms (32 bins), stored in the fingerprint
    ef = emd_1d(np.array(P["lumaHistogram"]), np.array(R["lumaHistogram"]))
    check("luma histogram EMD", round(ef, 4), ef <= T["lumaHistogramEmd_max"], "<= %.3f" % T["lumaHistogramEmd_max"])
    # palette
    pp = np.array([c["rgb"] for c in P["palette"]], dtype=float); rp = np.array([c["rgb"] for c in R["palette"]], dtype=float)
    wts = np.array([c["share"] for c in P["palette"]])
    pd = float((np.sqrt(((pp[:, None] - rp[None]) ** 2).sum(-1)).min(1) * wts).sum() / wts.sum())
    check("palette distance (share-weighted)", round(pd, 1), pd <= T["paletteDistance_max"], "<= %.0f" % T["paletteDistance_max"])
    check("mean luma", [P["meanLuma"], R["meanLuma"]], abs(P["meanLuma"] - R["meanLuma"]) <= T["meanLumaDelta_max"], "delta <= %.3f" % T["meanLumaDelta_max"])
    check("red share", [P["redShare"], R["redShare"]], abs(P["redShare"] - R["redShare"]) <= T["redShareDelta_max"], "delta <= %.3f" % T["redShareDelta_max"])
    check("black fraction", [P["blackFraction"], R["blackFraction"]], abs(P["blackFraction"] - R["blackFraction"]) <= T["blackFractionDelta_max"], "delta <= %.2f" % T["blackFractionDelta_max"])
    ratio = R["hotFraction"] / max(P["hotFraction"], 1e-9)
    check("hot ember share (ratio render/poster)", [P["hotFraction"], R["hotFraction"], round(ratio, 2)], T["hotFractionRatio"][0] <= ratio <= T["hotFractionRatio"][1], str(T["hotFractionRatio"]))
    cd = float(np.hypot(P["lumaCentroid"][0] - R["lumaCentroid"][0], P["lumaCentroid"][1] - R["lumaCentroid"][1]))
    check("brightness centroid distance", [P["lumaCentroid"], R["lumaCentroid"]], cd <= T["centroidDelta_max"], "<= %.2f" % T["centroidDelta_max"])
    # regions
    rp_ok, region_rows = 0, []
    for n, ps in P["regions"].items():
        rs = R["regions"][n]
        dl, dr = abs(ps["luma"] - rs["luma"]), abs(ps["redShare"] - rs["redShare"])
        ok = dl <= T["regionLumaDelta_max"] and (ps["luma"] < T.get("regionRedShareMinLuma", 0) or dr <= T["regionRedShareDelta_max"])
        rp_ok += ok
        region_rows.append({"region": n, "luma": [ps["luma"], rs["luma"]], "redShare": [ps["redShare"], rs["redShare"]], "hot": [ps["hot"], rs["hot"]], "edge": [ps["edge"], rs["edge"]], "pass": bool(ok)})
    share = rp_ok / len(P["regions"])
    check("element boxes passing (luma + red share)", "%d/%d" % (rp_ok, len(P["regions"])), share >= T["regionsPassingShare_min"], ">= %.0f%%" % (100 * T["regionsPassingShare_min"]))
    hh = {k: hamming(P["hashes"][k], R["hashes"][k]) for k in P["hashes"]}
    out = {"checks": checks, "regions": region_rows, "hashHamming": hh, "passed": all(c["pass"] for c in checks),
           "score": round(100 * sum(c["pass"] for c in checks) / len(checks), 1), "render": R}
    print("\nFINGERPRINT VERIFY  poster %s  vs  %s" % (fp["name"], os.path.basename(render)))
    for c in checks:
        print("  [%s] %-44s %s   (%s)" % ("PASS" if c["pass"] else "FAIL", c["name"], c["value"], c["note"]))
    print("  hash distance (info): " + ", ".join("%s %d/64" % kv for kv in hh.items()))
    print("  per-element boxes (luma poster->render | red share | hot):")
    for r_ in region_rows:
        print("    [%s] %-28s luma %.3f->%.3f | red %.3f->%.3f | hot %.3f->%.3f" % ("ok" if r_["pass"] else "XX", r_["region"], r_["luma"][0], r_["luma"][1], r_["redShare"][0], r_["redShare"][1], r_["hot"][0], r_["hot"][1]))
    print("  SCORE %.1f%%  ->  %s" % (out["score"], "MATCHED" if out["passed"] else "NOT YET"))
    if report:
        json.dump(out, open(report, "w"), indent=1)
    return 0 if out["passed"] else 1


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "build":
        build(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else None)
    elif len(sys.argv) >= 4 and sys.argv[1] == "verify":
        sys.exit(verify(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else None))
    else:
        print(__doc__); sys.exit(2)
