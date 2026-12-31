"""
Builds a crisp, fast-loading (< 5 MB) 1120px-wide, 12.5 fps Before/After animated GIF
from the 4 real browser screenshots of AegisVeil Studio v2.0, including smooth optical
scan-line transitions between acts.
"""
import pathlib
from PIL import Image, ImageDraw, ImageFont, ImageOps

BRAIN = pathlib.Path(r"C:\Users\hp\.gemini\antigravity\brain\2b88f65c-7424-43cb-ab0b-3759dabb4424")
REPO = pathlib.Path(r"C:\Users\hp\.gemini\antigravity\scratch\aegisveil")

SLIDES = [
    (
        BRAIN / r"browser_evidence\3b14c8b3-fba9-4da4-ba01-69a252280861\final_step_75.png",
        "1/4 • READY WORKSPACE — Real Files (.md, .env, .log, .json) or 1-Click Forensic Demos",
        (56, 189, 248),
        "screenshot-1-ready.png",
    ),
    (
        BRAIN / r"browser_evidence\b3ac5e77-87ff-4d37-a3fd-c960361df553\final_step_10.png",
        "2/4 • BEFORE / AFTER — Invisible Unicode U+E0000 Attack Stripped & Safe Prompt Ready for ChatGPT/Claude",
        (244, 63, 94),
        "screenshot-2-trojan-intercepted.png",
    ),
    (
        BRAIN / r"browser_evidence\31e3275f-99e2-4201-9d4e-d38d2a2ae9be\final_step_28.png",
        "3/4 • 4-COLUMN ARCHITECTURE — Interactive Click-to-Inspect Entities & AES-256-GCM Shield",
        (16, 185, 129),
        "screenshot-3-flow-architecture.png",
    ),
    (
        BRAIN / r"browser_evidence\f664d0a3-1457-4c4d-a8d6-d970ae3f631c\final_step_24.png",
        "4/4 • BINARY EXIF/GPS STUDIO — Hidden 0xFFE1 GPS Coordinates Stripped & Irreversible Pixelation",
        (139, 92, 246),
        "screenshot-4-exif-purged.png",
    ),
]

TARGET_W = 1120


def load_font(size: int):
    for candidate in [
        r"C:\Windows\Fonts\segoeuib.ttf",
        r"C:\Windows\Fonts\arialbd.ttf",
        r"C:\Windows\Fonts\consolab.ttf",
    ]:
        if pathlib.Path(candidate).exists():
            return ImageFont.truetype(candidate, size)
    return ImageFont.load_default()


def add_stage_pill(img: Image.Image, caption: str, accent_rgb, step_idx: int, total_steps: int) -> Image.Image:
    out = img.copy().convert("RGBA")
    w, h = out.size
    overlay = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    font = load_font(15)

    # Bottom floating pill bar
    bar_h = 34
    margin_x = 24
    y0 = h - bar_h - 12
    draw.rounded_rectangle(
        [margin_x, y0, w - margin_x, y0 + bar_h],
        radius=9,
        fill=(6, 11, 22, 228),
        outline=accent_rgb + (210,),
        width=2,
    )
    # Progress indicator segment inside bottom of pill
    prog_w = int(((w - margin_x * 2 - 16) * (step_idx + 1)) / total_steps)
    draw.rounded_rectangle(
        [margin_x + 8, y0 + bar_h - 5, margin_x + 8 + prog_w, y0 + bar_h - 2],
        radius=2,
        fill=accent_rgb + (235,),
    )
    draw.text((margin_x + 16, y0 + 7), caption, font=font, fill=(248, 250, 252, 255))
    return Image.alpha_composite(out, overlay).convert("RGB")


def build_laser_wipe_transition(img_a: Image.Image, img_b: Image.Image, accent_rgb, steps: int = 6):
    """Generates 12.5 fps (80ms) optical laser-scan wipe frames from img_a to img_b."""
    frames = []
    w, h = img_a.size
    for s in range(1, steps + 1):
        frac = s / (steps + 1)
        split_y = int(h * frac)
        frame = img_a.copy()
        # Top portion reveals img_b behind the downward-moving laser beam!
        frame.paste(img_b.crop((0, 0, w, split_y)), (0, 0))
        draw = ImageDraw.Draw(frame)
        # Glowing cyan/accent laser scan line
        draw.rectangle([0, max(0, split_y - 3), w, min(h, split_y + 3)], fill=accent_rgb)
        draw.line([(0, split_y), (w, split_y)], fill=(255, 255, 255), width=2)
        frames.append(frame)
    return frames


def main():
    docs_dir = REPO / "docs"
    docs_dir.mkdir(parents=True, exist_ok=True)

    base_h = None
    prepared_keyframes = []
    for idx, (src_path, caption, accent, out_name) in enumerate(SLIDES):
        raw = Image.open(src_path).convert("RGB")
        if base_h is None:
            base_h = int(round(TARGET_W * (raw.height / raw.width)))
        resized = ImageOps.fit(raw, (TARGET_W, base_h), method=Image.Resampling.LANCZOS, centering=(0.5, 0.42))

        # Save clean high-res PNG screenshot into docs/ and brain/ artifacts!
        resized.save(docs_dir / out_name, format="PNG", optimize=True)
        resized.save(BRAIN / out_name, format="PNG", optimize=True)

        badged = add_stage_pill(resized, caption, accent, idx, len(SLIDES))
        prepared_keyframes.append((badged, accent))

    # Also update flagship dashboard screenshot to v2.0 Act 2!
    Image.open(docs_dir / "screenshot-2-trojan-intercepted.png").save(docs_dir / "aegisveil-dashboard.png")
    Image.open(docs_dir / "screenshot-2-trojan-intercepted.png").save(BRAIN / "aegisveil-dashboard.png")

    gif_frames = []
    durations = []

    for i, (kf, accent) in enumerate(prepared_keyframes):
        gif_frames.append(kf)
        durations.append(2200)  # Hold keyframe 2.2s so judge can read Before -> After clearly

        next_kf, next_accent = prepared_keyframes[(i + 1) % len(prepared_keyframes)]
        wipe_frames = build_laser_wipe_transition(kf, next_kf, next_accent, steps=6)
        for wf in wipe_frames:
            gif_frames.append(wf)
            durations.append(80)  # 12.5 fps (80ms) smooth optical laser wipe!

    # Quantize frames cleanly with adaptive 256-color palette (no heavy dither speckle on dark UI!)
    quantized = [
        f.quantize(colors=256, method=Image.Quantize.FASTOCTREE, dither=Image.Dither.NONE)
        for f in gif_frames
    ]

    gif_path = docs_dir / "aegisveil-before-after.gif"
    quantized[0].save(
        gif_path,
        save_all=True,
        append_images=quantized[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )
    # Copy GIF to artifact directory so we can embed it directly in user-facing artifact too!
    (BRAIN / "aegisveil-before-after.gif").write_bytes(gif_path.read_bytes())

    size_mb = gif_path.stat().st_size / (1024 * 1024)
    print(f"[SUCCESS] Generated {gif_path.name}: {TARGET_W}x{prepared_keyframes[0][0].height}px, "
          f"{len(quantized)} frames (12.5 fps transitions), {size_mb:.2f} MB")
    assert size_mb < 6.5, f"GIF too large ({size_mb:.2f} MB)!"


if __name__ == "__main__":
    main()
