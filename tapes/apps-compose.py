#!/usr/bin/env python3
"""Turn target/apps-raw.mp4 (vhs tapes/apps.tape) into the per-app demo video.

A title card, then the recording with a caption under the window for each step and the
panel that step talks about lit (the rest dimmed, an accent border), then an end card.
Writes target/apps.mp4 (1920x1200, for X and other sites) and target/apps.gif (README);
run from the repository root, with BLOCKED set to the second the blocked line first shows.
"""
import os
import pathlib
import subprocess

OUT = pathlib.Path("target").resolve()
FONTS = pathlib.Path.home() / ".local/share/fonts"
BOLD = FONTS / "JetBrainsMonoNerdFont-Bold.ttf"
SEMI = FONTS / "JetBrainsMonoNerdFont-SemiBold.ttf"
REG = FONTS / "JetBrainsMonoNerdFont-Regular.ttf"
BG = "0x11111b"
ACCENT = "0xcba6f7"
W, H, REC_H = 1920, 1200, 1090  # the band under the 1090-high recording holds the captions

# Panels in the recording: x, y, w, h.
PANELS = {
    "apps": (655, 170, 1170, 435),
    "guard": (655, 625, 465, 330),
}
# start, end, lit panel, caption. BLOCKED: when the blocked line first shows in the recording.
BLOCKED = float(os.environ.get("BLOCKED", "22.0"))
END = 31.6
STEPS = [
    (0.0, 5.0, None, "Your VPN is connected. Is every app actually using it?"),
    (5.0, 10.6, "apps", "Press f on the chart: every app, and the network it really uses"),
    (10.6, 16.6, "guard", "One app goes around the VPN, and Security Guard says so"),
    (16.6, BLOCKED, "guard", "Set the kill switch to VPN-only with K"),
    (BLOCKED, END, "apps", "The leak is blocked, and on Linux Vortix counts the packets it stopped"),
]


def text_file(name, text):
    path = OUT / "captions" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def drawtext(path, font, size, color, y, extra=""):
    return (
        f"drawtext=fontfile={font}:textfile={path}:fontsize={size}:fontcolor={color}"
        f":x=(w-text_w)/2:y={y}{extra}"
    )


def body():
    lit = [s for s in STEPS if s[2]]
    graph = [
        f"[0:v]pad={W}:{H}:0:0:color={BG},split={len(lit) * 2 + 1}"
        + "[v0]"
        + "".join(f"[dsrc{i}][csrc{i}]" for i in range(len(lit)))
    ]
    current, k = "v0", 0
    for n, (start, end, panel, caption) in enumerate(STEPS):
        on = f"between(t,{start},{end})"
        if panel:
            x, y, w, h = PANELS[panel]
            graph.append(f"[dsrc{k}]colorchannelmixer=rr=0.32:gg=0.32:bb=0.36[dim{k}]")
            graph.append(f"[csrc{k}]crop={w}:{h}:{x}:{y}[crop{k}]")
            graph.append(f"[{current}][dim{k}]overlay=enable='{on}'[a{n}]")
            graph.append(
                f"[a{n}][crop{k}]overlay={x}:{y}:enable='{on}',"
                f"drawbox=x={x - 8}:y={y - 8}:w={w + 16}:h={h + 16}:color={ACCENT}:t=4:enable='{on}'[b{n}]"
            )
            current, k = f"b{n}", k + 1
        fade = f":alpha='min(1\\,min((t-{start})/0.3\\,({end}-t)/0.3))':enable='{on}'"
        path = text_file(f"step{n}.txt", caption)
        graph.append(f"[{current}]{drawtext(path, SEMI, 40, 'white', REC_H + 26, fade)}[c{n}]")
        current = f"c{n}"
    run(["-i", OUT / "apps-raw.mp4", "-filter_complex", ";".join(graph), "-map", f"[{current}]"],
        OUT / "body.mp4")


def card(name, seconds, lines):
    """lines: (text, font, size, color, y)."""
    chain = ",".join(
        drawtext(text_file(f"{name}{i}.txt", text), font, size, color, y)
        for i, (text, font, size, color, y) in enumerate(lines)
    )
    run(["-f", "lavfi", "-i", f"color=c={BG}:s={W}x{H}:r=30:d={seconds}", "-vf", chain],
        OUT / f"{name}.mp4")


def run(args, out):
    subprocess.run(
        ["ffmpeg", "-y", "-loglevel", "error", *map(str, args),
         "-c:v", "libx264", "-crf", "18", "-pix_fmt", "yuv420p", "-r", "30", str(out)],
        check=True,
    )


def main():
    body()
    card("intro", 3.2, [
        ("vortix", SEMI, 40, ACCENT, 440),
        ("See which apps skip your VPN", BOLD, 84, "white", 520),
        ("A per-app view in the terminal, on Linux and macOS", REG, 38, "0xa6adc8", 660),
    ])
    card("outro", 4.0, [
        ("See which apps skip your VPN", BOLD, 72, "white", 410),
        ("brew install vortix     cargo install vortix", SEMI, 44, ACCENT, 560),
        ("github.com/Harry-kp/vortix", REG, 40, "0xa6adc8", 660),
    ])
    body_len = float(subprocess.run(
        ["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0",
         OUT / "body.mp4"], capture_output=True, text=True, check=True).stdout)
    fade = 0.5
    run([
        "-i", OUT / "intro.mp4", "-i", OUT / "body.mp4", "-i", OUT / "outro.mp4",
        "-filter_complex",
        f"[0:v][1:v]xfade=transition=fade:duration={fade}:offset={3.2 - fade}[x];"
        f"[x][2:v]xfade=transition=fade:duration={fade}:offset={3.2 + body_len - 2 * fade}[v]",
        "-map", "[v]",
    ], OUT / "apps.mp4")
    subprocess.run(
        ["ffmpeg", "-y", "-loglevel", "error", "-i", str(OUT / "apps.mp4"), "-vf",
         "fps=12,scale=1280:-1:flags=lanczos,split[a][b];[a]palettegen=stats_mode=diff[p];"
         "[b][p]paletteuse=dither=none", str(OUT / "apps.gif")],
        check=True,
    )


if __name__ == "__main__":
    main()
