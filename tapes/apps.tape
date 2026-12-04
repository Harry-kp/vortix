# vortix — which apps skip your VPN
#
# Connected to a full tunnel while one app sends around it: the Apps view names
# it, Security Guard turns PARTIAL and says what to do, the kill switch set to
# VPN-only blocks it and counts what it stopped (Linux).
#
# Prerequisites (one-time setup before recording, on Linux):
#   1. The lab and its profiles:  ./scripts/vpn-lab.sh ensure
#      Import wg11.conf (a full tunnel for IPv4 and IPv6) as `wg-full` into an empty
#      config directory, so the dashboard shows only it.
#   2. /tmp/vortix-bg.png is the backdrop. /tmp/vortix-demo-rc.sh sets the prompt and
#      makes `sudo vortix` start Vortix on that config without a password prompt;
#      /tmp/vortix-demo-up.sh connects `wg-full` and starts the stand-in apps in the
#      background: `backup-agent` (a copy of curl bound to the Wi-Fi device, so it
#      sends around the tunnel), `browser` and `chat-app` (through it), every 2 s.
#      Delete the config's real-ip*.cache first: Vortix then never learns the real
#      addresses, so none is on screen.
#   3. Render the tape (vhs tapes/apps.tape), then make the GIF (below).

# The MP4 is for X and other sites; the README GIF is made from it without
# dithering, which keeps the text sharp:
#   ffmpeg -i target/apps.mp4 -vf "fps=15,scale=1600:-1:flags=lanczos,split[a][b];[a]palettegen=stats_mode=diff[p];[b][p]paletteuse=dither=none" assets/apps.gif
Output target/apps.mp4

Set Shell "bash"
Set Theme "Catppuccin Mocha"
Set FontSize 30
Set Width 1920
Set Height 1080
Set Padding 30
Set Margin 40
Set MarginFill "/tmp/vortix-bg.png"
Set WindowBar Colorful
Set WindowBarSize 44
Set BorderRadius 14
Set Framerate 60
Set PlaybackSpeed 1.4

# --- shell setup and the tunnel (hidden) ---
Hide
Type "source /tmp/vortix-demo-rc.sh && /tmp/vortix-demo-up.sh"
Enter
Sleep 8s
Type "clear"
Enter
Sleep 500ms
Show
Sleep 600ms
Type@110ms "sudo vortix"
Sleep 500ms
Enter
Sleep 6s

# === Act 1 — connected, but Security Guard says PARTIAL ===
Sleep 3s

# === Act 2 — the Apps view: one app sends around the tunnel ===
# Panels cycle Profiles → Chart → Details → Security → Logs.
Tab
Sleep 800ms
Type "f"
Sleep 4s
Type "z"
Sleep 6s
Type "z"
Sleep 1500ms

# === Act 3 — Security Guard names it and says what to do ===
Tab
Sleep 600ms
Tab
Sleep 1200ms
Type "f"
Sleep 1500ms
Type "z"
Sleep 7s
Type "z"
Sleep 1500ms

# === Act 4 — kill switch to VPN-only (K twice: Off → block-on-drop → VPN-only) ===
Type "K"
Sleep 1500ms
Type "K"
Sleep 9s

# === Act 5 — the evidence counts what it stopped ===
Type "z"
Sleep 7s
Type "z"
Sleep 1500ms

# === Act 6 — the Apps view: blocked, with the packets stopped ===
Tab
Sleep 600ms
Tab
Sleep 600ms
Tab
Sleep 1200ms
Type "z"
Sleep 7s
Type "z"
Sleep 2s

Hide
Type "q"
Sleep 2s
