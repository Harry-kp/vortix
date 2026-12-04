# vortix — which apps skip your VPN
#
# One screen tells it: a full tunnel is up, one app goes around it (Apps names it, Security
# Guard turns PARTIAL, the Event Log says so); the kill switch set to VPN-only blocks it and
# counts the packets it stopped.
#
# Recorded on the lab's `fedora44` VM, so the only apps on screen are the stand-ins:
#   1. The test VPN server: scripts/vpn-lab.sh ensure. Import its wg11.conf as `wg-full` into an
#      empty config directory in the VM (~/demo/config).
#   2. In the VM, ~/demo/ holds rc.sh (prompt, console size, `sudo vortix` on that config),
#      up.sh (connects wg-full, starts load.sh), load.sh (backup-agent: a copy of curl bound to
#      ens2, so it goes around the tunnel; browser and chat-app through it, every 2 s) and down.sh.
#      Chronyd is stopped, NetworkManager's connectivity check is off and the address is static,
#      so no other program has a connection open; the console logs in by itself on ttyS0, so
#      the recording needs no SSH connection either.
#   3. Fonts: JetBrainsMono Nerd Font (Regular, SemiBold, Bold) in ~/.local/share/fonts; ffmpeg
#      and ffprobe for the compose step.
#   4. vhs tapes/apps.tape writes target/apps-raw.mp4. BLOCKED=<s> python3 tapes/apps-compose.py
#      adds the title and end cards, a caption per step and the lit panel, and writes
#      target/apps.mp4 (for social posts) and target/apps.gif (cp to assets/apps.gif). BLOCKED is
#      the second the blocked line first shows in the raw recording.
Output target/apps-raw.mp4

Set Shell "bash"
Set Theme "Catppuccin Mocha"
Set FontFamily "JetBrainsMono Nerd Font"
Set FontSize 26
Set Width 1920
Set Height 1090
Set Padding 28
Set Margin 44
Set MarginFill "#11111b"
Set WindowBar Colorful
Set WindowBarSize 44
Set BorderRadius 12
Set Framerate 30
Set TypingSpeed 90ms

Hide
Type "sudo -n virsh console fedora44 --force"
Enter
Sleep 3s
Enter
Sleep 1s
Type "source ~/demo/rc.sh && ~/demo/up.sh && sleep 4 && clear && sudo vortix"
Enter
# Shown once the dashboard has picked up the tunnel and checked the apps.
Sleep 26s
Show

Sleep 4s

# The Throughput chart flips to its apps.
Tab
Sleep 700ms
Type "f"
Sleep 12s

# Kill switch: Off → block-on-drop → VPN-only.
Type "K"
Sleep 1200ms
Type "K"
Sleep 14s

Hide
Type "q"
Sleep 2s
Type "~/demo/down.sh"
Enter
Sleep 4s
Ctrl+]
Sleep 1s
