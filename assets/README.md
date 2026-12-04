# Assets

The GIFs are recorded with [VHS](https://github.com/charmbracelet/vhs) from `tapes/`:
`vhs tapes/<name>.tape` writes `assets/<name>.gif`; `netbird` and `apps` write an MP4 for social posts
instead. `netbird.tape`'s header has the command that makes its GIF; `tapes/apps-compose.py` adds the
cards, captions and highlights to the `apps` recording and makes its MP4 and GIF. Each tape's header lists what it needs
(a lab server and its profiles, both from `scripts/vpn-lab.sh ensure`).

`social-preview.jpg` is the repository's link preview (Settings → Social preview), 2560×1280 from a
`multi-connection.gif` frame; upload it again there after changing it.
