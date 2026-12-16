# Records docs/assets/quickstart.gif for the README.
# Needs VHS (https://github.com/charmbracelet/vhs) and `fogline` on PATH.
# Run from a checkout of any git repository: `vhs /path/to/quickstart.tape`, or `just gif`.

Output docs/assets/quickstart.gif

Set Shell "bash"
Set FontSize 16
Set Width 1200
Set Height 720
Set Padding 20
Set TypingSpeed 60ms
Set Theme "Catppuccin Mocha"

Hide
Type "clear" Enter
Show

Type "fogline --version" Sleep 300ms Enter
Sleep 1s
Type "fogline scan --no-store" Sleep 300ms Enter
Sleep 4s
Type "fogline map --out /tmp/fogline-map.html" Sleep 300ms Enter
Sleep 2s
