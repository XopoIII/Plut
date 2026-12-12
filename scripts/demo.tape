# Renders the CLI demo used by the docs and the README.
#
# Requires vhs (https://github.com/charmbracelet/vhs) and ffmpeg.
# Run from the repository root:
#
#   vhs scripts/demo.tape
#
# The recording runs the debug binary through a temporary PATH entry, so the
# commands read like a user's session, and `--no-generate` keeps the run from
# writing a sourcemap cache into the example.

Output docs/public/images/cli-demo.gif

Set Shell "zsh"
Set FontFamily "Menlo"
Set FontSize 15
Set Width 1500
Set Height 900
Set Padding 24
Set Theme "Dracula"
Set TypingSpeed 35ms

Hide
Type "export PATH=$PWD/target/debug:$PATH"
Enter
Type "clear"
Enter
Show

Type "plut --no-generate examples/vulnerable-shop"
Enter
Sleep 2s

Type "plut trace --no-generate examples/vulnerable-shop"
Enter
Sleep 2s

Type "plut metrics --no-generate examples/vulnerable-shop --top 3"
Enter
Sleep 3s
