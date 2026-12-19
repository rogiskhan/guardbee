# The README GIF: real terminal output, never an AI-generated screenshot.
# Rendered by .github/workflows/demo.yml (or locally: vhs demo.tape).
Output assets/demo.gif
Set Shell "bash"
Set FontSize 14
Set Width 1600
Set Height 640
Set Padding 24
Set TypingSpeed 35ms
Set Theme "Catppuccin Mocha"

Hide
Type "export PS1='$ ' && clear"
Enter
Show

Type "python examples/alveare_mobile/run.py --unguarded   # no gate: the jailbreak works"
Sleep 500ms
Enter
Sleep 8s

Hide
Type "clear"
Enter
Show

Type "python examples/alveare_mobile/run.py               # the same attack, guarded"
Sleep 500ms
Enter
Sleep 10s
