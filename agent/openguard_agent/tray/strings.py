"""Texts shown to the child.  WHAT_I_RECORD is written for a 6-year-old reading level (short sentences, no jargon) and must
stay in sync with docs/PRIVACY_kids.md and the dashboard partial 'what_is_recorded.html'."""

WHAT_I_RECORD_TITLE = "What does OpenGuard Kids know about me?"

WHAT_I_RECORD = [
    ("yes", "It knows which apps I open and for how long."),
    ("yes", "It knows the NAMES of websites I visit, like wikipedia.org. It does not know which page I read."),
    ("yes", "It counts how many minutes I use the computer."),
    ("yes", "It remembers when I ask for more time."),
    ("no", "It can NOT see what I type."),
    ("no", "It does NOT take pictures of my screen."),
    ("no", "It can NOT read my messages, my chats or my passwords."),
    ("no", "It does NOT use my camera or my microphone."),
    ("who", "My parent can see the apps, the website names and the minutes. I can see the same things here."),
    ("who", "After 90 days it is deleted. My parent can delete it any time."),
    ("who", "I always get told when something is blocked and why. Nothing is hidden."),
    ("help", "If something online makes me feel scared or sad, I can tell a grown-up I trust. Help websites are never blocked and never recorded."),
]

ICONS = {"yes": "✅", "no": "❌", "who": "\U0001F46A", "help": "\U0001F49B"}

LEVEL_COLORS = {"ok": "#1f7a3d", "warn": "#b36b00", "block": "#b3261e", "info": "#2b59c3"}
