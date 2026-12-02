"""HW Blackbox: a hardware monitor and a black box for a Windows PC.

Three parts, one install:
  the service   (Windows service "HWBlackbox", as SYSTEM, from boot): every sensor every 5 s and the voltage rails
                4 times a second into crash-safe logs; the apps on the watch list (starts, exits and exit codes,
                memory); every program's CPU, memory and GPU use, minute by minute; Windows' own records (crashes,
                hangs, who asked for a shutdown, power losses); who listens on which port; an incident report for
                every power-off and app crash; a UPS on USB, read (never written); a status for Home Assistant.
  the agent     (in each signed-in session, from sign-in): what only a session can see (the screens, the app in
                front, the taskbar, Windows asking the session to end) and the dashboard on 127.0.0.1.
  the dashboard (a page in the browser): all of it, like HWiNFO with the black box's history on top, and a Diagnose
                tab that checks it all and says what to do.
"""

NAME = "HW Blackbox"
VERSION = "1.5.0"
SERVICE = "HWBlackbox"                 # the Windows service
AGENT_TASK = "HWBlackboxAgent"         # the scheduled task that starts the agent at sign-in

# The installed program's Python runs without the site module (from 1.4.0: its ._pth file has no "import site", which
# would also put the user's own site-packages on the path), so pywin32.pth isn't read: its folders are in the ._pth,
# and its one line of setup, the folder Windows loads pywin32's DLLs from, is done here. (In a venv, site has done it
# already: once more changes nothing.)
try:
    import pywin32_bootstrap  # noqa: F401
except ImportError:
    pass
