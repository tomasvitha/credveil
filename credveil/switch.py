"""The per-session guard switch: $CREDVEIL_HOME/state/<session-id> holds `on` or `off`.

Only the hooks write it. A session turns on at its first use of credveil (the skill, or a
credveil command), at a direct connection to an inventory device, at a raw config export in a
tool's output, and by `/credveil on`; only a slash command the user typed
turns it off, so there is deliberately no CLI for either. A state file therefore also shows that
the hooks are wired: without them a session never gets one.
"""
import os
import re
import time

from . import config

ON, OFF = 'on', 'off'
PRUNE_AFTER = 30 * 86400
SID_RE = re.compile(r'[A-Za-z0-9-]{1,80}')


def _path(sid):
    if not isinstance(sid, str) or not SID_RE.fullmatch(sid):
        raise config.UsageError('bad session id')
    return os.path.join(config.home(), 'state', sid)


def get(sid):
    """'on', 'off', or None (never switched, or unreadable)."""
    try:
        with open(_path(sid), encoding='utf-8') as fh:
            v = fh.read().strip()
        return v if v in (ON, OFF) else None
    except (OSError, config.UsageError, UnicodeDecodeError):
        return None


def put(sid, value):
    path = _path(sid)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    with open(path, 'w', encoding='utf-8') as fh:
        fh.write(value)
    _prune(os.path.dirname(path))


def _prune(folder):
    limit = time.time() - PRUNE_AFTER
    for e in os.scandir(folder):
        try:
            if e.is_file() and e.stat().st_mtime < limit:
                os.remove(e.path)
        except OSError:
            pass


def describe(sid):
    """One line for status output."""
    state = get(sid)
    if state == ON:
        return 'guard: ON'
    if state == OFF:
        return 'guard: OFF for this session (credential files stay protected; `/credveil on` turns it on)'
    return 'guard: NOT ON - the credveil hooks did not see this command (wiring: INSTALL.md, step 3)'
