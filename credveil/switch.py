"""The per-session guard switch: $CREDVEIL_HOME/state/<session-id> holds `on` or `off`.

Anyone may turn the guard on. Only a slash command the user typed turns it off (the adapter's
`prompt` hook), so there is deliberately no CLI for `off`. A heartbeat file shows whether the
skill-scoped hooks really run: Claude Code drops them on resume and /clear.
"""
import os
import re
import time

from . import config

ON, OFF = 'on', 'off'
BEAT_FRESH = 60                 # seconds
PRUNE_AFTER = 30 * 86400
SID_RE = re.compile(r'[A-Za-z0-9-]{1,80}')


def _path(sid, suffix=''):
    if not isinstance(sid, str) or not SID_RE.fullmatch(sid):
        raise config.UsageError('bad session id')
    return os.path.join(config.home(), 'state', sid + suffix)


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


def beat(sid):
    path = _path(sid, '.beat')
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    with open(path, 'w', encoding='utf-8'):
        pass


def hooks_running(sid):
    try:
        return time.time() - os.path.getmtime(_path(sid, '.beat')) < BEAT_FRESH
    except OSError:
        return False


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
    if get(sid) == OFF:
        return 'guard: OFF for this session (credential files stay protected; `/credveil on` turns it on)'
    if hooks_running(sid):
        return 'guard: ON'
    if get(sid) == ON:
        return ('guard: PARTIAL - the skill hooks are not running (session resumed?); '
                'invoke the credveil skill again')
    return 'guard: NOT RUNNING - invoke the credveil skill in Claude Code'
