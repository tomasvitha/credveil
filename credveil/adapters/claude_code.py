"""Claude Code hooks, all wired in the user settings (INSTALL.md). Usage (stdin: the hook JSON):

    python -m credveil.adapters.claude_code pre       PreToolUse: the guard
    python -m credveil.adapters.claude_code post      PostToolUse: the output net
    python -m credveil.adapters.claude_code prompt    UserPromptExpansion: the typed on/off switch

They run in every session and the switch (credveil.switch) decides what they do. A session that
never used credveil gets the home scope only: credential files unread, $CREDVEIL_HOME unwritten,
the live checkout and credveil's entries in the settings unchanged.
Its first use of credveil (the skill, typed or invoked, or a credveil command) turns it on:
then also no direct device access, and the output net. So do the two things credveil is there for,
done without it: a direct connection to an inventory device (pre, which refuses it) and a raw
config export in a tool's output (post, which masks that very output). A typed off beats both.
Nothing turns the home scope off.

pre: exit 2 with the reason on stderr blocks the call (Claude Code's contract).
post: prints `hookSpecificOutput.updatedToolOutput`. The output of a Bash command that exits
non-zero goes to PostToolUseFailure, which cannot be rewritten. So while the session is on, pre
appends EXIT_NOTE to every Bash command: the call then ends with `[credveil: exit code N]` and
status 0, and a failure's output takes the same path through the net as any other. A plain
appended command is the one shape Claude Code's permission check accepts (it refuses `trap` and
`{ … }` groups), and it needs the allow rule from INSTALL.md step 3 outside auto mode. Not
covered: a top-level `exit`, a timeout or interrupt, and the PowerShell tool.
Any internal error fails open, except that a Bash-shaped output is withheld.
"""
import json
import os
import re
import sys

from .. import config, policy, switch

SHELL, READ, SEARCH = ('Bash', 'PowerShell'), ('Read',), ('Grep',)
WRITE = ('Edit', 'Write', 'MultiEdit', 'NotebookEdit')
HOOK_ENV = ('CREDVEIL_HOME', 'HOME', 'USERPROFILE', 'PATH')
SETTINGS_RE = re.compile(r'/\.claude/settings(?:\.local)?\.json$')
EXPORT_LINES = 10       # an export names itself at its top; further down it is an example in a document
EXPORT_HINT_RE = re.compile(r'config-version=|RouterOS|ArubaOS|onfiguration|, Release|Last commit|set version|\(.*EOS|!Command')
EXIT_NOTE = '\necho "[credveil: exit code $?]"'     # INSTALL.md carries this exact text as an allow rule
BLOCK_HINT = ('Device access goes through credveil (`credveil run|get <alias>`), which masks secrets '
              'and keeps credentials out of the session. Do not work around this; tell the user if '
              'credveil cannot do what is needed.')


def decide(data, rules, scope):
    tool = data.get('tool_name') or ''
    ti = data.get('tool_input') or {}
    if tool in SHELL:
        return policy.check_shell(ti.get('command') or '', rules, scope, data.get('cwd') or '')
    if tool in READ:
        return policy.check_read(ti.get('file_path') or '', rules)
    if tool in SEARCH:
        return policy.check_search(ti.get('path') or data.get('cwd') or '', rules)
    if tool in WRITE:
        path = ti.get('file_path') or ti.get('notebook_path') or ''
        why = policy.check_write(path, rules)
        if SETTINGS_RE.search(policy.norm(path)) and (not why or policy.norm(path) in rules.locked):
            return check_settings(path, ti)
        return why
    return None


def locked():
    """What an agent must not change from the shell: the live checkout and the user settings."""
    base = os.path.join(config.user_home(), '.claude')
    return [p for p in (os.path.join(base, 'skills', 'credveil'), os.path.join(base, 'settings.json'),
                        os.path.join(base, 'settings.local.json')) if os.path.lexists(p)]


def _wiring(text):
    """(credveil's hooks, every field of them; are hooks switched off; the environment that decides what
    the hooks run and which inventory they read) of a settings file. None: not readable as JSON."""
    try:
        s = json.loads(text.lstrip('\ufeff'))
        return ({(event, entry.get('matcher', ''), json.dumps(h, sort_keys=True))
                 for event, entries in (s.get('hooks') or {}).items()
                 for entry in entries for h in entry.get('hooks', []) if 'credveil' in h.get('command', '')},
                bool(s.get('disableAllHooks')),
                {k: v for k, v in (s.get('env') or {}).items() if k.upper() in HOOK_ENV})
    except (ValueError, AttributeError, TypeError):
        return None


def check_settings(path, ti):
    """An edit of a Claude Code settings file passes as long as credveil's hooks stay as they are."""
    try:
        with open(path, encoding='utf-8') as fh:
            old = fh.read()
    except OSError:
        old = '{}'
    new = old if ti.get('content') is None else ti['content']
    for e in ti.get('edits') or [ti]:
        if e.get('old_string'):
            new = new.replace(e['old_string'], e.get('new_string') or '', -1 if e.get('replace_all') else 1)
    before, after = _wiring(old), _wiring(new)
    if before is None:                          # broken before: repairing it is fine, dropping credveil is not
        return f'it removes credveil from {path}' if new.count('credveil') < old.count('credveil') else None
    if after is None:
        return f'{path} would no longer be valid JSON, which drops the hooks in it' if before[0] else None
    if not before[0] <= after[0]:
        return f'it removes or changes credveil hooks in {path}; the operator does that'
    if after[1] and not before[1]:
        return f'it switches all hooks off in {path}; the operator does that'
    if after[2] != before[2]:
        return f'it changes {" or ".join(HOOK_ENV)} for the hooks in {path}; the operator does that'
    return None


def uses_credveil(data):
    tool, ti = data.get('tool_name') or '', data.get('tool_input') or {}
    if tool == 'Skill':
        return (ti.get('skill') or '').rsplit(':', 1)[-1] == 'credveil'
    return tool in SHELL and policy.runs_credveil(ti.get('command') or '')


AUTO_ON = ('The credveil guard is now on for this session: device access goes through credveil, secrets in tool '
           'output are masked, and every Bash call ends with its exit code as the last line. Tell the user; '
           'only `/credveil off`, typed by them, turns it off.')


def turn_on(sid):
    """True where the session is on now. A state that cannot be written leaves it as it was: the user
    could not turn it off either."""
    try:
        switch.put(sid, switch.ON)
        return True
    except (OSError, config.UsageError):
        return False


def scope_of(data):
    """'full' while the session is on, else 'home'. The first use of credveil turns it on."""
    sid = data.get('session_id')
    state = switch.get(sid) if sid else None
    if state is None and sid and uses_credveil(data):
        state = switch.ON if turn_on(sid) else None
    return 'full' if state == switch.ON else 'home'


def opens_device(data, rules):
    """Why this call is a direct device connection in a session that was never switched, or None.
    It turns the session on."""
    sid = data.get('session_id')
    if not sid or data.get('tool_name') not in SHELL or switch.get(sid) is not None:
        return None
    why = decide(data, rules, 'full')
    return f'{why}. {AUTO_ON}' if why and turn_on(sid) else None


def _strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, (dict, list)):
        for v in obj.values() if isinstance(obj, dict) else obj:
            yield from _strings(v)


def holds_export(resp):
    """Does the output start like a raw config export? Runs on every call of every session, so the
    packs are loaded only where one of their headers could be there."""
    for s in _strings(resp):
        head = '\n'.join(s[:4096].replace('\0', '').lstrip('\ufeff').splitlines()[:EXPORT_LINES])
        if EXPORT_HINT_RE.search(head):
            from .. import packs
            if packs.is_export(head):
                return True
    return False


def prompt():
    """A slash command the user typed. Claude Code does not raise this event for a Skill tool call,
    so an agent does not reach the off switch by invoking the skill."""
    try:
        data = json.load(sys.stdin)
        name = (data.get('command_name') or '').rsplit(':', 1)[-1]
        if data.get('expansion_type') == 'slash_command' and name == 'credveil':
            word, sid = (data.get('command_args') or '').strip().lower(), data.get('session_id')
            if word in ('', switch.ON, switch.OFF):
                switch.put(sid, word or switch.ON)
            elif switch.get(sid) is None:       # `/credveil status`, `/credveil <task>`: a first use
                switch.put(sid, switch.ON)
    except Exception:  # noqa: BLE001 - a failed switch leaves the state as it was
        pass
    return 0


def pre():
    try:
        data = json.load(sys.stdin)
        scope = scope_of(data)
        rules = policy.load(locked=locked())
        why = decide(data, rules, scope) if rules else None
        if rules and not why and scope == 'home':
            why = opens_device(data, rules)
    except Exception:  # noqa: BLE001 - fail open: a broken guard must not block unrelated work
        return 0
    if why:
        print(f'Blocked by the credveil guard: {why}. {BLOCK_HINT}', file=sys.stderr)
        return 2
    ti = data.get('tool_input') or {}
    cmd = ti.get('command')
    if scope == 'full' and data.get('tool_name') == 'Bash' and isinstance(cmd, str) and not cmd.endswith(EXIT_NOTE):
        print(json.dumps({'hookSpecificOutput': {'hookEventName': 'PreToolUse',
                                                 'updatedInput': dict(ti, command=cmd + EXIT_NOTE)}}))
    return 0


def _walk(obj, fn):
    if isinstance(obj, dict):
        return {k: _walk(v, fn) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_walk(v, fn) for v in obj]
    return fn(obj) if isinstance(obj, str) else obj


def in_checkout(path):
    """Inside a credveil checkout: the installed one, a development clone, a worktree. Their
    sources and fixtures are full of planted secret shapes the maintaining agent has to read."""
    d = os.path.dirname(os.path.realpath(path))
    while True:
        if os.path.isfile(os.path.join(d, 'credveil', 'adapters', 'claude_code.py')):
            return True
        d, last = os.path.dirname(d), d
        if d == last:
            return False


def post():
    try:
        data = json.load(sys.stdin)
    except Exception:  # noqa: BLE001
        return 0
    sid, resp, note = data.get('session_id'), data.get('tool_response'), {}
    state = switch.get(sid)
    if state == switch.OFF or not sid or not isinstance(resp, (dict, list, str)):
        return 0
    try:
        if data.get('tool_name') in READ:
            fp = (data.get('tool_input') or {}).get('file_path') or ''
            if in_checkout(fp):
                return 0                       # credveil's own sources and test fixtures
        if state is None:
            if not holds_export(resp) or not turn_on(sid):
                return 0
            note = {'additionalContext': f'This output is a raw device config export. {AUTO_ON}'}
        from ..mask import mask_any         # not needed by the other hooks, or while off
        inv = config.load(required=False)
        known = inv.known_secrets() if inv else []
        new = _walk(resp, lambda s: mask_any(s, known))
        if new == resp and not note:
            return 0
    except Exception:  # noqa: BLE001 - withhold what we can recognise, else fail open
        if not (isinstance(resp, dict) and 'stdout' in resp):
            return 0
        new = dict(resp, stdout='[credveil output net failed; output withheld]', stderr='')
    print(json.dumps({'hookSpecificOutput': {'hookEventName': data.get('hook_event_name', 'PostToolUse'),
                                             'updatedToolOutput': new, **note}}))
    return 0


def main(argv):
    if argv[:1] == ['pre']:                 # a scope word from older wiring is ignored
        return pre()
    if argv[:1] == ['post']:
        return post()
    if argv[:1] == ['prompt']:
        return prompt()
    print(__doc__, file=sys.stderr)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
