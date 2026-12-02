"""Claude Code hooks, all wired in the user settings (INSTALL.md). Usage (stdin: the hook JSON):

    python -m credveil.adapters.claude_code pre       PreToolUse: the guard
    python -m credveil.adapters.claude_code post      PostToolUse: the output net
    python -m credveil.adapters.claude_code prompt    UserPromptExpansion: the typed on/off switch

They run in every session and the switch (credveil.switch) decides what they do. A session that
never used credveil gets the home scope only: credential files unread, $CREDVEIL_HOME unwritten.
Its first use of credveil (the skill, typed or invoked, or a credveil command) turns it on:
then also no direct device access, and the output net. Nothing turns the home scope off.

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
import sys

from .. import config, policy, switch

SHELL, READ, SEARCH = ('Bash', 'PowerShell'), ('Read',), ('Grep',)
WRITE = ('Edit', 'Write', 'MultiEdit', 'NotebookEdit')
EXIT_NOTE = '\necho "[credveil: exit code $?]"'     # INSTALL.md carries this exact text as an allow rule
BLOCK_HINT = ('Device access goes through credveil (`credveil run|get <alias>`), which masks secrets '
              'and keeps credentials out of the session. Do not work around this; tell the user if '
              'credveil cannot do what is needed.')


def decide(data, rules, scope):
    tool = data.get('tool_name') or ''
    ti = data.get('tool_input') or {}
    if tool in SHELL:
        return policy.check_shell(ti.get('command') or '', rules, scope)
    if tool in READ:
        return policy.check_read(ti.get('file_path') or '', rules)
    if tool in SEARCH:
        return policy.check_search(ti.get('path') or data.get('cwd') or '', rules)
    if tool in WRITE:
        return policy.check_write(ti.get('file_path') or ti.get('notebook_path') or '', rules)
    return None


def uses_credveil(data):
    tool, ti = data.get('tool_name') or '', data.get('tool_input') or {}
    if tool == 'Skill':
        return (ti.get('skill') or '').rsplit(':', 1)[-1] == 'credveil'
    return tool in SHELL and policy.runs_credveil(ti.get('command') or '')


def scope_of(data):
    """'full' while the session is on, else 'home'. The first use of credveil turns it on."""
    sid = data.get('session_id')
    state = switch.get(sid) if sid else None
    if state is None and sid and uses_credveil(data):
        try:
            switch.put(sid, switch.ON)
            state = switch.ON
        except (OSError, config.UsageError):
            pass
    return 'full' if state == switch.ON else 'home'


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
        rules = policy.load()
        why = decide(data, rules, scope) if rules else None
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
    if switch.get(data.get('session_id')) != switch.ON:
        return 0
    resp = data.get('tool_response')
    if not isinstance(resp, (dict, list, str)):
        return 0
    try:
        from ..mask import mask_any         # not needed by the other hooks, or while off
        if data.get('tool_name') in READ:
            fp = (data.get('tool_input') or {}).get('file_path') or ''
            if in_checkout(fp):
                return 0                       # credveil's own sources and test fixtures
        inv = config.load(required=False)
        known = inv.known_secrets() if inv else []
        new = _walk(resp, lambda s: mask_any(s, known))
        if new == resp:
            return 0
    except Exception:  # noqa: BLE001 - withhold what we can recognise, else fail open
        if not (isinstance(resp, dict) and 'stdout' in resp):
            return 0
        new = dict(resp, stdout='[credveil output net failed; output withheld]', stderr='')
    print(json.dumps({'hookSpecificOutput': {'hookEventName': data.get('hook_event_name', 'PostToolUse'),
                                             'updatedToolOutput': new}}))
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
