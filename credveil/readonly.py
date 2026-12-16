r"""Read-only devices: `credveil run` sends nothing but commands from the pack's list.

For an account that may write where the agent must not. A device is read-only unless the operator
puts `read_only = false` into the inventory, which the agent cannot edit. The pack names the
commands (`Pack.read_only`), the operator can add phrases per device (`allow = [...]`); a system
without a list takes only those.

A phrase is compared word by word from the start of the command, so `show` covers `show version`
and not `showtech`; abbreviations do not count. What would turn a permitted command into another
one is refused wherever it stands, quotes included: a second command (`;`, a line break),
redirection, a pipe into anything but a listed filter. A pack whose CLI keeps a quoted `\|` inside
the argument (`quoted_pipes`) may have one in a filter's argument, the alternation of grep; the
quoting must then be plain: balanced, no escaped quote, no quoted `|` before the first pipe, and
inside quotes no `|` without exactly one backslash before it.
"""
import re
from dataclasses import dataclass

from .config import UsageError

FORBIDDEN = ';<>`'
# no list, so nothing is known of the grammar: what substitutes or chains in shells and scripts too
FORBIDDEN_UNKNOWN = FORBIDDEN + '|&$(){}[]'


@dataclass(frozen=True)
class Commands:
    """One system's read-only commands. `allow` and `deny` hold phrases ('show', 'get router info')
    or compiled patterns, which must match the whole command."""
    allow: tuple
    deny: tuple = ()                # exceptions inside `allow`; the operator's own phrases go first
    filters: frozenset = frozenset()
    quoted_pipes: bool = False      # the CLI does not split at a `\|` inside quotes (verified per system)


class Refused(Exception):
    """A command that is not on the list of a read-only device (exit 94)."""


def _split_pipes(cmd):
    """The command split at the pipes outside quotes, or None when the quoting is not plain."""
    parts, cur, quote = [], '', None
    for i, c in enumerate(cmd):
        if c == '\\' and cmd[i + 1:i + 2] in ('"', "'"):
            return None                     # whether `\"` ends the quote differs between CLIs
        if quote:
            # only `\|` was measured as kept; a bare or `\\|` quoted pipe behaves otherwise
            if c == '|' and not (cur.endswith('\\') and not cur.endswith('\\\\')):
                return None
            quote = None if c == quote else quote
        elif c in '"\'':
            quote = c
        elif c == '|':
            parts.append(cur)
            cur = ''
            continue
        cur += c
    if quote or '|' in (parts[0] if parts else cur):
        return None
    return parts + [cur]


def _matches(rule, words, cmd):
    if isinstance(rule, re.Pattern):
        return bool(rule.fullmatch(cmd))
    r = rule.lower().split()
    return words[:len(r)] == r


def _denied(rule, words, cmd):
    """A deny phrase holds for its abbreviations too: the device takes `show tech` for `show tech-support`."""
    if isinstance(rule, re.Pattern):
        return bool(rule.fullmatch(cmd))
    r = rule.lower().split()
    return len(words) >= len(r) and all(a.startswith(w) or w.startswith(a) for a, w in zip(r, words))


def reason(cmd, commands, extra=()):
    """Why this command must not be sent, or None."""
    if not cmd.isprintable():
        return 'it holds a line break or another control character'
    bad = [c for c in (FORBIDDEN if commands else FORBIDDEN_UNKNOWN) if c in cmd]
    if bad:
        return f'it holds {" ".join(bad)} (one plain command only, also inside quotes)'
    if commands and commands.quoted_pipes:
        parts = _split_pipes(cmd)
        if parts is None:
            return ('its quoting is not plain (an unbalanced or escaped quote, a quoted | before the filter, '
                    'or a quoted | without one \\ before it)')
    else:
        parts = cmd.split('|')
    head, *filters = parts
    for f in filters:
        name = (f.split() or [''])[0].lower()
        if name not in commands.filters:
            return f'`| {name}` is not a listed filter' + (
                f' ({", ".join(sorted(commands.filters))})' if commands.filters else '')
    head = ' '.join(head.split())
    words = head.lower().split()
    if not words:
        return 'it is empty'
    if any(_matches(p, words, head) for p in extra):
        return None
    if commands and any(_denied(r, words, head) for r in commands.deny):
        return 'it is an exception: it writes a file or loads the device'
    if commands and any(_matches(r, words, head) for r in commands.allow):
        return None
    return 'it is not on the list'


def _listing(commands, extra, cmds):
    """The list as far as the refused commands need it: their branch in full, other branches by name."""
    rules = [r if isinstance(r, str) else r.pattern for r in (commands.allow if commands else ())] + list(extra)
    first = {c.split()[0].lower() for c in cmds if c.split()}
    branches = dict.fromkeys(r if r.split()[0] in first else ' '.join(r.split()[:1]) for r in rules)
    return ', '.join(branches) or 'nothing'


def check(d, pack, cmds, context=None):
    """Raise Refused unless every command may go to this device. Call it before the pack wraps them."""
    if not d['read_only']:
        return
    vdom = (context or {}).get('vdom')
    if vdom and vdom not in d['vdoms']:
        raise Refused(
            f'refused, nothing was sent: {d["alias"]} is read-only and vdom {vdom!r} is not in its `vdoms` '
            f'({", ".join(d["vdoms"]) or "none listed"}). Entering one that does not exist creates it, so '
            f'the operator lists them in inventory.toml: vdoms = ["root", ...]')
    bad = [(c, why) for c in cmds if (why := reason(c, pack.read_only, d['allow']))]
    if bad:
        raise Refused(
            f'refused, nothing was sent: {d["alias"]} is read-only\n' +
            ''.join(f'  {c!r}: {why}\n' for c, why in bad) +
            f'On the list for {pack.name}: {_listing(pack.read_only, d["allow"], [c for c, _ in bad])} (words in full). More is the '
            f'operator\'s decision in inventory.toml: allow = ["..."] or read_only = false. Ask, do not '
            f'work around it.')


def settings(d):
    """The device's read-only settings, checked: a value that is not what it should be is an error,
    never a writable device."""
    ro = d.get('read_only', True)
    if not isinstance(ro, bool):
        raise UsageError(f'device {d["alias"]!r}: read_only must be true or false')
    out = {'read_only': ro}
    for k in ('allow', 'vdoms'):
        v = d.get(k, [])
        if not isinstance(v, list) or not all(isinstance(x, str) and x.strip() for x in v):
            raise UsageError(f'device {d["alias"]!r}: {k} must be a list of non-empty strings')
        out[k] = v
    return out
