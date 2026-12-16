"""Guard decisions, independent of any agent harness. Each check returns a reason or None.

Two scopes:
  home  always on: credential files stay unread, $CREDVEIL_HOME stays unwritten and cannot be
        swapped for another inventory, and what the adapter locks (the live code, the settings
        that wire the hooks) stays unchanged. No inventory yet: only those locks hold, setup is free.
  full  while the skill is active, also: no direct ssh/plink/curl/… to an inventory device.

A seatbelt against an agent's mistake or a prompt injection, not a sandbox: a determined
workaround (an encoded command, a script file) gets past string matching.
"""
import fnmatch
import os
import re
import shlex
from dataclasses import dataclass, field

from . import config

TRANSPORT_CMDS = frozenset({
    'ssh', 'sshpass', 'plink', 'putty', 'pscp', 'psftp', 'scp', 'sftp', 'curl', 'wget', 'nc', 'ncat',
    'socat', 'telnet', 'openssl', 'autossh', 'mosh', 'sshfs', 'ssh-copy-id', 'ftp', 'lftp', 'tftp', 'snmpwalk', 'snmpget',
    'snmpgetnext', 'snmpbulkwalk', 'snmpbulkget', 'snmpset', 'snmptable', 'invoke-webrequest', 'invoke-restmethod', 'iwr', 'irm',
    'new-pssession', 'enter-pssession'})
WRAPPERS = frozenset({'sudo', 'env', 'exec', 'time', 'nohup', 'command', 'xargs', 'timeout', 'nice', 'ionice',
                      'setsid', 'stdbuf', 'watch', '&'})
# options that take a value, per wrapper: `sudo -u ops ssh`, but `sudo -n ssh`
VALUE_FLAGS = {'sudo': {'-u', '-g', '-h', '-p', '-C', '-D', '-R', '-T', '-U', '-r', '-t', '--user', '--group'},
               'env': {'-u', '-C', '--unset', '--chdir'}, 'timeout': {'-s', '-k', '--signal', '--kill-after'},
               'xargs': {'-I', '-P', '-n', '-L', '-a', '-E', '-d', '-s'}, 'nice': {'-n'}, 'ionice': {'-c', '-n'},
               'watch': {'-n'}, 'stdbuf': {'-i', '-o', '-e'}, 'exec': {'-a'}, 'time': {'-f', '-o'}}
INTERPRETERS = frozenset({'python', 'python3', 'py', 'node', 'perl', 'ruby', 'pwsh', 'powershell'})
LIBRARY_RE = re.compile(r'(?<![\w.-])(?:paramiko|netmiko|requests|urllib|http\.client|socket|'
                        r'Net\.WebClient|Net\.Sockets)(?![\w-])', re.I)
WRITE_CMDS = frozenset({
    'cp', 'mv', 'rm', 'ln', 'tee', 'touch', 'truncate', 'install', 'chmod', 'chown', 'dd', 'rsync',
    'set-content', 'add-content', 'out-file', 'new-item', 'remove-item', 'copy-item', 'move-item',
    'rename-item', 'sc', 'ac', 'ni', 'del', 'copy', 'move', 'ren'})
SED_INPLACE_RE = re.compile(r'(?<![\w-])(?:sed|perl)\s+(?:-\S*\s+)*-i')
HOME_VAR = 'credveil_home'
HEREDOC_RE = re.compile(r'<<-?\s*([\'"]?)(\w+)\1[^\n]*\n.*?(?:\n\s*\2\s*(?=\n|$)|\Z)', re.S)
QUOTED_RE = re.compile(r'"(?:[^"\\]|\\.)*"|\'[^\']*\'')
INLINE_ARG_RE = re.compile(r'(?:(?:^|\s)(?:-c|-Command|/c)|\b(?:ba|z|da|k)?sh\s+(?:-\w+\s+)*-[a-z]{1,3}c)\s+("(?:[^"\\]|\\.)*"|\'[^\']*\')', re.I)
SEGMENT_SPLIT_RE = re.compile(r'\|\||&&|(?<![&>])&(?![&>])|[|;\n`]|\$\(|\(|\)|\{|\}')


@dataclass
class Rules:
    home: str           # '' before there is an inventory
    protect: list       # normalized credential paths (files and creds/)
    hosts: list
    locked: list = field(default_factory=list)      # normalized paths that stay unwritten


def load(base=None, locked=()):
    inv = config.load(base, required=False)
    locked = list(dict.fromkeys(q for p in locked for q in (_literal(p), norm(p))))
    if inv is None:
        return Rules(home='', protect=[], hosts=[], locked=locked) if locked else None
    return Rules(home=norm(inv.home), protect=[norm(p) for p in inv.credential_files()], hosts=inv.hosts(),
                 locked=locked)


def norm(p):
    p = os.path.expanduser(p).replace('\\', '/')
    m = re.match(r'^/([a-zA-Z])/(.*)$', p)               # Git Bash /c/Users -> c:/Users
    if m and os.name == 'nt':
        p = f'{m.group(1)}:/{m.group(2)}'
    p = os.path.realpath(p).replace('\\', '/') if p else p
    return p.lower() if os.name == 'nt' else p


def _literal(p):
    """The path as it is spelled, a symlink not followed: replacing the link itself counts too."""
    p = os.path.abspath(os.path.expanduser(p)).replace('\\', '/')
    return p.lower() if os.name == 'nt' else p


# ---------------------------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------------------------
def _within(p, q):
    return p == q or p.startswith(q + '/')


def check_read(path, rules):
    p = norm(path)
    if any(_within(p, q) for q in rules.protect):
        return f'{path} is a protected credential path'
    return None


def check_search(path, rules):
    """A search root at or above a credential path would read it."""
    p = norm(path) if path else ''
    for q in rules.protect:
        if not p or _within(p, q) or _within(q, p):
            return f'searching {path or "."} would read the protected credential path {q}'
    return None


def check_write(path, rules):
    p = norm(path)
    if rules.home and _within(p, rules.home):
        return f'{path} is inside the credveil configuration ({rules.home}); the operator edits it'
    if any(_within(p, q) for q in rules.locked):
        return _locked_reason(path)
    return None


def _locked_reason(path):
    return (f'{path} is part of the installed guard (its live code, or the settings that wire it); change '
            f'credveil in another checkout, and Claude Code settings with the Edit tool')


# ---------------------------------------------------------------------------------------------
# Shell commands
# ---------------------------------------------------------------------------------------------
def _forms(p):
    """Spellings of a protected path likely to appear in a command line."""
    forms = {p}
    user_home = norm('~')
    if p.startswith(user_home + '/'):
        forms.add(p[len(user_home) + 1:])               # .config/credveil/... after ~/ or $HOME/
    base = p.rsplit('/', 1)[-1]
    if '.' in base and len(base) >= 6:                  # a distinctive file name on its own
        forms.add(base)
    return forms


def check_shell(cmd, rules, scope='full', cwd=''):
    """Credential paths anywhere in the command; config writes and CREDVEIL_HOME only where they
    act (command position, redirection targets), so prose that names them passes."""
    c = _paths(cmd)
    for p in rules.protect:
        for f in _forms(p):
            if f in c:
                return f'it references the protected credential path {f!r}'
    code = _code(cmd)
    if rules.home and _sets_home(code):
        return 'it sets CREDVEIL_HOME, which would point credveil at another inventory'
    if rules.home and _writes_home(code, rules.home):
        return f'it writes into the credveil configuration ({rules.home}); the operator edits it'
    why = _check_files(code, rules, cwd)
    if why:
        return why
    if scope == 'full' and opens_transport(cmd):
        for h in rules.hosts:
            if re.search(r'(?<![\w.-])' + re.escape(h) + r'(?![\w-]|\.\w)', cmd, re.I):
                return f'it opens a direct connection to inventory device {h}'
    return None


def _paths(text):
    c = re.sub(r'/+', '/', text.replace('\\', '/'))
    return c.lower() if os.name == 'nt' else c


def _code(cmd):
    """The command without heredoc bodies, unless one feeds an interpreter (then it is code)."""
    if any(w in INTERPRETERS for w in command_words(cmd)):
        return cmd
    return HEREDOC_RE.sub('<<HEREDOC\n', cmd)


def _segments(code):
    body = QUOTED_RE.sub('""', code)
    return [seg.split() for seg in SEGMENT_SPLIT_RE.split(body)]


def _sets_home(code, depth=0):
    if depth < 3 and any(_sets_home(m.group(1)[1:-1], depth + 1) for m in INLINE_ARG_RE.finditer(code)):
        return True
    # HOME moves the default inventory where the system does not name the home directory (Windows);
    # any other program may have its own HOME
    names = (HOME_VAR, 'home', 'userprofile') if runs_credveil(code) else (HOME_VAR,)
    starts = tuple(x for n in names for x in (n + '=', '$env:' + n))
    for toks in _segments(code):
        while toks and _word(toks[0]) in WRAPPERS | {'export', 'set', 'setx', 'declare', 'typeset'}:
            if toks[0].lower() in ('setx', 'set') and len(toks) > 1 and toks[1].lower() in names:
                return True
            toks = _after_options(toks)
        for t in toks:
            lt = t.lower()
            if lt.startswith(starts):
                return True
            if not re.match(r'^\$?[\w:]+=', t):
                break
    return False


def _after_options(toks):
    """What follows a wrapper (toks[0]) and its options, their values and a duration."""
    valued, toks = VALUE_FLAGS.get(_word(toks[0]), ()), toks[1:]
    while toks and (toks[0].startswith('-') or re.fullmatch(r'[\d.]+[smhd]?', toks[0])):
        toks = toks[2:] if toks[0] in valued else toks[1:]
    return toks


def _writes_home(code, home):
    forms = _forms(home)
    c = _paths(code)
    if not any(f in c for f in forms):
        return False
    for f in forms:                                   # redirection into the config directory
        if re.search(r'>{1,2}\s*["\']?[^\s"\'|;&]*' + re.escape(f), c):
            return True
    if SED_INPLACE_RE.search(code):
        return True
    words = command_words(code)
    # an interpreter touching the config directory: reads cannot be told from writes there
    return any(w in WRITE_CMDS or w in INTERPRETERS for w in words)


def _word(tok):
    w = tok.replace('\\', '/').rsplit('/', 1)[-1].lower()
    return w[:-4] if w.endswith('.exe') else w


def command_words(cmd, depth=0):
    """First word of every command segment; -c / -Command strings are checked recursively.

    Quoted text and heredoc bodies are dropped first, so prose naming a device never counts.
    """
    words = []
    if depth < 3:
        for m in INLINE_ARG_RE.finditer(cmd):
            words += command_words(m.group(1)[1:-1], depth + 1)
    body = HEREDOC_RE.sub('<<HEREDOC\n', cmd)
    # a quoted program path (PowerShell `& "C:/PuTTY/plink.exe"`) stays visible; other quoted text goes
    body = QUOTED_RE.sub(lambda m: m.group(0)[1:-1].replace(' ', '_')
                         if _word(m.group(0)[1:-1]) in TRANSPORT_CMDS else '""', body)
    for seg in SEGMENT_SPLIT_RE.split(body):
        toks = seg.split()
        while toks:
            if len(toks) >= 2 and toks[1] == '=' and toks[0].startswith('$'):
                del toks[:2]                       # PowerShell `$r = Invoke-RestMethod …`
            elif _word(toks[0]) in WRAPPERS:
                toks = _after_options(toks)
            elif re.match(r'^\$?\w+=', toks[0]) or _word(toks[0]) in LEADERS or toks[0].startswith('-') or toks[0].isdigit():
                toks.pop(0)
            else:
                break
        if toks:
            words.append(_word(toks[0]))
    return words


PYTHONS = frozenset({'python', 'python3', 'py'})
SHELLS = frozenset({'bash', 'sh', 'zsh', 'pwsh', 'powershell', 'cmd'})
# words that may stand before the command of a segment: variable setters and shell keywords
LEADERS = frozenset({'export', 'set', 'declare', 'typeset', 'local', 'if', 'then', 'else', 'elif', 'do', 'while',
                     'until', '!', '{'})
RUNNERS = PYTHONS | SHELLS | {'credveil', 'credveil.py'}
OPERATOR_RE = re.compile(r'[();<>|&]+')
ASSIGN_RE = re.compile(r'(\w+)=(.*)', re.S)
INLINE_FLAG_RE = re.compile(r'(?i)-[a-z]*c|-command|/c')        # `-c`, `-lc`, PowerShell, cmd
VARIABLE_RE = re.compile(r'\$\{?(\w+)\}?')


def runs_credveil(cmd, depth=0):
    """True where the command runs credveil: its entry point, `python …/credveil.py` (the path may
    come from a variable set in the same command) or `python -m credveil`, also behind `sh -c`.
    A path that is only named does not count: a commit message, `git add`, a prompt handed to
    another program, a variable nobody runs."""
    lex = shlex.shlex(HEREDOC_RE.sub('<<HEREDOC\n', cmd).replace('\n', ' ; '), posix=True, punctuation_chars=True)
    lex.whitespace_split, lex.escape = True, ''         # backslashes stay: Windows paths
    lex.commenters = ''                                 # a `#` is a word here: `$#`, a URL fragment
    try:
        tokens = list(lex)
    except ValueError:      # an unbalanced quote (an apostrophe in a comment): rather on than off
        words = command_words(cmd)
        return 'credveil' in words or (bool(PYTHONS.intersection(words)) and 'credveil.py' in cmd)
    env, seg = {}, []
    for tok in tokens + [';']:
        if not OPERATOR_RE.fullmatch(tok):
            seg.append(tok)
            continue
        if _segment_runs_credveil(seg, env, depth):
            return True
        seg = []
    return False


def _segment_runs_credveil(seg, env, depth):
    if len(seg) >= 3 and seg[1] == '=' and seg[0].startswith('$'):      # PowerShell `$N = "…"`
        env[seg[0][1:]] = seg[2]
        return False
    wrapped = False
    while seg:
        m = ASSIGN_RE.fullmatch(seg[0])
        if m:
            env[m.group(1)] = m.group(2)
        elif _word(seg[0]) in WRAPPERS:
            wrapped = True
        elif not (_word(seg[0]) in LEADERS or seg[0].startswith('-') or seg[0].isdigit()):
            break
        seg = seg[1:]
    if wrapped:         # `sudo -u ops python3 …`: an option's value may stand before the command
        seg = next((seg[i:] for i, t in enumerate(seg) if _word(t) in RUNNERS), seg)
    if not seg:
        return False
    word, args = _word(seg[0]), seg[1:]
    if word in ('credveil', 'credveil.py'):
        return True
    if word in SHELLS:
        return depth < 3 and any(INLINE_FLAG_RE.fullmatch(flag) and runs_credveil(arg, depth + 1)
                                 for flag, arg in zip(args, args[1:]))
    if word not in PYTHONS:
        return False
    if '-m' in args[:-1]:
        return args[args.index('-m') + 1].split('.')[0] == 'credveil'
    script = next((a for a in args if not a.startswith('-')), '')
    var = VARIABLE_RE.fullmatch(script)
    return _word(env.get(var.group(1), '') if var else script) == 'credveil.py'


# ---------------------------------------------------------------------------------------------
# What a command does to files: paths resolved (cd, ~, $HOME, globs), not only spelled
# ---------------------------------------------------------------------------------------------
LISTERS = frozenset({'ls', 'stat', 'du', 'echo', 'printf', 'test', '[', '[[', 'cd', 'pushd', 'dirname', 'basename',
                     'realpath', 'readlink', 'mkdir', 'git', 'credveil'})
GREPS = frozenset({'grep', 'egrep', 'fgrep', 'zgrep', 'ugrep'})
CODE_SEARCH = frozenset({'rg', 'ag', 'ack'})              # recursive by default, hidden directories skipped
FINDERS = frozenset({'find', 'fd', 'fdfind', 'get-childitem', 'gci'})
ARCHIVERS = frozenset({'tar', 'zip', '7z', 'rsync', 'bsdtar'})
TO_LAST = frozenset({'cp', 'ln', 'install', 'rsync', 'scp', 'copy', 'copy-item'})       # write their last argument
READS_FOUND_RE = re.compile(r'\s-(?:exec|execdir|ok|x|X|-exec|-exec-batch)\b|\bxargs\b|\b(?:get-content|gc|select-string)\b', re.I)
NAME_FLAG_RE = re.compile(r'(?:--include|--glob|-g|-name|-iname|-filter|-include)(?:=(.+))?')
GIT_WRITES = frozenset({'checkout', 'switch', 'reset', 'restore', 'apply', 'am', 'merge', 'rebase', 'revert', 'commit',
                        'cherry-pick', 'stash', 'clean', 'rm', 'mv', 'config', 'remote', 'filter-branch'})
INLINE_WRITE_RE = re.compile(r'open\([^)]*,\s*(?:mode=)?[\'"][^\'"]*[wax+]|\.write|write_(?:text|bytes)|unlink|rmtree|'
                             r'os\.(?:remove|rename|replace)|shutil\.|writeFile|set-content|out-file', re.I)


def _simple_commands(code, cwd, rules, depth=0):
    """(word, arguments, redirection targets, directory) of each simple command, `sh -c` and `$(…)`
    included. `cd` is followed. Unbalanced quoting gives nothing: the string checks remain."""
    text = HEREDOC_RE.sub('<<HEREDOC\n', code).replace('\\\n', ' ').replace('`', ' ; ').replace('\n', ' ; ')
    lex = shlex.shlex(text, posix=True, punctuation_chars=True)
    lex.whitespace_split, lex.escape, lex.commenters = True, '', ''
    try:
        tokens = list(lex)
    except ValueError:
        return
    seg, writes, redirect = [], [], ''
    for tok in tokens + [';']:
        if OPERATOR_RE.fullmatch(tok):
            if '<' in tok or '>' in tok:
                redirect = tok
                if seg and seg[-1].isdigit():            # `2>`
                    seg.pop()
                continue
            toks = seg
            while toks and (_word(toks[0]) in WRAPPERS | LEADERS or re.match(r'\$?\w+=', toks[0])):
                toks = _after_options(toks) if _word(toks[0]) in WRAPPERS else toks[1:]
            word = _word(toks[0]) if toks else ''
            if word in ('cd', 'pushd', 'set-location') and len(toks) > 1:
                cwd = _resolve(toks[1], cwd, rules)
            if toks or writes:
                yield word, toks[1:], writes, cwd
            if depth < 3:
                inner = [a for f, a in zip(toks[1:], toks[2:]) if word in SHELLS and INLINE_FLAG_RE.fullmatch(f)]
                inner += [t.split('$(', 1)[1].rstrip(')') for t in toks if '$(' in t]
                for sub in inner:
                    yield from _simple_commands(sub, cwd, rules, depth + 1)
            seg, writes, redirect = [], [], ''
        elif redirect:
            if '>' in redirect and not (redirect.endswith('&') and tok.isdigit()):
                writes.append(tok)
            elif redirect == '<':
                seg.append(tok)
            redirect = ''
        else:
            seg.append(tok)


def _resolve(tok, cwd, rules):
    """The absolute path a word stands for, its glob characters kept; '' where it is no path."""
    if tok.startswith('-') or '=' in tok:
        tok = tok.partition('=')[2]                     # `--file=x`, `of=x`
    t = tok.replace('\\', '/')
    t = re.sub(r'^\$\{?CREDVEIL_HOME\}?(?=/|$)|^\$env:CREDVEIL_HOME(?=/|$)', lambda m: rules.home, t, flags=re.I)
    t = re.sub(r'^(?:~|\$\{?HOME\}?|\$env:(?:USERPROFILE|HOME))(?=/|$)', lambda m: norm('~'), t, flags=re.I)
    if not t or len(t) > 1000 or '\n' in t or '\0' in t or t.startswith('$') or '://' in t:
        return ''
    if not (t.startswith('/') or re.match(r'[A-Za-z]:/', t)):
        if not cwd:
            return ''
        t = cwd + '/' + t
    parts = t.split('/')
    cut = next((i for i, p in enumerate(parts) if re.search(r'[*?\[{]', p)), len(parts))
    head = norm('/'.join(parts[:cut]) or '/')
    return '/'.join([head.rstrip('/')] + [p for p in parts[cut:] if p]) or '/'


def _relation(path, target):
    """'in' where the path (globs allowed) names the target or something below it, 'above' where it
    names a directory that holds the target, else ''."""
    if not path:
        return ''
    a, b = path.rstrip('/').split('/'), target.split('/')
    for x, y in zip(a, b):
        if x != y and not ('{' in x or fnmatch.fnmatchcase(y, x) and (x[0] == '.' or y[0] != '.')):
            return ''
    return 'in' if len(a) >= len(b) else 'above'


def _recursive(word, args, code):
    """Does the command read files below a directory it is given?"""
    short = ''.join(a[1:] for a in args if re.fullmatch(r'-[A-Za-z]+', a))
    if word in GREPS or word == 'diff':
        return 'r' in short or 'R' in short or '--recursive' in args or '--dereference-recursive' in args
    if word in ('cp', 'scp'):
        return bool(set('rRa') & set(short)) or '--recursive' in args or '--archive' in args
    if word == 'copy-item':
        return any(a.lower() == '-recurse' for a in args)
    if word in FINDERS:
        return bool(READS_FOUND_RE.search(code))
    return word in CODE_SEARCH or word in ARCHIVERS


def _name_filter_excludes(args, target):
    """`--include='*.md'`, `-name '*.py'`: true where no protected file has such a name."""
    globs = []
    for i, a in enumerate(args):
        m = NAME_FLAG_RE.fullmatch(a.lower() if a.startswith('-i') else a)
        if m:
            globs += [m.group(1)] if m.group(1) else args[i + 1:i + 2]
    if not globs or any(g.startswith('!') or '{' in g for g in globs) or '-o' in args or '-not' in args or '!' in args:
        return False
    try:
        names = os.listdir(target)
    except OSError:
        names = []
    names.append(target.rsplit('/', 1)[-1])
    return not any(fnmatch.fnmatch(n.lower(), g.rsplit('/', 1)[-1].lower()) for n in names for g in globs)


def _reads_protected(word, args, cwd, code, rules):
    if word in LISTERS:
        return None
    paths = [_resolve(a, cwd, rules) for a in args]
    recursive = _recursive(word, args, code)
    plain = [a for a in args if not a.startswith('-')]
    if recursive and word not in ARCHIVERS and len(plain) < (1 if word in FINDERS else 2):
        paths.append(cwd)                               # no directory named: it starts in this one
    hidden = any(a in ('--hidden', '--no-ignore', '--unrestricted') or re.fullmatch(r'-[a-z.]*(?:u|\.)[a-z.]*', a)
                 for a in args)
    for p in paths:
        for q in rules.protect:
            rel = _relation(p, q)
            if rel == 'in':
                return q
            if rel == 'above' and recursive and not _name_filter_excludes(args, q):
                if word in CODE_SEARCH and not hidden and '/.' in q[len(p.rstrip('/')):]:
                    continue                            # these skip dot directories below their root
                return q
    return None


def _written(word, args, writes, cwd, rules):
    """Paths this command creates, changes or removes."""
    out = list(writes)
    plain = [a for a in args if not a.startswith('-')]
    if word in TO_LAST:
        out += plain[-1:]
    elif word == 'dd':
        out += [a for a in args if a.startswith('of=')]
    elif word in WRITE_CMDS or word in ('sed', 'perl') and any(re.match(r'-[A-Za-z]*i|--in-place', a) for a in args):
        out += plain
    return [p for p in (_resolve(a, cwd, rules) for a in out) if p]


def _git_writes(args, cwd, rules):
    """The repository a `git` command changes, or ''."""
    while args[:1] and args[0].startswith('-'):
        if args[0] == '-C' and len(args) > 1:
            cwd = _resolve(args[1], cwd, rules)
        args = args[2:] if args[0] in ('-C', '-c') else args[1:]
    sub, rest = (args[0], args[1:]) if args else ('', [])
    if sub == 'config' and (set(rest) & {'--get', '--get-all', '--get-regexp', '--list', '-l'} or rest[:1] in (['get'], ['list'])
                            or len([a for a in rest if not a.startswith('-')]) == 1 and '--unset' not in rest):
        return ''
    if sub == 'remote' and rest[:1] in ([], ['-v'], ['-vv'], ['show'], ['get-url']) or sub == 'stash' and rest[:1] in (['list'], ['show']):
        return ''
    return cwd if sub in GIT_WRITES else ''


def _names(path, code):
    return any(re.search(re.escape(f) + r'(?![\w.-])', _paths(code)) for f in _forms(path))


def _check_files(code, rules, cwd):
    for word, args, writes, here in _simple_commands(code, norm(cwd) if cwd else '', rules):
        q = _reads_protected(word, args, here, code, rules)
        if q:
            return f'it would read the protected credential path {q}'
        changed = _written(word, args, writes, here, rules)
        if word == 'git':
            changed.append(_git_writes(args, here, rules))
        for p in changed:
            rels = [(q, _relation(p, q)) for q in [rules.home] * bool(rules.home) + rules.locked]
            # a directory above is at risk only where it is removed or moved as a whole
            hit = next((q for q, r in rels if r == 'in' or r == 'above' and word in ('rm', 'mv', 'remove-item', 'move-item')), None)
            if hit and hit == rules.home:
                return f'it writes into the credveil configuration ({rules.home}); the operator edits it'
            if hit:
                return _locked_reason(hit)
    if any(w in INTERPRETERS for w in command_words(code)) and INLINE_WRITE_RE.search(code):
        hit = next((q for q in rules.locked if _names(q, code)), None)
        if hit:
            return _locked_reason(hit)
    return None


def opens_transport(cmd):
    words = command_words(cmd)
    if any(w in TRANSPORT_CMDS for w in words):
        return True
    return any(w in INTERPRETERS for w in words) and bool(LIBRARY_RE.search(cmd))
