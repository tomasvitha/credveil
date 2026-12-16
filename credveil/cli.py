"""credveil - masked, credential-free access to network devices for agents.

    credveil status [--session ID]                  guard state, and which devices are ready
    credveil onboard [ALIAS=HOST ...] [--vendor V] [--user U] [--creds NAME | --key-file F] [--port N]
                                                    add devices; the operator runs it in a terminal
    credveil list                                   devices in the inventory (no secrets)
    credveil run ALIAS [-c CMD ...] [--vdom V | --global] [--timeout S]
                                                    SSH; commands from -c or stdin, one exec
    credveil get ALIAS PATH [--vdom V] [-p k=v ...] REST GET (token from the inventory)
    credveil mask [--vendor V | --alias A] [FILE ...]  mask a file/stdin (exports, log dumps)
    credveil audit [--vendor V | --alias A] FILE ...   counts and line numbers only, never values
    credveil hostkey ALIAS                          the device's SSH host-key fingerprint
    credveil vendors                                known vendor names

The agent never sees a credential: credveil reads the password and token files named in the
inventory, hands them to plink/ssh/curl through files (not argv), and masks stdout and stderr
before printing. Fail-closed: if a known credential survives the masking rules, or masking
itself crashes, nothing of the output is printed.

Exit codes: the remote command's own code (run), 0 (get/mask/audit), or
  90  output withheld: a known credential survived masking
  91  output withheld: masking failed
  92  inventory or usage error
  93  transport error (client missing, timeout, curl failure incl. TLS pin mismatch)
  94  refused, nothing sent: a command outside the list of a read-only device
  95  output incomplete: the device paged it (`--More--`); the output is printed up to the pager
"""
import argparse
import codecs
import json
import os
import re
import sys
import tomllib

from . import config, connectors, onboard, packs, readonly, switch
from .mask import Masker, mask_json

EXIT_LEAK, EXIT_MASKFAIL, EXIT_USAGE, EXIT_TRANSPORT, EXIT_REFUSED, EXIT_PAGED = 90, 91, 92, 93, 94, 95
# a pager prompt at the start of a line: `--More--` (FortiOS, IOS, NX-OS), `---(more 45%)---` (Junos)
PAGER_RE = re.compile(r'^[\s\x08]*-{2,}\s*\(?more\b[^\n]*?-{2,}', re.I | re.M)


def emit(vendor, known, res, as_json=False):
    """Mask both streams; print them only if no known secret survives. Returns the exit code."""
    try:
        # The rules mask first, without the known credentials: one stored in the config
        # (`set passwd …`) is a secret like any other there. One that survives the rules was
        # echoed where no rule expects it, so nothing of the output is trusted.
        m, survived = Masker(vendor), Masker(vendor, known=known).leaks
        out = None
        if as_json:
            try:
                out = json.dumps(mask_json(json.loads(res.stdout), m), indent=2, ensure_ascii=False) + '\n'
            except ValueError:
                pass
        out = out if out is not None else m.text(res.stdout)
        me = Masker(vendor)
        err = me.text(res.stderr)
        m.counts.update(me.counts)      # one summary line for both streams
        leaks_out, leaks_err = survived(out), survived(err)
    except Exception as e:  # noqa: BLE001 - any failure means nothing is printed
        print(f'credveil: output withheld, masking failed ({type(e).__name__})', file=sys.stderr)
        return EXIT_MASKFAIL
    if leaks_out or leaks_err:
        print(f'credveil: output withheld - a known credential is in the output where no masking '
              f'rule covers it (stdout lines {leaks_out}, stderr lines {leaks_err}). Tell the '
              f'operator; do not retry around it.', file=sys.stderr)
        return EXIT_LEAK
    sys.stdout.write(out)
    sys.stdout.flush()
    if err.strip():
        sys.stderr.write(err if err.endswith('\n') else err + '\n')
    print(f'credveil: masked {m.summary()}', file=sys.stderr)
    return res.rc


def _context(a):
    return {k: v for k, v in (('vdom', getattr(a, 'vdom', None)), ('global', getattr(a, 'glob', False))) if v}


def cmd_run(a):
    inv = config.load()
    d = inv.device(a.alias)
    pack = packs.get(d['vendor'])
    cmds = a.c or [line for line in sys.stdin.read().splitlines() if line.strip()]
    if not cmds:
        raise config.UsageError('no commands (use -c or stdin)')
    ctx = _context(a)
    if ctx:
        if not pack.wrap_commands:
            raise config.UsageError(f'--vdom/--global do not apply to {pack.name} devices')
    readonly.check(d, pack, cmds, ctx)
    if pack.unpage:
        cmds = [pack.unpage(c) for c in cmds]
    if ctx:
        cmds = pack.wrap_commands(cmds, ctx)
    res = connectors.get('ssh').run(d, cmds, a.timeout)
    rc = emit(d['vendor'], inv.known_secrets(a.alias), res)
    if rc in (EXIT_LEAK, EXIT_MASKFAIL) or not PAGER_RE.search(res.stdout):
        return rc
    print('credveil: OUTPUT INCOMPLETE - the device paged it (--More--): what followed the pager was '
          'dropped, and a later command in the same run may be cut too. Narrow the command (a filter such '
          'as grep or include), send one command per run, or start the run with the session paging-off '
          'command where the list has one (`terminal length 0`, `no page`); on FortiOS paging off is a '
          "device change, the operator's call.", file=sys.stderr)
    return EXIT_PAGED if rc == 0 else rc


def cmd_get(a):
    inv = config.load()
    d = inv.device(a.alias)
    pack = packs.get(d['vendor'])
    if not pack.api:
        raise config.UsageError(f'credveil get: no REST profile for {pack.name} devices')
    https = connectors.get('https')
    url = https.build_url(d, pack.api, a.path, a.vdom, a.param)
    res = https.get(d, pack.api, url, a.timeout)
    return emit(d['vendor'], inv.known_secrets(a.alias), res, as_json=True)


def _decode(name, raw):
    """Text of a file, its line endings untouched. PowerShell's `>` writes UTF-16, in which no rule
    would find anything: decoded by its BOM, and refused where NUL bytes say it is something else."""
    for bom, enc in ((codecs.BOM_UTF32_LE, 'utf-32'), (codecs.BOM_UTF32_BE, 'utf-32'),
                     (codecs.BOM_UTF16_LE, 'utf-16'), (codecs.BOM_UTF16_BE, 'utf-16')):
        if raw.startswith(bom):
            return raw.decode(enc, 'replace')
    if b'\0' in raw:
        raise config.UsageError(f'{name}: holds NUL bytes (binary, or UTF-16 without a BOM), so masking would '
                                f'miss what is in it; convert it to UTF-8 first. Nothing was printed for it')
    return raw.decode('utf-8', 'replace')


def _read_inputs(files):
    """Raw text with its line endings untouched, so `mask` can give them back."""
    if not files:
        raw = sys.stdin.buffer.read() if hasattr(sys.stdin, 'buffer') else sys.stdin.read().encode()
        return [('<stdin>', _decode('<stdin>', raw))]
    out = []
    for f in files:
        with open(f, 'rb') as fh:
            out.append((f, _decode(f, fh.read())))
    return out


def _vendor_of(vendor, name, text):
    """The vendor asked for, else the one the text's own header names."""
    if vendor:
        return vendor
    found = packs.detect(text)
    print(f'credveil: {name}: ' + (f'recognised as {found.name}' if found else
          'system not recognised, only the generic rules were used: plain-text passwords of a device '
          'config pass them. Name the system with --vendor'), file=sys.stderr)
    return found.name if found else 'generic'


def _eol_of(text):
    """The input's own line ending, so `diff raw masked` shows only what masking changed."""
    crlf = text.count('\r\n')
    return '\r\n' if crlf and crlf * 2 >= text.count('\n') else '\n'


def _mask_target(a):
    """Vendor (None: read it from the text) and known credentials for `mask`/`audit`: `--alias` takes
    both from the inventory."""
    alias = getattr(a, 'alias', None)
    if not alias:
        return a.vendor, ()
    inv = config.load()
    d = inv.device(alias)
    missing = [k for k in ('password_file', 'token_file') if d.get(k) and not os.path.isfile(d[k])]
    if missing:         # masking without the credentials that were asked for is not fail-closed
        raise config.UsageError(f'{alias}: {", ".join(missing)} missing on disk')
    return a.vendor or d['vendor'], inv.known_secrets(alias)


def cmd_mask(a):
    vendor, known = _mask_target(a)
    rc = 0
    for name, text in _read_inputs(a.files):
        try:
            m = Masker(_vendor_of(vendor, name, text), known=known)
            masked = m.text(text)
            leaks = m.leaks(masked)      # a known credential that no rule and no encoding covered
        except Exception as e:  # noqa: BLE001 - any failure withholds this file
            print(f'credveil: {name}: withheld, masking failed ({type(e).__name__})', file=sys.stderr)
            rc = EXIT_MASKFAIL
            continue
        if leaks:
            print(f'credveil: {name}: withheld - a known credential survived masking '
                  f'(lines {_ranges(leaks)}). Report this as a masking bug.', file=sys.stderr)
            rc = EXIT_LEAK
            continue
        sys.stdout.write(masked.replace('\n', '\r\n') if _eol_of(text) == '\r\n' else masked)
    return rc


def cmd_audit(a):
    """Counts and line numbers only - safe to show an agent, meant for the operator's raw captures."""
    vendor, known = _mask_target(a)
    for name, text in _read_inputs(a.files):
        m = Masker(_vendor_of(vendor, name, text), known=known)
        lines = text.replace('\r\n', '\n').split('\n')
        changed = []
        for i, line in enumerate(lines, 1):
            before = sum(m.counts.values())
            outs = m.feed(line)
            if sum(m.counts.values()) != before or outs != [line]:
                changed.append(i)
        m.close()
        print(f'{name}: {len(lines)} lines, {len(changed)} touched; masked {m.summary()}')
        if changed:
            print('  touched lines: ' + _ranges(changed))
    return 0


def _ranges(nums):
    out, start, prev = [], None, None
    for n in nums + [None]:
        if start is None:
            start = prev = n
        elif n is not None and n == prev + 1:
            prev = n
        else:
            out.append(str(start) if start == prev else f'{start}-{prev}')
            start = prev = n
    return ', '.join(out[:200]) + (' …' if len(out) > 200 else '')


def _access(inv, alias):
    try:
        d = inv.device(alias)
    except (config.UsageError, ValueError) as e:
        return str(e)
    if not d['read_only']:
        return 'FULL ACCESS'
    return 'read-only' if packs.get(d['vendor']).read_only or d['allow'] else 'read-only, empty list'


def _cred_name(key, value):
    """`password_file=creds/<name>` names the credential set; its directory stays out, so the
    line carries no path the guard protects."""
    if key in config.CRED_KEYS:
        return f'{key}={os.path.splitext(os.path.basename(str(value)))[0]}'
    return key


def cmd_list(a):
    inv = config.load()
    for alias in sorted(inv.devices):
        d = inv.devices[alias]
        has = [_cred_name(k, d[k]) for k in ('password_file', 'token_file', 'key_file', 'hostkey', 'tls_pin')
               if d.get(k)]
        print(f'{alias:24} {d.get("vendor", "?"):10} {d.get("host", "?"):20} {d.get("user", "-"):16} '
              f'{_access(inv, alias):24} {",".join(has)}  {d.get("comment", "")}')
    return 0


def _missing(inv, alias):
    """What still keeps a device from connecting. File presence only, never content."""
    d = inv.device(alias)
    out = [f'{k} missing on disk' for k in config.CRED_KEYS if d.get(k) and not os.path.isfile(d[k])]
    if not any(d.get(k) for k in ('password_file', 'key_file')):
        out.append('no SSH credential')
    return out + connectors.get('ssh').missing_pin(d)


def cmd_status(a):
    if a.session:
        print(switch.describe(a.session))
    inv = config.load(required=False)
    if inv is None or not inv.devices:
        print('devices: none yet (add with `credveil onboard`)')
        return 0
    for alias in sorted(inv.devices):
        try:
            missing, access = _missing(inv, alias), f'  ({_access(inv, alias)})'
        except (config.UsageError, ValueError) as e:
            missing, access = [str(e)], ''
        print(f'  {alias:24} {inv.devices[alias].get("host", "?"):20} {"; ".join(missing) or "ready"}{access}')
    return 0


def cmd_onboard(a):
    return onboard.run(a.devices, a.vendor, a.user, a.port, a.key_file, a.creds)


def cmd_hostkey(a):
    d = config.load().device(a.alias)
    key = connectors.get('ssh').scan(d)
    if not key:
        print('credveil: no host key fingerprint found', file=sys.stderr)
        return EXIT_TRANSPORT
    print(f'{key[1]}  {key[0]}')
    print(f'Verify out of band, then pin it in the inventory: hostkey = "{key[1]}"', file=sys.stderr)
    return 0


def cmd_vendors(a):
    for p in sorted(packs.all_packs(), key=lambda p: p.name):
        print(f'{p.name:10} {", ".join(sorted(p.aliases))}' + ('   [REST]' if p.api else '') +
              ('   [read-only list]' if p.read_only else ''))
    return 0


def parser():
    ap = argparse.ArgumentParser(prog='credveil', description=__doc__.split('\n')[0])
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('list')
    sub.add_parser('status').add_argument('--session')
    o = sub.add_parser('onboard')
    o.add_argument('devices', nargs='*', metavar='ALIAS=HOST')
    o.add_argument('--vendor')
    o.add_argument('--user')
    o.add_argument('--port', type=int, default=22)
    k = o.add_mutually_exclusive_group()
    k.add_argument('--creds', metavar='NAME', help='credential file name shared by these devices')
    k.add_argument('--key-file')
    sub.add_parser('vendors')
    r = sub.add_parser('run')
    r.add_argument('alias')
    r.add_argument('-c', action='append', metavar='CMD')
    g = r.add_mutually_exclusive_group()
    g.add_argument('--vdom')
    g.add_argument('--global', dest='glob', action='store_true')
    r.add_argument('--timeout', type=int, default=120)
    t = sub.add_parser('get')
    t.add_argument('alias')
    t.add_argument('path')
    t.add_argument('--vdom')
    t.add_argument('-p', '--param', action='append', metavar='K=V')
    t.add_argument('--timeout', type=int, default=60)
    for name in ('mask', 'audit'):
        x = sub.add_parser(name)
        x.add_argument('--vendor', default=None)
        x.add_argument('--alias', help='take the vendor and the credentials from this device')
        x.add_argument('files', nargs='*' if name == 'mask' else '+')
    sub.add_parser('hostkey').add_argument('alias')
    return ap


COMMANDS = {'list': cmd_list, 'run': cmd_run, 'get': cmd_get, 'mask': cmd_mask, 'audit': cmd_audit,
            'hostkey': cmd_hostkey, 'vendors': cmd_vendors, 'status': cmd_status,
            'onboard': cmd_onboard}


def main(argv=None):
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, 'reconfigure'):   # no newline translation on any OS: run/get print LF
            s.reconfigure(encoding='utf-8', errors='replace', newline='\n')
    a = parser().parse_args(argv)
    try:
        return COMMANDS[a.cmd](a)
    except (KeyboardInterrupt, EOFError):
        print('\ncredveil: cancelled', file=sys.stderr)
        return EXIT_USAGE
    except readonly.Refused as e:
        print(f'credveil: {e}', file=sys.stderr)
        return EXIT_REFUSED
    except connectors.TransportError as e:
        print(f'credveil: {e}', file=sys.stderr)
        return EXIT_TRANSPORT
    except (config.UsageError, ValueError, OSError, tomllib.TOMLDecodeError) as e:
        detail = e.filename if isinstance(e, FileNotFoundError) and e.filename else e
        print(f'credveil: {detail}', file=sys.stderr)
        return EXIT_USAGE
