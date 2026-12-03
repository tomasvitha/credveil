#!/usr/bin/env python3
"""Old against new: what a change to the masking does to every string the tests know.

    python3 scripts/compare_masking.py [REF]        REF defaults to origin/main

Runs every vendor pack and the output net of REF and of the working tree over the strings of
the test modules and over block shapes written to be awkward (a key behind grep prefixes, a
BEGIN line quoted in code, a pager line inside a key), and prints every difference.

A loosened rule shows here as `now printed`: pieces of the input that REF hid and the working
tree prints. No test fails for that unless the corpus happens to hold the shape, so read each
difference before the commit and turn the ones that matter into corpus cases. The exit code is
always 0: this reports, the judgement is the reader's.
"""
import base64
import difflib
import importlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
VENDORS = ('generic', 'cli', 'nxos', 'fortios', 'routeros')
TEST_MODULES = ('test_mask', 'test_corpus', 'test_operational', 'test_families', 'test_must_stay',
                'test_cli', 'test_claude_code')


def dump(root):
    """Child process: mask the inputs on stdin with the credveil found under root."""
    sys.path.insert(0, root)
    from credveil.mask import Masker, net_mask
    out = {}
    for name, text in json.load(sys.stdin).items():
        out[name] = {'net': net_mask(text)}
        for vendor in VENDORS:
            out[name][vendor] = Masker(vendor).text(text)
    json.dump(out, sys.stdout)


def test_strings():
    """Every string constant of the test modules, nested ones included."""
    sys.path.insert(0, os.path.join(ROOT, 'tests'))
    found = {}

    def walk(obj, where, depth=0):
        if isinstance(obj, str):
            if len(obj) > 3:
                found.setdefault(obj, where)
        elif isinstance(obj, dict) and depth < 6:
            for v in obj.values():
                walk(v, where, depth + 1)
        elif isinstance(obj, (list, tuple, set, frozenset)) and depth < 6:
            for v in obj:
                walk(v, where, depth + 1)

    for name in TEST_MODULES:
        mod = importlib.import_module(name)
        for key, value in vars(mod).items():
            if key.startswith('__') or callable(value) and not isinstance(value, type):
                continue
            if isinstance(value, type):
                for k, v in vars(value).items():
                    if not k.startswith('__') and not callable(v):
                        walk(v, f'{name}.{key}.{k}')
            elif not isinstance(value, type(sys)):
                walk(value, f'{name}.{key}')
    return {f'{where} #{i}': text for i, (text, where) in enumerate(found.items())}


def block_shapes():
    """Multi-line secrets in the shapes that tools and pagers leave them in. Synthetic."""
    body = [base64.b64encode(bytes(range(i, i + 48))).decode() for i in range(4)]
    last = 'AbCdEfGh1234'
    begin, end = '-----BEGIN RSA ' + 'PRIVATE KEY-----', '-----END RSA ' + 'PRIVATE KEY-----'
    cert, cert_end = '-----BEGIN ' + 'CERTIFICATE-----', '-----END ' + 'CERTIFICATE-----'
    ppk = 'Private-' + 'Lines: 2'
    key = [begin, *body, last, end]
    return {
        'key': '\n'.join(['x', *key, 'y']) + '\n',
        'key, CRLF': '\r\n'.join(['x', *key, 'y']) + '\r\n',
        'key with headers': '\n'.join([begin, 'Proc-Type: 4,ENCRYPTED', 'DEK-Info: AES-128-CBC,0123456789ABCDEF', '',
                                       *body, last, end]) + '\n',
        'key behind grep prefixes': '\n'.join(f'k.pem:{i}:{line}' for i, line in enumerate(key + ['done'], 1)) + '\n',
        'key with a pager line inside': '\n'.join(['x', begin, *body[:2], '--More--', *body[2:], last, end, 'y']) + '\n',
        'key cut off, output goes on': '\n'.join(['x', begin, *body[:2], 'next line of output', 'and more']) + '\n',
        'key cut off inside a config': '\n'.join([f'        set private-key "{begin}', *body[:2], '    next', 'end',
                                                  'config system global', '    set hostname "fw1"', 'end']) + '\n',
        'key on one line': f'key {begin}{"".join(body)}{end} end\n',
        'key in a JSON string': '{"private_key": "' + '\\n'.join(key) + '\\n", "mail": "a@b"}\n',
        'key in a JSON string, cut off': '{"private_key": "' + '\\n'.join(key[:3]) + '\n',
        'BEGIN quoted in code': f'if line.startswith("{begin}"):\n    return MASK\nnext line\n',
        'BEGIN quoted in prose': f'A key file starts with\n{begin}\nand then holds the body.\n',
        'BEGIN at the end of the text': f'the marker is {begin}',
        'certificate': '\n'.join(['x', cert, *body, cert_end, 'y']) + '\n',
        'PGP private key': '\n'.join(['-----BEGIN PGP ' + 'PRIVATE KEY BLOCK-----', 'Version: GnuPG v2', '', *body,
                                      '=AbCd', '-----END PGP ' + 'PRIVATE KEY BLOCK-----', 'after']) + '\n',
        'PuTTY key': '\n'.join(['Public-Lines: 1', body[0], ppk, body[1], last, 'Private-MAC: 0011', 'after']) + '\n',
        'PuTTY key behind grep prefixes': f'k.ppk:7:{ppk}\nk.ppk:8:{body[1]}\nk.ppk:9:{last}\nk.ppk:10:x\n',
        'PuTTY key in a JSON string': '{"ppk": "' + ppk + f'\\n{body[1]}\\n{last}\\nPrivate-MAC: 0011"}}\n',
        'hexdump with a short last line': '0x0000:  4500 003c 1c46 4000 4006 b1e6 ac10 0a63\n0x0010:  ac10 0a0c ab12\n',
        'ENC, short and long': 'set password ENC AbCd1234EfGh\nset password ENC AbCd1234EfGhAbCd1234EfGhAbCd\n'
                               'the ENC algorithm is used\n',
        'hash shapes': 'echo $1$2 $5$x\nroot:$6$saltsalt$' + 'Q' * 43 + ':19000\n$9$abcdefghij-kl\n'
                       '$c$3$AbCdEfGh1234==\npassword 5 $1$abcd$' + 'x' * 22 + '\n',
    }


def run_dump(root, inputs):
    p = subprocess.run([sys.executable, '-I', os.path.realpath(__file__), '--dump', root],
                       input=json.dumps(inputs), capture_output=True, text=True, encoding='utf-8')
    if p.returncode:
        sys.exit(f'masking with {root} failed:\n{p.stderr[-2000:]}')
    return json.loads(p.stdout)


def now_printed(text, old, new):
    """Pieces of the input that the old output hid and the new one shows."""
    seen, out = set(), []
    for tok in re.findall(r'\S{6,}', text):
        if tok not in seen and tok in new and tok not in old:
            seen.add(tok)
            out.append(tok)
    return out


def main(argv):
    if argv[:1] == ['--dump']:
        return dump(argv[1])
    ref = argv[0] if argv else 'origin/main'
    archive = subprocess.run(['git', '-C', ROOT, 'archive', '--format=zip', ref, 'credveil'], capture_output=True)
    if archive.returncode:
        sys.exit(f'cannot read {ref}: {archive.stderr.decode(errors="replace").strip()}')
    inputs = {**test_strings(), **{f'shape: {k}': v for k, v in block_shapes().items()}}
    with tempfile.TemporaryDirectory(prefix='credveil-ref-') as old_root:
        zipfile.ZipFile(io.BytesIO(archive.stdout)).extractall(old_root)
        old, new = run_dump(old_root, inputs), run_dump(ROOT, inputs)
    differing = less = 0
    for name in inputs:
        for mode in ('net', *VENDORS):
            a, b = old[name][mode], new[name][mode]
            if a == b:
                continue
            differing += 1
            shown = now_printed(inputs[name], a, b)
            less += bool(shown)
            print(f'== {name} | {mode}')
            if shown:
                print('   now printed: ' + '  '.join(s[:60] for s in shown[:4]) + (' …' if len(shown) > 4 else ''))
            for line in difflib.unified_diff(a.splitlines(), b.splitlines(), ref, 'working tree', lineterm='', n=0):
                if not line.startswith(('---', '+++', '@@')):
                    print('   ' + line[:200])
    print(f'{len(inputs)} inputs x {len(VENDORS) + 1} modes against {ref}: {differing} differences, '
          f'{less} of them print something {ref} hid')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
