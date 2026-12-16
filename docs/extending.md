# Extending credveil

Everything about one system lives in one file under `credveil/packs/`. A module there
registers a `Pack` at import and is discovered automatically, so the engine, the CLI and the
hooks need no change.

## A new pack

```python
# credveil/packs/zabbix.py
from ..mask.syntax import AssignRules
from . import ApiProfile, Pack, fingerprints, register

PARAMS = AssignRules(keys=frozenset({'password', 'tls_psk', 'snmpv3_authpassphrase'}),
                     suffixes=('_passphrase', '_psk'), separators='=:')


class Lines:                      # one instance per output stream; keep per-stream state here
    def line(self, line, counts):
        return PARAMS.mask(line, counts)


register(Pack(
    name='zabbix', aliases=('zbx',),
    line_masker=Lines,
    json_secret_keys=PARAMS.keys,                      # masks these keys in REST JSON bodies
    fingerprints=fingerprints(r'^# Zabbix'),           # optional: lets the output net recognise raw dumps
    api=ApiProfile(prefixes=('/api/',), auth_header='Authorization', auth_scheme='Bearer'),
))
```

## A read-only list

`read_only=Commands(allow=…, deny=…, filters=…)` on the pack (`credveil/readonly.py`) says what a
read-only device takes. `allow` holds phrases, or a compiled pattern that must match the whole
command where arguments matter (`diagnose sniffer packet …` with a count and a level that prints no payload). List a branch such as
`show` whole only when nothing in it writes; otherwise list its commands. `filters` are the pipe
targets that neither write, send nor run anything. Cases go into `tests/test_readonly.py`, the
refused ones first. Systems that share masking and differ in commands get a pack each (`ios`,
`aos-cx`).

## A vendor-neutral rule

A form that is a secret whatever the system (a token family, a hash scheme) is one row in the
table in `credveil/mask/generic.py`: category, pattern, replacement, and the tiers it runs in.
`FULL` is device output behind a vendor pack; `NET` is the output net, which also reads source
code and documentation, so a row for it needs enough structure to rule those out (add a second,
stricter row when the loose one fits device output only). `hints` are substrings without which
the pattern is not tried. One engine (`mask/engine.py`) runs both tiers and holds the multi-line
blocks (PEM, PuTTY keys), so they behave the same in both.

Every pack gets the vendor-neutral rules on top: PEM and PuTTY keys, `ENC`, crypt hashes,
auth headers, JSON `"key": "value"` pairs with secret-looking keys, credential families (JWTs,
platform tokens, password hashes, URL userinfo), long hex and base64/base64url blobs, and the
known credentials.

## Building blocks (`credveil/mask/syntax.py`)

| Block | For | Data you give it |
|---|---|---|
| `KeywordRules` | `keyword [type] value` CLIs | secret words, type tokens, `not_after`, `needs_next`, `after_prefix`, `id_words`, `not_values` (status prose), free-text line prefixes |
| `AssignRules` | `key=value`, `key: value` | key names, suffixes, substrings, exceptions, separators |
| `TableMasker` | aligned tables with a secret column | column titles |
| `RegexRule` | one positional form nothing else expresses | a pattern and the group to mask |

A pack that needs per-line state, like a config path or a menu, keeps it in its `Lines`
object (see `fortios.py`, `routeros.py`). CLI context such as `--vdom` is a `wrap_commands`
function on the pack.

## Tests come first

Operational output that must come out byte-identical (routing, interface and state tables) goes
into `tests/test_operational.py`; write it before the secret words, because a keyword such as
`key` or `community` also appears in every `show` output. Add the output shape with a secret to
`tests/test_corpus.py`. Write the secret that must go into `LEAKS`
and the diagnostic text that must stay into `keep`; a harmless line that must come out
byte-identical goes into `UNCHANGED`. Use synthetic values and the real command's shape, and
name the command in `source`. Then write the rule, and run `python3 -m unittest discover tests`.

## Another agent runtime

`credveil.packs.is_export` (a raw export's header: turns a session on), `credveil.policy` (guard decisions, and `runs_credveil` for the session's first use),
`credveil.switch` (the per-session state) and `credveil.mask.mask_any` (output net) know nothing
about hooks. A new runtime needs one module next to `credveil/adapters/claude_code.py`: it
reads the runtime's hook payload, maps its tool names to shell/read/search/write, and answers
in that runtime's protocol. What the Claude Code adapter had to work around (a failed call cannot
be rewritten, a changed command is checked for permission again) is in its docstring.
