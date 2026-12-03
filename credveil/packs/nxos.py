"""Cisco NX-OS (Nexus): the keyword CLI rules, plus key chains, whose ids run past three digits."""
import re

from ..readonly import Commands
from . import Pack, fingerprints, register
from .keyword_cli import Lines as KeywordLines

KEY_CHAIN_RE = re.compile(r'^key chain \S')
KEY_ID_RE = re.compile(r'^\s+key \S+\s*$')


class Lines(KeywordLines):
    def __init__(self):
        super().__init__()
        self.key_chain = False

    def line(self, line, counts):
        if line[:1].strip():                # a statement at the left margin opens or ends the block
            self.key_chain = bool(KEY_CHAIN_RE.match(line))
        elif self.key_chain and KEY_ID_RE.match(line):
            return line                     # `key 1000` names a key, its value is the key-string
        return super().line(line, counts)


READ_ONLY = Commands(
    allow=('show', 'ping', 'ping6', 'traceroute', 'traceroute6', 'terminal length', 'terminal width'),
    deny=('show tech-support',),                                # can write its bundle to bootflash
    # not `sort`, `uniq`, `diff`, `sed`, `less`, `vsh`, `email`, `tee`: they write, run or send
    filters=frozenset({'include', 'exclude', 'begin', 'section', 'count', 'grep', 'egrep', 'head', 'last',
                       'no-more', 'json', 'json-pretty', 'xml', 'wc'}),
)

register(Pack(
    name='nxos',
    aliases=('nx-os', 'nexus'),
    line_masker=Lines,
    read_only=READ_ONLY,
    fingerprints=fingerprints(r'^!Command: show (?:running|startup)-config',
                              r'^!(?:Running|Startup) configuration last done at'),
))
