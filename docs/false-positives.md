# credveil — observed friction and misses

The queue for the next tuning pass. Friction counts as a bug: over-masking hides diagnostics,
and a needless block costs a call. Append an entry when you see one live. Name the layer, give
a **synthetic** example (never the real value), say what it cost and how it might be fixed. When
a corpus case and a rule close the entry, move it to *Closed* as one line.

Layers: `pack <name>` or `generic` (masking), `guard home|full` (PreToolUse), `outnet`
(PostToolUse), `cli` (tooling friction).

Gaps that are open by decision, with their reasons, are in `README.md` § Known gaps; this file is
for what was seen in use.

## Open

### `guard home` — a credential path named in a heredoc body blocks the command
- Writing a note whose text only mentions `~/.config/credveil/creds/fw1.pw` is refused; credential
  paths match anywhere in the command, prose included.
- Cost: one blocked call and a reworded note.
- Fix idea: drop heredoc bodies that feed no interpreter (`policy._code`) before the path match.

### `outnet` — a long PATH entry masked as `<masked:b64>`
- `which` printing a Windows `PATH`: the `/c/Program Files/.../...` entry became `<masked:b64>`.
- Cost: low, one unreadable directory name.
- Fix idea: no base64 match inside a `:`-separated path list.

### `generic` — an SSH key hash masked as `<hex:32>`
- `key-hash ssh-rsa 0123…` (IOS `ip ssh pubkey-chain`) loses its 32-hex hash to the long-hex backstop.
- Cost: low. It identifies a public key and is seldom compared by eye.
- Fix idea: `key-hash` among the public-id labels that exempt the value after them.

### `generic` — FortiOS session `hash=` masked as `<hex:32>`
- Seen in `diagnose sys session list`: `hash=0123…` (32 hex) becomes `<hex:32>`.
- Cost: low. It is a session-table hash and seldom needed.
- Fix idea: a FortiOS-pack exemption for `hash=` inside session-list lines. It is not added to
  the generic exemptions, because `hash` can also label a password hash elsewhere.

### `guard home` — a read-only script on `inventory.toml` is refused as a write
- `python -c "import tomllib; print(tomllib.load(open('<home>/inventory.toml','rb')))"`, printing
  non-secret keys, is refused with "it writes into the credveil configuration".
- By decision, not a miss: an interpreter that names `$CREDVEIL_HOME` cannot be told reading from
  writing by string matching (`policy._writes_home`), and an `open(…, 'w')` would look the same.
- Cost: one blocked call. What the script wanted is in `credveil list` (vendor, user, access, and
  the credential set by name since 2026-12-04); SKILL.md points there.

## Closed

- `guard` — review of 2026-12-16: credential files were reachable by a wildcard or a recursive command
  above them, `HOME=` swapped the inventory, the live code and the hooks' settings were writable, and
  `do ssh`, `bash -lc`, `sudo -u x ssh` and `snmpwalk` reached a device (`test_guard_files`).
- `cli` — `mask` without `--vendor` used only the generic rules, and UTF-16 input passed unmasked with
  exit 0 (`test_cli`).
- `ssh` — the user's `ControlMaster`/`ForwardAgent` applied, and a ProxyJump's password prompt got the
  device's password (`test_ssh_parity`).
- `readonly` — `show tech` passed where `show tech-support` is denied; FortiOS sniffer levels with
  packet contents were listed (`test_readonly`).
- packs — wrapped RouterOS lines and dotted parameters, FortiOS IKEv1 SA keys, webhooks, HTTP headers
  and the config error log, `enable password level`, 9800 `psk set-key`, NHRP, IS-IS, AOS-S
  `encrypted-key`, Comware `key authentication simple`; hex dumps with a text column (`test_corpus`).
- `generic`/`outnet` — a local path of 60+ characters without spaces
  (`C:/Users/<u>/AppData/Local/Temp/claude/s/<digits>/scratchpad/s7/x_static.out`) printed as
  `C:<masked:b64>_static.out`. A run of four or more `/` segments of at most three words each is
  a path, not base64 (`test_operational.LOCAL`; 200,000 random blobs, none taken for a path).
  The `PATH` entry above, with spaces in it, is not covered.
- `pack fortios` — SNMP v1/v2c community names passed in `show system snmp community` (a relay
  kept them out of its reply by hand). Reversed the earlier "not a secret" decision: `set name`
  directly under `config system snmp community` is masked, `config hosts` and BGP community lists
  stay (`test_corpus`).
- `ssh` — FortiOS paged `run` output after one page and `run` still exited 0 (`show firewall
  policy`, `get system status`, `get router info routing-table all`). FortiOS pages with and
  without a pty (`plink -T` measured); `get`/`show` now go out with `| grep -v credveil-unpaged`,
  which prints the same bytes unpaged (FortiGate 7.6.9; full output also on 7.4.13, with `--vdom`),
  and any pager line left makes `run` exit 95 (`test_cli`, `test_readonly.Run`). Not suffixed:
  `execute` (it rejects a pipe) and `diagnose` (`diagnose sys session list` came unpaged, 7.6.9).
- `readonly` — `| grep -i "a\|b"` on FortiOS was refused as a pipe into `b`. FortiGate 7.4.13 and
  7.6.9 keep a quoted `\|` in the argument (measured: the union of both greps), so the fortios
  list takes a quoted `|` with exactly one backslash before it (`quoted_pipes`; `test_readonly`).
  A bare quoted `|` (`"a|b"`) gave neither the union nor a literal match, so it stays refused.
  Other packs split as before. FortiAnalyzer/FortiManager share the pack but were not measured.
- `guard` — a session no longer turns on because a command names the credveil script (a path in
  a variable, a prompt for another program): `policy.runs_credveil` reads what is run
  (`test_claude_code.UseDetection`). Not seen as a run: the whole command line kept in a variable,
  a shell function around it, a heredoc fed to `sh`.
- `outnet` — a BEGIN line quoted in code or prose no longer hides what follows, and a key behind
  `grep` prefixes is hidden whole: one engine handles blocks for both tiers (`test_mask.OneEngine`).
- `outnet` — the output of a failing Bash command is masked while the session is on: `pre`
  appends an `echo` of the exit code (`test_switch_onboard`). The PowerShell tool is not covered.
- `pack cli` — BGP communities (`set community`, `match community`, `Community: …`), key ids
  (`key 1`), status prose (`No key configured`, `% Password required, …`) and Comware/IKE state
  tables pass unchanged; `community` is a secret word only in SNMP statements, and SNMP `show`
  output is let through (`test_operational`).
- `generic` — `ae0 ae1 ae2` is no hexdump: 4+ groups of one width (`test_operational`).
- `cli` — a login password stored in the config no longer withholds `show running-config`; the
  known-credential check runs after the rules, short values match as whole words (`test_cli`).
- `generic` — a 32-hex SAML user id in `xauthuser` no longer masks; identity keys skip the
  backstops (`test_mask.Identity`).
- `guard full` — a device name with "SSH" in a commit message no longer blocks; transports
  count only in command position (`test_claude_code.Guard`).
- `cli` — Git Bash's `/api/v2/…` path rewrite is undone by `get` itself (`test_cli`).
- `cli` — `mask` keeps the input's line endings, so `diff raw masked` stays clean (`test_cli`).
- `pack cli` — description lines, certificate serials and fingerprints, git SHAs and key
  lengths pass unchanged (`test_corpus.UNCHANGED`).
