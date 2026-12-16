# credveil

**An inline credential guard for LLM agents that work on network devices.** credveil sits
between a coding agent (Claude Code and similar) and your firewalls, switches and routers, so the
agent can run diagnostics while passwords, keys and certificates stay out of the model's context.

**Design goal: best-effort, low friction.** Minimise what reaches a cloud LLM without getting in
the way of troubleshooting. It is a denylist, so it cannot guarantee that nothing leaks; a
secret that gets through is a bug, and so is a mask that hides diagnostic content. Both are
fixed the same way: a test case first, then the rule.

## How it works

- **The agent never holds a credential.** It addresses devices by alias. credveil reads the
  password or API token from files you created and hands them to `plink`/`ssh`/`curl` through
  files and environment, never command lines.
- **Every byte of output is masked before it is printed.** Vendor packs cover FortiOS,
  keyword-style CLIs (Cisco IOS/NX-OS, Aruba AOS-CX/AOS-S, HPE Comware, Arista, Junos), MikroTik
  RouterOS and generic shells/logs/JSON. Vendor-neutral rules sit on top of them: PEM and PuTTY
  keys, `ENC`, crypt hashes, auth headers, and long hex and base64 blobs. Credential families
  that need no context are masked wherever they appear: JWTs, platform tokens (GitHub, GitLab,
  Slack, Stripe, Google, AWS, OpenAI-style), password hashes (`$argon2…`, `pbkdf2_sha256$…`,
  `$scrypt…`, LDAP `{SSHA}`/`{MD5}`) with the scheme kept. Device output and exports also get
  URL-safe (base64url) blobs and the password in a URL's userinfo; the output net does not, it
  sees too much source code and prose.
- **Read-only unless you say otherwise.** For accounts with full rights: `credveil run` sends only
  commands from the device's list (`show`, `ping`, `get`, named `diagnose` reads) and refuses the
  whole batch otherwise, before connecting (exit 94). The inventory decides, and the agent cannot
  edit it. Lists exist for NX-OS, IOS/IOS-XE, AOS-CX and FortiOS; see [INSTALL.md](INSTALL.md) § 4.
- **Fail-closed.** If a known credential survives the masking rules, or masking throws, nothing is
  printed and credveil exits 90/91. `mask --alias` carries the same rule: a capture is withheld
  rather than printed if one of that device's credentials survives.
- **Diagnostics stay intact.** IP addresses, hostnames, MACs, serials, SPIs and user names pass,
  and so does what routing work reads: BGP communities, key ids, the state lines of routing,
  interface and VPN output. `tests/test_operational.py` pins that down per vendor.
- **Seatbelts for Claude Code**, three hooks in the user settings:
  - Always: credential files stay unread, the inventory unwritten, and the guard itself unchanged:
    the live checkout and credveil's hooks in the Claude Code settings.
  - From a session's first use of credveil: direct `ssh`/`curl` to inventory devices is blocked,
    and an output net masks secrets in the output of other tools (`cat`, `grep`, Read). Both hold
    through resume and for subagents.
  - The same turns on by itself when the agent connects to an inventory device directly (that call is
    refused) or a raw config export shows up in a tool's output (that output is already masked).
  - `/credveil off` and `/credveil on` switch the session; only the user can type it off.

  These hooks use string matching, not a sandbox: they protect against an agent's mistakes and
  prompt injection, not against a determined adversary. What they add to Claude Code's settings,
  and why each entry is harmless, is in [INSTALL.md](INSTALL.md) step 3.

## Commands

```bash
credveil status                                 # devices and what each still misses
credveil onboard fw1=192.0.2.14 --vendor fortios --user ro   # add devices (operator, in a terminal)
credveil list                                   # aliases, vendors, which pins/creds are set
credveil run <alias> -c 'get system status'     # SSH: one exec, commands in order
credveil run <alias> --vdom Branch < cmds.txt   # FortiOS: wrapped in config vdom / edit
credveil get <alias> /api/v2/monitor/system/status   # REST GET for vendors with a profile
credveil mask --vendor fortios export.conf > export.masked.conf   # without --vendor: by the header
credveil mask --alias fw1 capture.log > capture.masked.log  # adds that device's own credentials
credveil audit --vendor aos-cx raw.cfg          # what masking would change: counts and lines only
credveil hostkey <alias>                        # fingerprint to verify and pin
credveil vendors                                # vendor names and which have REST
```

`credveil` is `python3 scripts/credveil.py` from a clone, or the command `pipx install .`
gives you.

## Install

See **[INSTALL.md](INSTALL.md)**. It is written so you can point an agent at this repository
and ask it to wire credveil in.

## Layout

```
credveil/
  config.py            the inventory (one loader for CLI, guard and output net)
  cli.py               commands, fail-closed output
  mask/                one engine (blocks → vendor pack → vendor-neutral rules → known credentials),
                       one rule table in two tiers (generic.py: full, and the output net),
                       reusable tokenizers (syntax.py)
  packs/               one file per system: masking data, CLI context, REST profile
  connectors/          ssh (OpenSSH/plink), https (pinned curl)
  readonly.py          what a read-only device takes (the lists are in the packs)
  policy.py            guard decisions, harness-neutral
  adapters/            hook protocol per agent runtime (claude_code.py)
hooks/                 hook entry points
tests/                 unit tests; test_corpus.py holds output shapes with a secret that must go,
                       test_operational.py the routing and state output that must stay;
                       e2e_hooks.sh drives the hooks in a live Claude Code session (by hand)
scripts/               the CLI entry point; compare_masking.py, a revision against the working tree
```

Adding a vendor, an API or a shell: [docs/extending.md](docs/extending.md). Changing credveil
itself: [docs/developing.md](docs/developing.md).

## Known gaps

These are known. Each is open for the reason given; none is an oversight to work around.
Friction and misses seen in use are queued in [docs/false-positives.md](docs/false-positives.md).

**Masking**

| Gap | Why it is open | Meanwhile |
|---|---|---|
| A denylist cannot promise that nothing leaks: a secret in a form no rule knows passes. | Masking everything that is not known to be harmless would leave nothing to troubleshoot with. | The device's own credentials are checked on every output, and it is withheld if one survives. A miss becomes a test case, then a rule. |
| A device password shorter than 4 characters is not checked for in the output (6 in the output net); one of 4 or 5 characters only as a whole word. | Shorter values match ordinary output, and every such match withholds or masks it. | The vendor rules still mask it where the config states it. Use longer passwords for the accounts credveil logs in with. |
| Only FortiOS is verified on a live device (FortiGate 100F 7.4.13; paging and quoted pipes also on 7.6.9). The other vendors, and several commands in one SSH exec, are verified against synthetic output shapes. | No lab for them yet. | `credveil audit` on a raw capture shows what masking would touch, as counts and line numbers. |
| A piece of a config without its header (an excerpt, a `grep` hit, a paste) gets only the output net when it is read with another tool: plain-text passwords and PSKs in it pass. | The net also reads source code and prose, where a config grammar would mask ordinary words. | Read exports and excerpts through `credveil mask --vendor …`. |
| SNMP v1/v2c community names pass in `show` output and in Junos curly blocks. On FortiOS a `set name` line without its `config system snmp community` header passes (`show system snmp community \| grep name`), and so, by the code, do the `get` listing and the REST API's JSON (not checked on a device). | The word `community` cannot be told from a BGP community there, and routing output matters more than a secret this weak. | They are masked in SNMP config statements of keyword CLIs and RouterOS, and on FortiOS as `set name` under `config system snmp community`. |
| A pager line (`--More--`) can split a value, which is then masked only up to the split; what follows the pager is lost. | FortiOS pages even without a pty and has no per-session switch; `run` appends a `grep` that keeps the pager off there. Other CLIs take their own `terminal length 0`. | `run` exits 95 when it sees a pager line. A key block stays hidden across pager lines. |
| Several exports in one text (`cat fw.conf sw.cfg`) are masked with the rules of the first one recognised. | A pack is chosen once per text. | One file per call; `credveil mask a b` picks the pack per file. |
| The output net returns LF line endings when it masked something in CRLF text. | It works line by line; clean text comes back untouched. | A Read that shows `<masked…>` is not the file on disk: change such a file with Edit. |

**Read-only devices**

| Gap | Why it is open | Meanwhile |
|---|---|---|
| The list is enforced in `credveil run`. A program that imports credveil's SSH connector, or an edited credveil, gets past it; without the hooks the inventory is writable too. | Like the guard, it stops mistakes and prompt injection, not a determined adversary. | Where the device can do it, use an account with limited rights. |
| It reads the command, not the device: a CLI alias that hides a change behind a listed word passes. | credveil does not know the device's configuration. | Keep aliases that start with a listed word off the devices. |
| A listed command may still load a device (a huge `show`, a ping flood) or change session state (`diagnose sys session filter`, debug flow). | Bounding arguments per command is endless. Only the sniffer, the flow trace and `sys top` must name a count. The sniffer is listed at levels 1 and 4 only: the others print packet contents. | The playbook the agent follows; `--timeout`. |
| `\|`, `;`, `<`, `>` and backticks are refused inside quotes too (`include a\|b`). | Whether a device honours the quotes differs per system and version. | Two commands instead of one. |
| The lists and the NX-OS masking rules are verified against synthetic commands and output, not on a live Nexus, Catalyst or CX. | No lab for them yet. | A wrong refusal is fixed in the pack or with `allow`. |

**Guard and hooks (Claude Code)**

| Gap | Why it is open | Meanwhile |
|---|---|---|
| The guard reads the command line. An encoded command, a script file, or a device that is not in the inventory gets past it, and a script can read the credential files or change credveil's code: they belong to the same account as the agent. | It is a seatbelt against mistakes and prompt injection; a hard boundary needs a separate account for credveil, not a hook. | List every name that reaches a device under `[guard] hosts`. |
| The hooks fail open: without the clone, without Python or on a crash, calls pass unguarded. | A broken guard must not stop unrelated work on the machine. | `credveil status` says `guard: NOT ON`. Output through `credveil run/get/mask` is masked without any hook. |
| A failing command's output is masked only for the Bash tool, and not when the command has a top-level `exit` or `set -e`, times out or is interrupted. | Claude Code lets no hook rewrite a failed call. The workaround is an appended `echo`, which such a command never reaches. | Run what may print secrets through `credveil`. |
| A failing command in the **PowerShell tool** is not rewritten. | One appended line cannot capture PowerShell's exit state reliably, and it has not been tried on a Windows machine. | On Windows, Git Bash's Bash tool is covered. |
| While a session is on, every Bash call exits 0: the exit code is the last output line, a background task reports success, and a `PostToolUseFailure` hook of your own does not fire for Bash. | The price of the previous workaround. | `/credveil off` restores exit codes, together with the rest of the session guard. |
| A settings file is recognised only as `.claude/settings.json` or `settings.local.json`, the live code only at `~/.claude/skills/credveil` (and where that link leads). From the shell any write to the user settings is refused, harmless ones included. | Other places cannot be told from any other file; what a shell command would write cannot be read off it. | Change settings with the Edit tool: it passes while credveil's hooks stay as they are. |
| Tools outside Bash, PowerShell, Read and Grep are not masked: MCP terminals, Monitor, web fetches. The output of a background task read later is not verified. | Their output shapes differ per tool and none has been tested. | Device access through such a tool is not blocked either; use `credveil`. |
| A raw export turns a session on only by its header, in the first ten lines of the output. An export without one, an excerpt, a `grep` hit, or a first command that fails passes unmasked in a session that is not on. | Config lines further down are usually an example in a document, and turning on changes how Bash answers. Claude Code lets no hook rewrite a failed call. | `/credveil on` before working with excerpts; `credveil mask --vendor …`. |
| A session's first use is not noticed when credveil runs through a shell function, a command line kept in a variable, or a heredoc fed to `sh`. The session then keeps only the always-on guard. | Reading what a command runs has to stop somewhere; guessing wider turned sessions on that only named the script. | Invoking the skill or typing `/credveil on` always works. |
| The hook behaviour is verified on Claude Code 2.1.322, on Linux. Parts of it are not in its documentation: a hook changing a command without deciding its permission, and the permission check of the appended `echo`. | There is no other way to reach the output of a failed call. | If a release changes it, Bash calls of an on-session prompt or are refused; nothing leaks silently. `/credveil off` is the way out. |
| The hooks have not been run in a live session on Windows; only the unit tests and the onboarding run there in CI. | No Windows machine in the development loop. | INSTALL.md step 3 has the check to run. |
| Whether a session stays on after `/clear` is not verified; through resume it does. | `/clear` cannot be driven in a headless test. | Run `/credveil status` after a `/clear`. |
| A Read of a file inside a credveil checkout (the installed clone, a development clone, a worktree) skips the output net. | Its own sources and test fixtures are full of planted secret shapes; masking them would make the tool unreadable to the agent that maintains it. | A checkout is recognised by its file `credveil/adapters/claude_code.py`, which anyone can create: a seatbelt, like the rest. Keep nothing but the repository in such a directory. |
| A secret the user pastes into the chat has reached the provider. | Prompts are not filtered; the user would not see what was sent. | Rotate it. |

**Scope**

- REST: FortiOS only, GET only. Another vendor needs a pack with an `ApiProfile`.
- Hooks: Claude Code only. `policy.py` and the masking are harness-neutral, so another runtime
  needs one adapter; without hooks the CLI still masks everything that goes through it.
- Read-only lists: NX-OS, IOS/IOS-XE, AOS-CX, FortiOS. A device of another system takes only the
  phrases in its `allow`, or `read_only = false`.

## Tests

```bash
python3 -m unittest discover tests
```

No network and no real credentials: devices are faked, secrets in fixtures are planted.

## License

MIT, see [LICENSE](LICENSE).
