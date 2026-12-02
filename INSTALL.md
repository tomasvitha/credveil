# Installing credveil

Written for the agent (or person) wiring credveil into a machine. An agent does steps 1 and 3;
step 2 (devices) is the operator's, with a command the agent fills in. Each step ends with a check.

Requirements: Python 3.11+ (standard library only), `git`, `curl`, OpenSSH (Linux/macOS) or
PuTTY `plink` ≥ 0.75 (Windows; Git Bash provides `bash` for the hooks). Linux and macOS:
`python3`; Windows: `python`.

## 1. Clone as a Claude Code skill

```bash
git clone https://github.com/tomasvitha/credveil ~/.claude/skills/credveil
```

Elsewhere works too (a symlink into `~/.claude/skills/`, or a project's `.claude/skills/`); the
hooks in step 3 name the path, so adjust it there.

**Check:** `python3 ~/.claude/skills/credveil/scripts/credveil.py vendors` lists vendors, and
`cd ~/.claude/skills/credveil && python3 -m unittest discover tests` ends with `OK`.

## 2. Add devices (operator)

The agent fills in this command, the operator runs it in their own terminal (Windows: PowerShell):

```bash
python3 ~/.claude/skills/credveil/scripts/credveil.py onboard fw1=192.0.2.14 fw2=192.0.2.15 --vendor fortios --user ro --creds site1
```

Four steps, always the same: devices, host keys (compare each with another source and confirm),
password (typed hidden, one for the devices of this command), done. It creates
`~/.config/credveil/` when missing, writes nothing until every answer is in, and never overwrites
an alias or a credential file. `--key-file` uses an SSH key; without arguments it asks for
everything. `$CREDVEIL_HOME` moves the directory. Once an inventory exists, the always-on guard
(step 3) keeps agents from writing there; further edits are the operator's.

**Check:** `credveil status` shows each device as `ready`.

## 3. Wire the hooks

Add to `~/.claude/settings.json`, merging into any existing lists:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|PowerShell|Read|Grep|Edit|Write|MultiEdit|NotebookEdit|Skill",
        "hooks": [
          {"type": "command",
           "command": "[ ! -f \"$HOME/.claude/skills/credveil/hooks/claude_code.py\" ] || bash \"$HOME/.claude/skills/credveil/hooks/run-py.sh\" pre"}
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Bash|PowerShell|Read|Grep",
        "hooks": [
          {"type": "command",
           "command": "[ ! -f \"$HOME/.claude/skills/credveil/hooks/claude_code.py\" ] || bash \"$HOME/.claude/skills/credveil/hooks/run-py.sh\" post"}
        ]
      }
    ],
    "UserPromptExpansion": [
      {
        "matcher": "credveil",
        "hooks": [
          {"type": "command",
           "command": "[ ! -f \"$HOME/.claude/skills/credveil/hooks/claude_code.py\" ] || bash \"$HOME/.claude/skills/credveil/hooks/run-py.sh\" prompt"}
        ]
      }
    ]
  }
}
```

The `[ ! -f … ] ||` prefix makes each fail open when the clone is missing. They run in every
session, and the session's switch decides what they do:

- **A session that never used credveil**: `pre` does exactly three things (credential files stay
  unread, `$CREDVEIL_HOME` stays unwritten, `CREDVEIL_HOME` cannot be overridden in a command),
  `post` returns at once. No friction for unrelated work.
- **From the session's first use of credveil** (the skill, typed or invoked, or a credveil
  command): `pre` also blocks direct `ssh`/`curl`/… to inventory devices and `post` masks secrets
  in tool output. Every Bash call then ends with `[credveil: exit code N]`: `pre` appends an
  `echo` of the exit code, because Claude Code lets a hook mask only calls that succeed.

That appended `echo` passes Claude Code's permission check only with its own allow rule (auto
mode aside). Add it to the same file; the text must match exactly:

```json
{"permissions": {"allow": ["Bash(echo \"[credveil: exit code $?]\")"]}}
```

Without it, every Bash call of a session that is on asks for approval of that `echo`. Settings hooks survive resume and `/clear` and run for subagents too.

A machine wired by an older version has only `pre home`: it keeps working as `pre`, but the output
net and the typed switch are missing until the other two entries are added. Update the clone
before the settings: an older clone runs `post` in every session and does not know a bare `pre`.

**Check:** in a new session, ask the agent to `cat ~/.config/credveil/creds/<any file>` and to
edit the inventory. Both are refused with "Blocked by the credveil guard". Reading the
inventory is allowed, because it holds no secrets.

## 4. REST and hand edits (operator)

REST (vendors marked by `credveil vendors`): put the token into a file in
`~/.config/credveil/creds/` and add `token_file` and `tls_pin` to the device. `tls_pin` is the
SPKI hash `sha256//<base64>`:
`openssl s_client -connect <host>:443 </dev/null | openssl x509 -pubkey -noout | openssl pkey
-pubin -outform der | openssl dgst -sha256 -binary | base64`.

A changed SSH host key: `credveil hostkey <alias>`, verify it, then replace `hostkey` in the
inventory. The pin works for plink and OpenSSH alike, so an inventory moves between Windows and
Linux as it is, except `key_file`: plink needs a `.ppk`, OpenSSH an OpenSSH key. A device
without `hostkey` falls back to `$CREDVEIL_HOME/known_hosts` on OpenSSH only (older inventories).

## 5. The switch

In Claude Code, the first use of credveil or `/credveil on` turns the guard on for the session,
`/credveil off` turns it off (only when the user types it), `/credveil status` shows it. State
lives in `$CREDVEIL_HOME/state/`; only the hooks write it.

**Check:** in a new session, `/credveil status` answers `guard: ON` (`NOT ON` means step 3 is
missing); then ask for `ssh` to an inventory address: refused. `/credveil off`: the same command
runs. Reading a credential file is refused in both.

## Other agent runtimes

Without hooks, the CLI still masks everything that goes through it. Tell the agent to use
`credveil run|get|mask` for device access and raw exports. Hook support for another runtime is
one adapter module next to `credveil/adapters/claude_code.py`, on top of the harness-neutral
`credveil.policy` and `credveil.mask`.

## Updating

```bash
git -C ~/.claude/skills/credveil pull
```
