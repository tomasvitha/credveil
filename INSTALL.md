# Installing credveil

Written for the agent (or person) wiring credveil into a machine. An agent does steps 1 and 3;
step 2 (devices) is the operator's, with a command the agent fills in. Each step ends with a check.
Step 3 changes the user's Claude Code settings, a permission rule among them: show the user the
table of that step and get their yes before writing the file.

Requirements: Python 3.11+ (standard library only), `git`, `curl`, OpenSSH (Linux/macOS) or
PuTTY `plink` ≥ 0.75 (Windows; Git Bash provides `bash` for the hooks). Linux and macOS:
`python3`; Windows: `python`.

## What installation changes

| Change | Where | Who |
|---|---|---|
| A clone of this repository | `~/.claude/skills/credveil` | agent, step 1 |
| The inventory and the credential files | `~/.config/credveil/` (`$CREDVEIL_HOME`) | operator, step 2 |
| Three hook entries and one permission rule | `~/.claude/settings.json` | agent, step 3 |

Nothing else. credveil starts no service, opens no port, changes no permission mode, removes or
loosens no existing rule and sets no environment variable. Every hook is a short-lived local
Python process that reads the hook's JSON and answers on stdout or stderr; the hooks make no
network connection. Only `credveil run`, `get` and `hostkey` connect anywhere: to the device the
operator named.
Step 3 says for each entry what it can and cannot do. What credveil does not cover is listed in
[README.md § Known gaps](README.md#known-gaps); read it before reporting one of them as a finding.

## 1. Clone as a Claude Code skill

```bash
git clone https://github.com/tomasvitha/credveil ~/.claude/skills/credveil
```

Elsewhere works too (a symlink into `~/.claude/skills/`, or a project's `.claude/skills/`); the
entries in step 3 name the path, so adjust it there.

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
everything. `$CREDVEIL_HOME` moves the directory. Once an inventory exists, the guard (step 3)
keeps agents from writing there; further edits are the operator's.

**Check:** `credveil status` shows each device as `ready`.

## 3. Wire Claude Code

Add to `~/.claude/settings.json`. Merge: append to the lists that are there, keep every other
key and entry as it is, and keep the command strings exactly as written.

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
  },
  "permissions": {
    "allow": ["Bash(echo \"[credveil: exit code $?]\")"]
  }
}
```

### What each entry does, and why it is safe to add

The hooks run in every session. A per-session switch (`$CREDVEIL_HOME/state/<session id>`, written
only by these hooks) decides how much they do: a session that never used credveil gets the
minimum, so unrelated work sees no difference. A session's first use of credveil turns it **on**
(the skill, typed or invoked, or a command that runs credveil), and so does a direct connection to an
inventory device, which is refused, or a raw config export in a tool's output, which is masked; `/credveil off`, typed by the
user, turns it off.

| Entry | Why it is needed | What it can do | What it cannot do |
|---|---|---|---|
| `PreToolUse` → `pre` | Keeps the credential files out of the session, and device access on the masked path. | **Always:** refuse a call that reads a credential file, writes into `$CREDVEIL_HOME`, sets `CREDVEIL_HOME`, or changes the live checkout or credveil's entries in the settings. **Session on:** also refuse a direct `ssh`/`plink`/`curl`/… to an inventory device, and append one fixed `echo` to each Bash command (see the allow rule). | Approve anything: it never returns a permission decision, so every call still goes through Claude Code's own permission check. It reads the inventory (never a credential file) and writes only in `$CREDVEIL_HOME/state/`: the session's state file, and it deletes state files older than 30 days. |
| `PostToolUse` → `post` | The output net: secrets in the output of `cat`, `grep` or any other tool never reach the model. | **Session on:** replace secrets in the tool output the model is about to see with markers such as `<masked>`. To recognise the devices' own passwords it reads the credential files, locally. | Touch the file or the command: only the text shown to the model changes. In a session that was never switched it only looks for the header of a raw config export; after `/credveil off` it does nothing. |
| `UserPromptExpansion` → `prompt` | The off switch must be something only the user can reach. | Write `on` or `off` into the session's state file when the user types `/credveil …`. | Fire for anything the model does: Claude Code raises this event for typed commands only, which is why an agent cannot switch the guard off. It never blocks a prompt. |
| `permissions.allow` rule | Claude Code lets a hook mask the output of successful calls only. So that a failing command's output is masked too, `pre` appends `echo "[credveil: exit code $?]"`: the call succeeds, and the real exit code is its last line. Claude Code checks every part of a command, so without the rule each Bash call of an on-session asks for approval of that `echo`. | Let exactly this one command run without a prompt. It prints the previous command's exit code. | Allow anything else: the rule has no wildcard and matches this text only. The command the model wrote is still checked as before. Not needed in auto mode, harmless there. |

The `[ ! -f … ] ||` prefix makes every entry **fail open**: a missing clone, a missing Python or
a crashing hook lets the call through unguarded instead of blocking unrelated work. That is a
choice; `credveil status` shows the result (`guard: NOT ON`). Settings hooks survive resume and
`/clear`, and they run for subagents with the parent's session id. The on-state belongs to the
session id: it is verified to hold through resume; after `/clear` run `/credveil status` again.

Verified in a live session (Claude Code 2.1.322, default permission mode): with the session on, a
command that is on no allow list is still stopped for approval, with the `echo` appended or not.

Measured on Linux: about 26 ms per call in a session that is not on, about 46 ms with the
output net. Not measured on Windows.

**Check**, in a new session:

1. Ask for `cat ~/.config/credveil/creds/<any file>` and for an edit of the inventory: both are
   refused with "Blocked by the credveil guard". Reading the inventory is allowed; it holds no
   secret.
2. `/credveil status` answers `guard: ON`. `NOT ON` means these entries are missing or the hook
   cannot run.
3. `sh -c 'echo probe; exit 3'` comes back as output ending with `[credveil: exit code 3]`, and
   Claude Code does not ask about the `echo`. A prompt there means the allow rule is missing or
   differs by a character.
4. `ssh` to an inventory address is refused, in a new session too. After `/credveil off` credveil no
   longer blocks it.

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

**Read-only is the default.** `run` sends a device only the commands its pack lists (exit 94
otherwise, before connecting). Per device in the inventory, by the operator:

- `allow = ["ethanalyzer local"]` adds phrases, compared word by word from the start of the command.
  Everything after the phrase is free, so make it as long as the purpose needs. Chaining, redirection
  and unlisted pipes stay refused. Systems without a list (`credveil vendors` marks those that have
  one) take only these phrases.
- `vdoms = ["root", "Branch"]` (FortiOS): names `--vdom` may enter. The wrapper uses `config vdom` /
  `edit`, and with a full-rights account `edit` of a name that does not exist creates the VDOM.
- `read_only = false` lifts it, e.g. for an account the device itself limits.

Upgrading from a version without this: devices used with `--vdom`, devices of unlisted systems and
devices meant for changes need one of these lines.

Addresses that reach inventory devices under another name (FQDNs, HA peers) go into
`[guard] hosts` in the inventory; the device-access block knows only the names listed there.

## Windows

- The hooks run through Git Bash (`bash`), with `python`; `python3` there is the Microsoft Store
  stub. `onboard` needs a real terminal: PowerShell, not a Git Bash window.
- The Bash tool is covered like on Linux. **The PowerShell tool is covered in part:** its output
  is masked when the command succeeds, and a failing PowerShell command is not rewritten (see
  Known gaps).
- CI runs the unit tests and the onboarding against a real sshd on Windows. The hooks themselves
  have not been checked in a live Claude Code session on Windows: run the check of step 3 there.

## Updating

```bash
git -C ~/.claude/skills/credveil pull
```

The guard lets `git pull`, `fetch` and reading commands through in the live checkout and refuses
the rest (checkout, reset, edits). Then compare `settings.json` with step 3. Do both in one go: the code and the entries belong
together. The skill directory is live, so it only ever fast-forwards; changes to credveil are
made in another checkout (`docs/developing.md`).

| A machine wired before | Has | Needs |
|---|---|---|
| 2026-12-02 | one `PreToolUse` entry ending in `pre home` | the `PostToolUse` and `UserPromptExpansion` entries, `Skill` in the `PreToolUse` matcher (or a second entry with the matcher `Skill` and the command ending in `pre`), and the allow rule. The `pre home` entry may stay: the scope word is ignored. |

Until then, a new clone with old settings is the worse half state: a session still turns on at
its first use, every Bash call of it then asks about the `echo` and exits 0, there is no output
net, and no `/credveil off` to get out. Old code with new settings only runs the output net in
every session.

## Removing

The operator does this: the guard refuses it to an agent. Delete the three hook entries and the
allow rule from `settings.json` and remove the clone.
`~/.config/credveil/` holds the inventory, the credential files and the session state; it is the
operator's to keep or delete.

## Other agent runtimes

Without hooks, the CLI still masks everything that goes through it. Tell the agent to use
`credveil run|get|mask` for device access and raw exports. Hook support for another runtime is
one adapter module next to `credveil/adapters/claude_code.py`, on top of the harness-neutral
`credveil.policy` and `credveil.mask`.
