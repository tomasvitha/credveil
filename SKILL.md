---
name: credveil
description: "Credential guard for network devices (FortiGate, Cisco, Aruba, Comware, Junos, MikroTik): on/off switch for the session (`/credveil on|off|status`), masked access through `credveil run`/`get`, masking of exports and logs with `credveil mask`. Invoke before a live command on a network device, before reading a raw config export or device log, to set up access to a new device or customer environment, and when the credveil guard blocked a command. Offer it in one line, without invoking, when the conversation heads there: the user plans device troubleshooting, mentions a file with device credentials, or pastes device config or a device secret."
hooks:
  PreToolUse:
    - matcher: "Bash|PowerShell|Read|Grep|Edit|Write|MultiEdit|NotebookEdit"
      hooks:
        - type: command
          command: 'bash "${CLAUDE_PLUGIN_ROOT:-$HOME/.claude/skills/credveil}/hooks/run-py.sh" pre full'
  UserPromptExpansion:
    - matcher: "credveil"
      hooks:
        - type: command
          command: 'bash "${CLAUDE_PLUGIN_ROOT:-$HOME/.claude/skills/credveil}/hooks/run-py.sh" prompt'
  PostToolUse:
    - matcher: "Bash|PowerShell|Read|Grep"
      hooks:
        - type: command
          command: 'bash "${CLAUDE_PLUGIN_ROOT:-$HOME/.claude/skills/credveil}/hooks/run-py.sh" post'
---

# credveil — device access without secrets in the session

Device output carries secrets: `ENC` blobs, password hashes, PSKs, private keys, SNMP
communities, live IPsec session keys. Anything you print goes to the LLM provider. credveil sits
between you and the device:

- **You never hold a credential.** credveil reads the password/token files named in the
  inventory and hands them to plink/ssh/curl through files, not argv. You work with an alias.
- **Output is masked before it is printed.** Fail-closed: if a known credential survives the
  masking rules, or masking crashes, credveil prints nothing and exits 90/91. Report it, never
  route around it.
- **Goal: best-effort, low friction.** Fewer secrets reaching the model, without getting in the
  way of troubleshooting. Over-masking and needless blocks count as bugs too.

## The switch

Arguments of this invocation: `$ARGUMENTS`

| Argument | Do |
|---|---|
| `on` | run `on --session ${CLAUDE_SESSION_ID}`, reply with its guard line and the device count |
| none, `off`, `status` | run `status --session ${CLAUDE_SESSION_ID}`, reply with the guard line and any device not `ready` |
| a task | `status` as above; mention the guard line only when it is not `ON`, then do the task |

Without a task: one command and a reply of at most three lines, then stop. (`on` and
`status` are subcommands of the CLI below.)

- Invoking this skill turns the guard **on**, unless the user had turned it off in this session;
  then run `on` only when they ask for it.
- **Off belongs to the user**: only `/credveil off` typed by them works. Asked in words to turn it
  off, answer with that command. If status still says ON after it, the session had not been on
  before, so have them type it once more.
- `PARTIAL` or `NOT RUNNING` means the output net is down, usually because the session was resumed:
  invoke this skill again before touching a device. After any resume, do that first.
- Off lifts the device-access block and the output net. Credential files stay unread and
  `run`/`get` still mask.

## Offering it

Offer once per session, in one line in the user's language, and go on with the work: "Turn on the
credveil guard? (`/credveil on`)". Invoke without asking when the next step itself would run a command on a device
or read a raw export; waiting for an answer there would leak first.

A secret already pasted into the chat has reached the provider: say so, and suggest rotating it.

## A new device or environment

1. Run `status`. Take what is known from the conversation and the user's notes: address, vendor,
   user. Discover the rest (model, version, VDOMs, HA) from the first login, not by asking.
2. Ask for what is missing in one message, only these lines, dropping the known ones:

   > Addresses (name=IP):
   > Vendor:
   > User:
   > Same password on all? (yes/no)

3. Hand over one command, filled in, for the user's own terminal (Windows: PowerShell and `python`
   with the absolute path; Linux/macOS: `python3`). Different passwords or vendors: one command
   per group.

   `python <skill dir>/scripts/credveil.py onboard fw1=192.0.2.14 fw2=192.0.2.15 --vendor fortios --user ro --creds site1`

   It always runs the same four steps: devices, host keys (the user compares and confirms), password
   (typed there, hidden), done. SSH key instead of a password: `--key-file`. The password and the
   host-key confirmation are the user's; keep both out of the chat. The inventory is theirs to
   edit too, so `onboard` is the only way in.
4. On their word, run `status`, then one harmless `show`/`get` per device. Done when each prints
   masked output and stderr ends with `credveil: masked …`; report model and version, and stop.

REST tokens and TLS pins are not part of `onboard`: `INSTALL.md` § 4.

## Running it

```bash
N="${CLAUDE_SKILL_DIR}/scripts/credveil.py"    # Windows: python "$N" …   Linux/macOS: python3 "$N" …
# No substitution (the path above starts with /scripts, e.g. in Codex): use the directory this
# SKILL.md was loaded from instead, e.g. ~/.agents/skills/credveil/scripts/credveil.py
python3 "$N" status                            # devices and what each still misses
python3 "$N" run <alias> -c 'get system status' -c 'get router info ospf neighbor'
python3 "$N" run <alias> --vdom Branch <<'EOF'
get router info ospf neighbor
diagnose vpn tunnel list name S2S-HQ
EOF
python3 "$N" run <alias> --global -c 'get system ha status'
python3 "$N" get <alias> /api/v2/monitor/router/ipv4 --vdom Branch -p filter=type==ospf
python3 "$N" mask --vendor fortios export.conf > export.masked.conf   # then read the masked copy
python3 "$N" mask --alias <alias> capture.log > capture.masked.log     # adds that device's own credentials
python3 "$N" audit --vendor aos-cx raw1.cfg raw2.cfg                   # counts + line numbers only; --alias too
python3 "$N" vendors                                                   # vendor names it knows
```

- One `run` is one SSH exec: all commands, in order, in one CLI session. Verified line by line
  on FortiOS; other CLIs may take one command per exec, so send one `-c` per `run` there.
  Turn paging off on the device side if output arrives cut by `--More--`.
- `--vdom`/`--global` exist where the vendor pack defines a context (FortiOS).
- `get` is GET only, for vendors with a REST profile (`credveil vendors` marks them).
- stderr ends with `credveil: masked <category>=<count>…`. Masked values read `<masked>`,
  `<masked:b64>`, `<masked:known>`, `<masked:private-key>`, `<hex:N>`,
  `<pem:certificate sha=…>`, `<hexdump:N lines>`.
- credveil does not decide which commands are safe to send: read-only vs. change stays with the
  operator's rules.

**Scope: credentials and certificates only.** IPs, hostnames, MACs, serials, SPIs, user and
group names stay: troubleshooting needs them. So do BGP communities, key ids and the state lines
of routing, interface and VPN output (`tests/test_operational.py` holds the shapes that must come
out unchanged). SNMP v1/v2c community names are masked on lines that name SNMP (`snmp-server
community …`, `set snmp community …`); in `show` output and Junos curly blocks they pass.

**A piece of a config has no header to recognise it by**, so the output net gives it only the
unambiguous rules: plain-text passwords and PSKs in it pass. Read raw exports and their excerpts
through `credveil mask --vendor …`, never with Read or grep.

## The hooks

| Hook | When | Does |
|---|---|---|
| `pre home` | always (wired in user settings, see INSTALL.md) | blocks reads of credential files, writes into `$CREDVEIL_HOME`, setting `CREDVEIL_HOME`; once the session is on, also what `pre full` blocks, resumed sessions included |
| `pre full` | from this skill's invocation, while on | also blocks ssh/plink/curl/… **in command position** to an inventory host |
| `post` | from this skill's invocation, while on | masks unambiguous secrets in Bash/PowerShell/Read/Grep output; a config export with a known header gets its full vendor pack |
| `prompt` | from this skill's invocation | `/credveil on` and `/credveil off` typed by the user |

Claude Code drops the last three on resume and `/clear`. String matching, a seatbelt not a
sandbox. The output of a Bash command that exits non-zero
is not rewritten (Claude Code limit). **A Read that shows `<masked…>` is not the file on disk:**
change such a file with Edit only; a Write built from the masked view would store `<masked>`.

## When something is wrong

- A secret got through → add a case to `tests/test_corpus.py`; masking ate diagnostic content →
  add the lines to `tests/test_operational.py` (synthetic values, the real output shape). Then fix the vendor pack
  in `credveil/packs/`. Not fixable now → log it in `docs/false-positives.md` and carry on.
- A new system (another vendor, an API, a shell) → one new file in `credveil/packs/`; see
  `docs/extending.md`.

Done when every suite is green, run as its own command: `python3 -m unittest discover tests`
from the skill directory. Every change behaves the same on Linux and Windows: cover both branches
in `tests/test_ssh_parity.py`, and for `onboard` or the SSH transport wait for the CI job
`onboard-e2e`, which runs one script against a real sshd on both.

Setup and wiring for a new machine or device: `INSTALL.md`.
