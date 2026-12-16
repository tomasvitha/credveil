---
name: credveil
description: "Credential guard and read-only command filter for network devices (FortiGate, Cisco IOS/Nexus, Aruba, Comware, Junos, MikroTik): on/off switch for the session (`/credveil on|off|status`), masked access through `credveil run`/`get`, masking of exports and logs with `credveil mask`. Invoke before a live command on a network device, before reading a raw config export or device log, to set up access to a new device or customer environment, and when the credveil guard blocked a command. Offer it in one line, without invoking, when the conversation heads there: the user plans device troubleshooting, mentions a file with device credentials, or pastes device config or a device secret."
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
| none, `on`, `off`, `status` | run `status --session ${CLAUDE_SESSION_ID}`, reply with the guard line and any device not `ready` |
| a task | `status` as above; mention the guard line only when it is not `ON`, then do the task |

Without a task: one command and a reply of at most three lines, then stop. (`status` is a
subcommand of the CLI below.)

- **The first use of credveil turns the guard on** for the session: this skill, typed or invoked,
  or any credveil command. The hooks do it, so there is nothing to run for it, and it holds
  through resume and for subagents. After `/clear`, run `status` again before touching a device.
- **It also turns on by itself**: at a direct `ssh`/`curl`/… to an inventory device (the call is refused;
  use `run`/`get`) and when a tool's output starts like a raw config export (already masked). Tell
  the user in one line when that happens. After a typed `off` it stays off.
- **Off belongs to the user**: only `/credveil off` typed by them works, and only `/credveil on`
  typed by them undoes it. Asked in words to switch, answer with the command.
- `NOT ON` after a `status` means the hooks did not see the command: they are not wired on this
  machine (`INSTALL.md`, step 3), or credveil was run in a form they do not recognise (through a
  shell function, a command line kept in a variable). Say so, and until it reads `ON` take device
  output only through `run`/`get`/`mask`.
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
python3 "$N" list                              # vendor, user, access, credential set per device
python3 "$N" run <alias> -c 'get system status' -c 'get router info ospf neighbor'
python3 "$N" run <alias> --vdom Branch <<'EOF'
get router info ospf neighbor
diagnose vpn tunnel list name S2S-HQ
EOF
python3 "$N" run <alias> --global -c 'get system ha status'
python3 "$N" get <alias> /api/v2/monitor/router/ipv4 --vdom Branch -p filter=type==ospf
python3 "$N" mask --vendor fortios export.conf > export.masked.conf   # then read the masked copy; no --vendor: by the header
python3 "$N" mask --alias <alias> capture.log > capture.masked.log     # adds that device's own credentials
python3 "$N" audit --vendor aos-cx raw1.cfg raw2.cfg                   # counts + line numbers only; --alias too
python3 "$N" vendors                                                   # vendor names it knows
```

- One `run` is one SSH exec: all commands, in order, in one CLI session. Verified line by line
  on FortiOS; other CLIs may take one command per exec, so send one `-c` per `run` there.
  FortiOS `get`/`show` go out with `| grep -v credveil-unpaged` appended, which keeps the
  device's pager off without a config change. **Exit 95 means the device paged the output**:
  what is printed stops at `--More--`, and a later command in the same run may be cut too.
  Narrow the command with a filter, send one command per run, or (IOS, NX-OS, AOS-CX) start the
  run with `terminal length 0` / `no page`; on FortiOS disabling paging is a device change, the
  operator's call.
- To know a device's vendor, user or credential set, run `list`; do not read `inventory.toml`
  with a script (the guard cannot tell a script that reads `$CREDVEIL_HOME` from one that writes).
- `--vdom`/`--global` exist where the vendor pack defines a context (FortiOS).
- `mask` on stderr says which system it recognised. `system not recognised` means a device config in
  that file still shows its plain-text passwords: name the system with `--vendor` before reading it.
- `get` is GET only, for vendors with a REST profile (`credveil vendors` marks them).
- stderr ends with `credveil: masked <category>=<count>…` (after exit 95, the
  `OUTPUT INCOMPLETE` line follows it). Masked values read `<masked>`,
  `<masked:b64>`, `<masked:known>`, `<masked:private-key>`, `<hex:N>`,
  `<pem:certificate sha=…>`, `<hexdump:N lines>`.
- **A device is read-only unless the operator lifted it** (`status` shows `read-only` or `FULL
  ACCESS`). `run` then sends only listed commands, in full words (`show`, not `sh`), one per line,
  piped only into listed filters (on FortiOS a quoted `|` inside a grep pattern is part of
  the pattern: `| grep -i "hostname\|version"`). One refused command stops the batch: exit 94, nothing was sent,
  and stderr says why and what is listed. Rewrite the command, or ask the operator for `allow`,
  `vdoms` or `read_only` in the inventory. Do not work around a refusal, and do not offer to lift
  it for a task that only reads.
- On a `FULL ACCESS` device read-only vs. change stays with the operator's rules.

**Scope: credentials and certificates only.** IPs, hostnames, MACs, serials, SPIs, user and
group names stay: troubleshooting needs them. So do BGP communities, key ids and the state lines
of routing, interface and VPN output (`tests/test_operational.py` holds the shapes that must come
out unchanged). SNMP v1/v2c community names are masked on lines that name SNMP (`snmp-server
community …`, `set snmp community …`) and on FortiOS under `config system snmp community`; in
other `show` output and Junos curly blocks they pass.

**A piece of a config has no header to recognise it by**, so the output net gives it only the
unambiguous rules: plain-text passwords and PSKs in it pass. Read raw exports and their excerpts
through `credveil mask --vendor …`, never with Read or grep.

## The hooks

All three are wired in the user settings (`INSTALL.md`, step 3) and run in every session; the
switch decides what they do.

| Hook | Session not on (never used credveil, or off) | Session on |
|---|---|---|
| `pre` | blocks reads of credential files (a recursive search or a wildcard above them too), writes into `$CREDVEIL_HOME`, setting `CREDVEIL_HOME`, changes to this skill's live code and to credveil's hooks in the Claude Code settings | also blocks ssh/plink/curl/… **in command position** to an inventory host |
| `post` | never switched: looks for the header of a raw export; off: nothing | masks unambiguous secrets in Bash/PowerShell/Read/Grep output; a config export with a known header gets its full vendor pack |
| `prompt` | `/credveil on` and `/credveil off` typed by the user | the same |

String matching, a seatbelt not a sandbox. Claude Code settings are changed with the Edit tool (from
the shell every write to them is refused); the live code only by `git pull --ff-only`.

- **While the session is on, every Bash call ends with `[credveil: exit code N]` and a failing
  command comes back as ordinary output**: read the exit code there. (Claude Code lets no hook
  rewrite a failed call, so `pre` appends an `echo` of the code; the call then succeeds and its
  output goes through the net.) A permission prompt for that `echo` means the allow rule from
  `INSTALL.md` step 3 is missing: say so.
- **A Read that shows `<masked…>` is not the file on disk:** change such a file with Edit only; a
  Write built from the masked view would store `<masked>`.
- **What the hooks do not cover** is listed with its reasons in `README.md` § Known gaps (the
  PowerShell tool on failure, commands that `exit` or time out, MCP terminals, devices outside the
  inventory). Those are known: name the one you hit, do not work around it.

## When something is wrong

- A secret got through → add a case to `tests/test_corpus.py`; masking ate diagnostic content →
  add the lines to `tests/test_operational.py` (synthetic values, the real output shape). Then fix
  the vendor pack in `credveil/packs/`, or the vendor-neutral table in `credveil/mask/generic.py`.
  Not fixable now → log it in `docs/false-positives.md` and carry on.
- A new system (another vendor, an API, a shell) → one new file in `credveil/packs/`; see
  `docs/extending.md`.

Changing credveil itself: read `docs/developing.md` first. The skill directory is live, so the
work happens in another checkout, and it says what to run before a commit: the suite as its own
command, `scripts/compare_masking.py` for a masking change (a loosened rule breaks no test),
`tests/e2e_hooks.sh` for a hook change. Every change behaves the same on Linux and Windows:
cover both branches in `tests/test_ssh_parity.py`, and for `onboard` or the SSH transport wait
for the CI job `onboard-e2e`, which runs one script against a real sshd on both.

Setup and wiring for a new machine or device: `INSTALL.md`.
