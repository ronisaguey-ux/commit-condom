# commit-condom

A push gate for coding agents. The agent holds a placeholder credential, the proxy holds the
real one, and every push is inspected for chunk size, file count, message format and session
budget **before** it can reach the remote.

The name is the design: the agent never touches the real token, and nothing gets through
uninspected.

```
[ agent / MCP client ]
        |  uses a placeholder token, points its remote here
        v
[ commit-condom proxy ]  --- the gate ---
        |   1. serves the mirror (sync from upstream with the real PAT)
        |   2. receive-pack, whose pre-receive hook runs the policy engine
        |   3. only if the hook accepts, forward upstream with the real PAT
        v
[ github.com ]
```

## Why a proxy and not just a hook

A client-side hook is advice. `git commit --no-verify`, `git push --no-verify`, `-c
core.hooksPath=/dev/null`, or a git binary replaced by a wrapper will each skip it, and an agent
that is stuck will eventually find one of them.

The gate here is `pre-receive` **on the mirror the proxy owns**, which means it runs on the
server side of the push. The client cannot skip it, because the client is not the one running
it. Verified in the test suite: a monolith push is rejected, and `--no-verify` changes nothing.

## What it enforces

Rules come from a per-repo policy, or from `--policy`. All of them are optional; unset means off.

| Rule | Example | What the agent is told |
|---|---|---|
| `max_files_per_commit` | `2` | which files to group, and the exact `git reset --soft` recovery |
| `max_diff_lines` | `400` | to split by concern, or use `git add -p` |
| `require_conventional` | `true` | `type(scope): what (why)`, with the allowed types |
| `max_subject_length` | `72` | to move detail into the body |
| `new_repo_max_files` | `150` | relaxed file ceiling for a repo's first push (no history yet) |
| `new_repo_max_lines` | `15000` | relaxed diff ceiling for a repo's first push |
| `chunking.min_commits_for_files` | `{"3":2,"5":3,"10":5}` | how many commits the push needs |
| `block_diff_patterns` | secret regexes | that a credential must be removed and rotated |
| `shengcun` | on by default | that the scanner found a credential, and where |
| `gitleaks.enabled` | `false` | the same, via the gitleaks fallback |

Every rejection carries a **fix**, not just a verdict. An agent told only "rejected" retries the
same monolith; an agent told `git add a.js b.js && git commit -m ...` usually complies.

## The secret gate: shengcun's scanner

Every push's added lines are scanned by
**[shengcun-secret-scanner](https://github.com/Shengcun-Scanner/shengcun-secret-scanner)** — the
secret detector sliced out of the Shengcun scanner. It is the default gate, it runs locally, and
it needs no API key and no install step beyond a clone.

Why it beats gitleaks, in one line each:

- provider validators that read the matched value (AWS, GCP, Slack, Stripe, GitHub, …) instead of
  trusting a prefix, so more real keys are confirmed and fewer placeholders are reported;
- extra rule packs for CI/CD files, cloud config, payment and AI providers, plus a port of
  gitleaks' own generic-key rule — a superset of what gitleaks catches today;
- entropy checks on `key = "..."` assignments, with the threshold in the scanner's `config.py`;
- test/fixture path suppression and placeholder/template filters, so a fixtures corpus does not
  drown the real finding;
- redaction in the output, so the secret value never reaches a log or an agent transcript.

### Point commit-condom at it

```sh
git clone https://github.com/Shengcun-Scanner/shengcun-secret-scanner.git \
  ~/.local/share/shengcun-secret-scanner
```

That is the whole setup — the default location is where the gate already looks, the scanner is
pure standard library, and Python 3.10+ is the only requirement. A checkout elsewhere works too:

```sh
export CC_SHENGCUN_HOME=/path/to/shengcun-secret-scanner   # or SHENGCUN_HOME
```

Resolution order for the checkout: `CC_SHENGCUN_HOME`, `SHENGCUN_HOME`, `policy.shengcun.cwd`,
then `~/.local/share/shengcun-secret-scanner`. No checkout found is a **rejection** with the clone
line in the fix, never a silent pass.

```json
{
  "shengcun": {
    "command": ["python3", "-m", "shengcun_secret_scanner"],
    "cwd": "",
    "timeout": 120
  }
}
```

| Key | Default | Meaning |
|---|---|---|
| `command` | `["python3","-m","shengcun_secret_scanner"]` | argv to run the scanner |
| `cwd` | `""` | checkout to run from; empty means the resolution order above |
| `timeout` | `120` | seconds before the scan is abandoned |

`CC_SECRET_SCANNER` selects the gate:

| Value | Effect |
|---|---|
| `shengcun` (default) | shengcun's secret scanner over the added lines |
| `gitleaks` | the gitleaks gate instead (below) |
| `off` | no secret scan; the log records that it was switched off deliberately |

The scan runs on the same range the push is validating, and in `commit-msg` on the staged index, so
the secret is caught before the commit exists. Findings name the rule, the file and the line, and
never echo the value. A finding at `HIGH` or above blocks the push outright. A finding shengcun
grades `LOW` — a fixture, a document, a test vector — is still a rejection, but a deliberate
recorded override clears it for that one commit:

```sh
cc override --repo <repo> --sha <sha> --lang secret-low --reason "test vector, not a live key"
```

**It fails closed.** A missing checkout, an unrunnable command, a timeout, or output that is not a
findings list is a rejection. A gate that silently degrades to "no findings" is worse than no gate,
because it is trusted.

### gitleaks, as a documented fallback

gitleaks still works if you want it — `CC_SECRET_SCANNER=gitleaks`, or set `gitleaks.enabled` in
the policy — but shengcun's scanner is the recommendation: it carries a superset of gitleaks'
rules plus the validators above, which means more detections and fewer false positives on the same
push.

```json
{
  "gitleaks": {
    "enabled": true,
    "binary": "gitleaks",
    "config": "",
    "timeout": 120
  }
}
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | turn the gitleaks gate on |
| `binary` | `gitleaks` | path or name on `PATH` |
| `config` | `""` | TOML config carrying allowlists; empty means gitleaks' own rules plus `<repo>/.gitleaks.toml` |
| `timeout` | `120` | seconds before the scan is abandoned |
| `extra_args` | `[]` | extra CLI flags, e.g. `["--max-decode-depth","0"]` |

`CC_GITLEAKS=1` forces it on and `CC_GITLEAKS=0` forces it off. To clear a false positive, add an
allowlist entry to the config named in `policy.gitleaks.config` or a `gitleaks:allow` comment on
the line; do not disable the gate. Install: `brew install gitleaks`, or a static binary from
<https://github.com/gitleaks/gitleaks/releases>.

## Making the policy unskipable

A per-repo `.condom.json` is read by a *client* hook, so `push --no-verify` skips it. To make a
repo's rules apply no matter what the pusher does, register them with the proxy instead:

```sh
cc policy set <owner>/<repo> ./my-strict-policy.json   # stored in the proxy's own data dir
cc policy ls                                            # what is registered
cc policy rm <owner>/<repo>                             # back to the machine policy
```

The registry lives outside any working tree (`~/.commit-condom/policies/`), so a push cannot edit,
weaken or delete it — and the proxy reads it, not the incoming commit.

## The simple version: a dummy PAT for agents

The registry is for per-repo overrides. The everyday model is smaller than that:

1. **The real PAT lives only in the proxy.** `~/.config/commit-condom/pat.env`, mode 600, loaded
   by the service. Nothing else holds it.
2. **The proxy applies the rules** from `~/.config/commit-condom/policy.json` to every push.
3. **Every agent gets a dummy PAT** — a token that is deliberately not real:

   ```sh
   node bin/cc-wire-machine.ts agent            # writes the dummy into ~/.git-credentials
   ```

   Git sends the dummy to the proxy, which ignores the client's credential and forwards with the
   real PAT. Every push is gated.

That last step is what closes the `--no-verify` hole for good, because the agent has no working
token of its own. Editing its remote to point at GitHub does not help — GitHub rejects the dummy:

```
$ git push https://github.com/owner/repo.git        # with the dummy
remote: Invalid username or token. Password authentication is not supported for Git operations.
fatal: Authentication failed
```

So the only way an agent can push is through the proxy, and the proxy enforces the rules. Verified
live and in `test/wire.test.ts` and `test/inescapable.test.ts`.

**Residual, stated plainly:** the real PAT file is mode 600 owned by the same user the agent runs
as. An agent that reads arbitrary local files despite instructions could still find it. Keeping
the token truly out of reach means running the proxy as a different user (or on a different
machine) than the agent. This design removes the `--no-verify` bypass and the client-hook hole;
it does not replace an account boundary.

## Install

```sh
git clone https://github.com/ronisaguey-ux/commit-condom && cd commit-condom
# 1. the gate (holds the real PAT — never give this to the agent)
CC_PAT=ghp_your_real_token node bin/cc-proxy.ts --port 8877 --policy ./policy.example.json
```

Then, in the agent's clone, point the remote at the proxy instead of GitHub:

```sh
git remote set-url origin http://127.0.0.1:8877/<owner>/<repo>.git
```

The proxy clones a mirror on first use and keeps it in sync. Reads (clone/fetch) and writes
both go through it, so the agent needs no GitHub credential at all.

It keeps a real PAT's behaviour, including branch and tag deletion: a ref the client removes in
the push is removed upstream too, and only that ref — the forward deletes exactly what the client
deleted, never a blanket prune that could drop a branch published upstream in between.

Optional, for an agent you can modify: install the fast local mirror of the gate and the flag
guard, so the agent learns about a bad commit at the command instead of at the push.

```sh
node bin/cc.ts install-hooks --repo /path/to/agent/clone
ln -s "$PWD/bin/git-guard.sh" /path/to/sandbox/bin/git   # refuses --no-verify, core.hooksPath, ...
export GIT_CONFIG_PARAMETERS="'core.hooksPath=/dev/null'"  # neutralise, do not rely on
```

## Configuration

Every value the proxy needs has an environment override; defaults match a stock install.

| variable | default | meaning |
| --- | --- | --- |
| `CC_PAT` / `GITHUB_PAT` | — | the real upstream token (or set `CC_PAT_FILE`) |
| `CC_PAT_FILE` | — | file holding the real token, mode 600 |
| `CC_GATE_TOKEN` / `CC_GATE_TOKEN_FILE` | `~/.config/agent-hooks/gate-token` | the shared placeholder the agent presents |
| `CC_SECURITY_GATE` | `~/.config/agent-hooks/bin/felicity-gate` if present | server-side security gate chained after the structure gate; `CC_FELICITY_GATE` is the legacy spelling and still wins if set |
| `CC_PORT` / `CC_HOST` | `8877` / `127.0.0.1` | where the proxy listens |
| `CC_UPSTREAM` | `https://github.com` | upstream git host |
| `CC_DATA` | `~/.commit-condom` | mirrors, ledger and registry live here |
| `CC_POLICY` / `CC_HOME` | — | extra policy file / machine-wide policy directory |
| `CC_ALLOW_REWRITE` | — | comma-separated `owner/repo` pairs allowed to rewrite history |
| `CC_GITLEAKS` | policy's `gitleaks.enabled` | `1` forces the scanner on, `0` forces it off |

## MCP tools (the cooperative path)

The proxy is coercive; these let an agent ask for the right shape first. Same policy engine,
so a plan that satisfies the tools will pass the gate.

| Tool | Purpose |
|---|---|
| `cc_plan` | propose atomic commits for the working tree, with suggested messages |
| `cc_commit` | stage exactly these paths and commit, policy-checked before the index is touched |
| `cc_check` | evaluate a range and return the violations without pushing |
| `cc_status` | branch, staged/untracked counts, the policy in force |
| `cc_audit` | the session ledger, hash-verified |

```
node mcp/server.ts    # stdio MCP server, no dependencies
```

## The ledger

Every accepted commit is appended to `.condom/ledger.jsonl`, each entry hashing the one before
it. `cc audit` (or `cc_audit`) walks the chain and reports the first entry that does not match,
so an edited or deleted line is detectable rather than invisible.

## Honest limits

- **The proxy is the boundary.** An agent that has a real PAT, or an independent path to the
  remote that does not go through this process, is not gated. Keeping the credential out of the
  agent's environment is what makes the gate real — the rest is enforcement.
- **A mirror is a second copy of the repository.** It lives under `--data` (default
  `~/.commit-condom/mirrors`). It contains whatever the repo contains.
- **The mirror must be in sync for a push to validate.** It is fetched before every ref
  advertisement; a push that arrives while an external human push is in flight will be computed
  against the pre-fetch refs and simply be rejected rather than silently accepted.
- **`block_diff_patterns` is a regex net, not a scanner.** It catches the shapes it is
  configured with. It is not a substitute for a real secret scanner — turn on `gitleaks` when you
  need one, and read the fail-closed note above before you do.
- **A gitleaks allowlist is a promise.** Every `gitleaks:allow` comment is a credential the gate
  will step over, and nothing in the stack re-checks that promise later.
- **The policy rules are structural.** They can make a change reviewable; they cannot make it
  correct, and a well-formed commit can still be wrong.

## Tests

```
npm test     # 34 checks: policy engine, proxy end-to-end, MCP tools
```

The proxy suite runs the whole path against a local bare repository standing in for GitHub — no
network, no real token — and asserts that a monolith push is rejected, that `--no-verify` does
not bypass the gate, that a rejected commit never reaches upstream, and that the token neverappears in the log.

## Machine-wide wiring

To make one machine obtain its GitHub credential *only* through this proxy:

```sh
# 1. the PAT stays here (mode 600), and the proxy runs as a service
mkdir -p ~/.config/commit-condom && printf 'CC_PAT=%s\n' "$YOUR_PAT" > ~/.config/commit-condom/pat.env
chmod 600 ~/.config/commit-condom/pat.env
# 2. route everything through it
node bin/cc-wire-machine.ts install
node bin/cc-wire-machine.ts status     # confirms: rewrites set, service up, PAT not in the store
node bin/cc-wire-machine.ts revert     # undo, restoring the previous credential store
```

`install` rewrites every `https://github.com/` URL to the proxy and removes the token from
`~/.git-credentials`, so the PAT exists in exactly one place. It backs both files up first and
refuses to run if the proxy's `pat.env` is missing — otherwise it would lock you out.

Two things it does **not** do, by design:

- **It does not enforce the strict commit rules on every repo.** The machine policy is a
  credential gateway plus a secret scan; `max_files_per_commit` and friends stay opt-in per
  project, because a two-file cap on every repository on a machine blocks ordinary work.
- **It does not cover ssh remotes.** `git@github.com:...` is not an http URL and never reaches
  the proxy. `status` lists any it finds.

## Layout

```
bin/cc.ts            the CLI the hooks and MCP call
bin/cc-proxy.ts      the proxy entry point (holds the real PAT)
bin/git-guard.sh     git shim for the agent's PATH (fast feedback on a bypass attempt)
src/policy.ts        the policy engine (pure rules over commit metadata)
src/proxy.ts         git smart HTTP: mirror, gate, forward
src/config.ts        policy loading and defaults
src/ledger.ts        hash-chained session ledger
mcp/server.ts        MCP tools
hooks/               (installed by `cc install-hooks`)
```

## Credit

The design draws on [GitProxy](https://github.com/finos/git-proxy) (FINOS), which established
the proxy-as-policy-engine pattern for git pushes, and on the git-askpass placeholder-token
trick popularised by agent sandboxes. This project aims those at commit *structure* rather than
access control.

MIT.

## Our stack

Built inside our own agent stack and recommended alongside it:

- [tool-call-compactor](https://github.com/ronisaguey-ux/tool-call-compactor) — one MCP entry point for the agent: grouped tools, budgeted results, a single config line.
- [secret-condom](https://github.com/ronisaguey-ux/secret-condom) — keeps credentials out of the tree and out of every diff.
- [token-condom](https://github.com/ronisaguey-ux/token-condom) — trims tool output (JSON, logs, tables) before it reaches the model.

This project still runs standalone, but outside that stack you re-wire delivery, model fallback
and the commit gate yourself.
