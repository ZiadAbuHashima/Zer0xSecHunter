# Zer0xSecHunter — AI-assisted recon for authorised targets (v1.17.0)

A command-line reconnaissance tool for **authorised** penetration testing
and bug bounty work. It runs on Kali Linux and uses Google Gemini only to
triage ambiguous results. Facts — ports, URLs, secrets, versions, CVEs —
are collected by deterministic rules and well-known external tools, never
by asking the model.

The tool automates the first phase of an engagement — enumeration,
crawling, API discovery, and secret triage — quickly and with very low AI
cost, so you can spend your time reviewing real results instead of gluing
tool output together.

> Scan only targets you are authorised to test. Every run prints this
> reminder before it touches anything.

## What it does

- Enumerates subdomains (subfinder + crt.sh), or scans a single domain.
- Checks which hosts are truly alive and scans their ports
  (httpx + nmap by default; naabu optional).
- Crawls live sites (katana, or a built-in crawler) and analyses every
  JavaScript bundle it finds.
- Discovers APIs on its own from crawl output and probes them
  (Kiterunner, when configured).
- Checks **every** discovered subdomain for takeover risk
  (Subzy, or a deterministic DNS check).
- Builds a full inventory: files, endpoints, and parameters, each kept
  separate, split into site and API surfaces.
- Matches detected versions against a bundled advisory table or
  searchsploit, and scores risk per host.
- Writes a Markdown + JSON report from saved state, with a complete log
  of every AI call.

## What it does not do

- No exploitation, fuzzing, authentication bypass, CAPTCHA solving, or
  rotating proxies.
- No promise of bypassing Cloudflare or any WAF. A challenged host is
  classified and recorded, not broken through.
- The model can never raise a finding to `confirmed`, change the scope,
  or invent a CVE or a version.
- No scanning without authorisation.

## Pipeline — 11 stages, in order

| # | Stage | What it does | Touches target? |
| --- | --- | --- | --- |
| 1 | `scope` | Validates authorisation and scope before any request | No |
| 2 | `enumerate` | subfinder + crt.sh + the apex domain | No |
| 3 | `wildcard` | Mandatory baseline: what does a name that cannot exist return? | No |
| 4 | `resolve` | Addresses, /24 grouping, dangling-CNAME checks | No |
| 5 | `liveness` | httpx or a governed GET. `alive` means the **final** destination after redirects returns real 2xx content distinct from the wildcard baseline. Other outcomes: `http_error` (4xx/5xx), `challenged`, `filtered`, `wildcard_suspect`. Also runs Subzy. | Yes |
| 6 | `portscan` | **nmap by default**: discovery + service versions, `--top-ports 1000`, no `-Pn` (CDN hosts: 80,443 only). naabu is opt-in via config; a built-in scanner is the last resort. | Yes |
| 7 | `crawl` | katana (always `-jc`; `-fs rdn` with subdomains, `-fs fqdn` for a single domain) or a bounded built-in crawler, plus Wayback and robots/sitemap. Only proven-live hosts are crawled. | Yes |
| 8 | `js_analysis` | Secrets, versions, backend hints, replayable weakness patterns in every JS bundle | Yes |
| 9 | `api_discovery` | OpenAPI specs, endpoints, one read-only probe per endpoint, Kiterunner on discovered APIs | Yes |
| 10 | `correlate` | Deterministic grouping, advisory matching, risk scoring, findings | No |
| 11 | `report` | Report built from saved state only | No |

Before every stage that touches the target there is a **human
checkpoint**:

```
[liveness] 9 items ready — run this stage? [y]es / [s]kip stage / [n]o stop
```

`y` runs the stage, `s` skips only that stage and continues (recorded in
the report; later stages never invent its data), and `n` (or Enter) stops
the run. `--yes` records the decision in advance instead of removing it.
Deep crawling visits hosts in risk order, so if a budget runs out it was
spent on what mattered most.

## Input: one domain, or a domain with subdomains

There are exactly two modes:

```bash
python3 -m zer0x run -d example.com   # this domain only, no enumeration
python3 -m zer0x run -s example.com   # domain + enumerated subdomains
```

One of `-d` / `-s` is required. (`--apex` remains as a legacy alias
for `-d`.)

An API is **never an input**. The tool discovers APIs itself from crawl
output, whether they live on the apex or a subdomain, groups them by base
(`https://host/api/v1`), and probes them with Kiterunner
(`kr scan <base> -w <wordlist> -o json`). Kiterunner is off by default and
runs only when enabled in `config.json` with a wordlist; the pre-run
estimate (wordlist lines × methods) must fit the request cap.

### Port scanning (nmap first)

nmap does discovery and service fingerprinting in one bounded, sequential
pass per unique IP (all A/AAAA addresses). CDN hosts are scanned on
80,443 only — edge ports are not the target's.

```bash
nmap --open -sV --version-light -T3 --max-retries 2 \
  --host-timeout 300s --max-parallelism 10 --top-ports 1000 -oX <file> <ip>
```

The default mirrors plain `nmap <ip>`: the **top 1000 ports**, **without
`-Pn`**, so host discovery behaves like stock nmap. `--host-timeout 300s`
is a ceiling, not a target — 60s was not enough for 1000 ports on a
filtered host, and hitting it would silently cut coverage. You can change
the port count in `config.json` (`nmap.top_ports`, e.g. `100` for speed);
`-Pn` is available explicitly via `extra_args`. **naabu is optional and
off by default** (`{"portscan": {"scanner": "naabu"}}` in config), in
which case nmap only fingerprints the open ports. The built-in scanner
(15 ports) runs only when nmap is missing or fails everywhere, and the
failure reason is shown. Port coverage is stated explicitly in the stage
notes and the report: a port outside the scanned set is **not scanned** —
a declared coverage limit, never a silent negative.

Optional `nmap` section in `config.json`:

```json
{"nmap": {"profile": "service", "extra_args": ["-T4", "--max-retries", "1"]}}
```

- `profile`: `safe` (default) | `service` (deeper version detection, OS
  detection when raw sockets are permitted) | `vuln_opt_in` (adds
  `--script vuln` — active probes, off unless requested by name).
- `extra_args`: an **allowlist** for timing/speed/depth flags only.
  Output redirection, scripts, target files, port expansion, explicit
  targets, and spoofing/decoy/proxy options are rejected at config load,
  before any target is touched. Commands run as argv, never via a shell.
- The effective settings and the exact command per host are recorded in
  the stage notes, the manifest, and the report (`coverage.nmap`).

### Liveness you can trust

A host counts as alive only when its **final destination** serves real
content. A 400/4xx/5xx is never alive, a redirect to a dead, error, or
external destination is not alive, and an empty 200/204 is not alive.
Redirects are traced hop by hop inside the scope gate, and the final URL
is recorded.

If httpx gets 401/403/406/429/503, that is not the final word: the tool
rechecks with browser-like headers over https and http, because real
sites often reject tool probes while working fine in a browser. A 2xx/3xx
on recheck means alive; a persistent refusal is `http_error` with the
status code shown in the terminal. Crawling still runs on proven-live
hosts only.

### Accuracy and loud failures

Any stage that falls back to a weaker path or finishes partially (a tool
missing or stalled, AI off because `config.yaml` is absent) prints a clear
warning at the time, and its result line says `INCOMPLETE`. A fast,
partial stage never looks like a fast, complete one. Partial tool output
is kept and parsed; anything not checked is retried via the built-in path
or recorded.

### Coverage-preserving resource limits

- **No crawl time limit, no byte/row cap on katana.** A large site takes
  as long as it takes and returns complete results. Katana output streams
  to disk, rows are parsed line by line, raw bodies are discarded, and
  ingest runs in priority-ordered SQLite batches, so memory does not grow
  with crawl size. Every URL is accounted for (kept / duplicate /
  out-of-scope, with explicit counts). Deduplication removes only
  exactly identical URLs — similar-looking URLs may be different
  endpoints and are never merged.
- **Aggregate crawl rate** (`--crawl-total-rate`, default 50/s) is divided
  among the active parallel workers with a per-host ceiling
  (`--crawl-rate`, default 20): one host runs at `-rl 20` exactly as
  before; four workers run at `-rl 12` each (48 total, not 80). The
  aggregate is recorded in the crawl notes and the report. nmap and other
  external tools keep their own limits.
- **OpenAPI discovery has its own budget** (`max_spec_probes`, default
  200), separate from the discovered-endpoint probe budget (500), so spec
  guessing can never starve real endpoints. Three common spec paths are
  tried per host first; the rest only on an HTML/JS signal
  (swagger/openapi/api-docs). Anything deferred by the cap is named, and
  discovered endpoints are never lost.
- **HTML is fetched once** and shared between crawl, JS harvesting, and
  API form reading via an exact-URL in-memory cache of extracted links,
  forms, and config signals (not page bodies). All form pages are still
  read — there is no cap that drops forms.
- **The one-hour wall clock is advisory.** Passing it records a warning
  and the run continues with all remaining targets and partial results
  preserved. It never cuts nmap/crawl, shortens a timeout, or silently
  skips targets.

### Subdomain takeover

Checked on **every** discovered subdomain, not a sample: Subzy when
available (`subzy run --targets <subdomains> --hide_fails`), otherwise a
deterministic DNS check during `resolve` — a CNAME pointing at a known
takeover-prone service whose target no longer resolves (NXDOMAIN) is a
suspect. NXDOMAIN alone is not a suspect, and a CNAME whose target still
resolves needs a Subzy fingerprint. Suspects become
`subdomain_takeover` findings with `inferred` confidence: no takeover was
attempted, and the finding says "verify this manually".

### Inventory and JavaScript analysis

The inventory is three separate collections — **files** (URLs with a file
extension), **endpoints** (API paths from every source), and
**parameters** (query strings, forms, OpenAPI, `${template}` expressions
in JS) — each split into `site` and `api` surfaces and analysed
separately.

All JS is read, with no cap: secrets, versions (matched against the
advisory table), backend hints (API bases, websockets), and weakness
patterns (`eval`, `innerHTML`, tokens in `localStorage`, hardcoded
encryption keys, debug endpoints). Each pattern is recorded with its
evidence as a `js_weakness_<kind>` finding at `inferred` confidence.

**Nothing real is dropped.** Filtering demotes confidence; it never
deletes the row. A demoted secret still appears as a
`secret_possible_placeholder` finding at `unknown` confidence, with its
evidence, for human review. Secret values are shown **in full** in the
report so you can judge immediately whether each one is real — which is
why the report carries a do-not-share warning. (`--mask-secrets` exists if
you need a shareable copy.) Secrets are never sent to the AI unredacted.

**Classification matters:** a visible admin panel, routes, and API
references are surface/recon, not a vulnerability, until unauthorised
data access, broken authorisation, or a real usable secret is proven.
Findings are labelled confirmed vs. needs-verification accordingly.

## Install (Kali)

```bash
git clone https://github.com/ZiadAbuHashima/Zer0xSecHunter.git
cd Zer0xSecHunter
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp config.yaml.example config.yaml   # then fill in your key
```

`config.yaml` holds only the API key and model names. **Never commit it**
— it is in `.gitignore`, along with `config.json`, `*.db`,
`ai-cache.json`, `run-*.json`, and `report-*`.

```yaml
api_key: "your-gemini-key"
model: "gemini-3.5-flash-lite"
synthesis_model: "gemini-3.8-flash"
```

Get a key from https://aistudio.google.com/apikey, or run
`zer0x config-init` to write both config templates for you.

### Updating in place

No download-and-delete cycle:

```bash
python3 -m zer0x update        # or: python3 update.py
```

This updates the folder in place from GitHub and never touches
`config.yaml`, `config.json`, or run folders (`zer0x-run/`, `run.db`,
`ai-cache.json`). A ZIP download (`Zer0xSecHunter-main`, no `.git`) is
converted in place on first update. If you edited tool files yourself,
the update stops and names them; `--force` backs them up under `.zer0x/`
first, `--rollback` returns to before the last update, and `--check`
only reports whether an update exists. There is no automatic update
check on every run — no network traffic behind your back.

Before fetching, the updater verifies that `origin` really points at
`github.com/ZiadAbuHashima/Zer0xSecHunter` (https/ssh, with or without
`.git`) and that the local branch is `main`; a wrong origin or branch
stops the update with nothing touched. The new HEAD must be a
fast-forward, and the before/after commits are recorded in
`.zer0x/last-update.json`. Honestly stated: there are **no signed
commits/tags**, so no signature verification is performed or faked. Trust
rests on git's authenticated transport to github.com plus the origin
check.

### External tools

These are Go/OS binaries, not Python packages, so they are not in
`requirements.txt`. `zer0x doctor` tells you what is missing and how to
install it.

| Tool | If missing | Install |
| --- | --- | --- |
| `httpx` | No built-in equivalent — required before a real run | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| `katana` | Falls back to the bounded built-in crawler | `go install github.com/projectdiscovery/katana/cmd/katana@latest` |
| `subfinder` / `dnsx` / `naabu` | Optional; built-in paths continue | `go install github.com/projectdiscovery/<tool>/v2/cmd/<tool>@latest` |
| `nmap` | **Primary port scanner**; without it only the built-in 15-port TCP scan runs | `sudo apt install nmap` |
| `subzy` | Optional; deterministic DNS check runs | `go install github.com/PentestPad/subzy@latest` |
| `searchsploit` | Optional; bundled advisory table runs | `sudo apt install exploitdb` |
| `waybackurls` / `gau` | Optional; the CDX API is tried and refusals recorded | `go install github.com/tomnomnom/waybackurls@latest` |

**Alternate binary names are handled.** ProjectDiscovery tools are often
installed under another name (e.g. `httpz` instead of `httpx`, while
Kali's stock `httpx` is the Python one). The tool tries
`httpx`/`httpxz`/`httpx-pd`/`pd-httpx` (same pattern for
katana/subfinder/dnsx/naabu) and verifies each candidate's `-version`
output mentions `projectdiscovery` before using it — the wrong binary is
never invoked. You can also pin a name in `config.json`:
`"tools": {"httpx": "httpxz"}`. `zer0x doctor` reports what it found and
where.

`zer0x config-check` verifies wordlist paths before a run (SecLists root
default `/usr/share/seclists`, Kiterunner wordlists
`/usr/share/wordlists`).

Katana always runs with `-jc` so links inside JavaScript are crawled, in
every mode. Headless mode (`-hl -no-sandbox`) is used **only** when
Akamai, Cloudflare, or similar bot protection blocks normal crawling —
never by default, because headless collects links more slowly.

## Commands

```bash
python3 -m zer0x run -s example.com     # full pipeline (see flags below)
python3 -m zer0x doctor                 # key, model, tools, spend so far
python3 -m zer0x self-test              # full pipeline on a local fixture
python3 -m zer0x inventory              # files / endpoints / parameters
python3 -m zer0x summary                # host counts for a run
python3 -m zer0x export                 # clean end-of-run JSON
python3 -m zer0x report                 # rebuild report from run.db
python3 -m zer0x error-journal          # recorded failures from run.db
python3 -m zer0x crawl-plan             # crawl decision for every host
python3 -m zer0x scan-js <file>         # scan a local JS file for secrets
python3 -m zer0x config-check           # verify wordlist paths
python3 -m zer0x config-init            # write config templates
python3 -m zer0x reask                  # re-ask pending AI decisions
python3 -m zer0x resume                 # same, after an AI limit ran out
python3 -m zer0x update                 # update in place from GitHub
python3 -m zer0x clean                  # delete generated outputs only
```

Useful `run` flags: `--yes` (answer checkpoints in advance),
`--estimate-only` (print expected AI calls, touch nothing), `--no-ai` /
`--offline` (fully deterministic, zero model calls), `--ai-single-shot`
(one end-of-run AI conversation), `--frugal` (bigger batches, no prose),
`--explain` (opt-in plain-language explanations; off by default),
`--max-hosts` (default 200), `--crawl-rate`, `--crawl-total-rate`,
`--crawl-concurrency`, `--feed <osv.json>` (fuller advisory data),
`--out <dir>`, `--config`, `--scan-config`, `--verbose`, `--no-color`.
Run `python3 -m zer0x run --help` for the full list.

`zer0x clean` lists what it will delete with sizes and asks first. It
removes run outputs only — never config, never code, and it **preserves
the AI cache by default** (delete it explicitly with `zer0x clean
--cache`). `--dry-run`, `--yes`, `--all`, and `--out` are supported.

Re-running the same command against an unfinished run resumes it:
completed stages are kept instead of wiped.

## AI usage: small, bounded, and honest

Deterministic rules run first; the AI only sees ambiguous or high-value
items: host classification, deep-crawl decisions, result reality checks,
secret triage, JS logic review, API surface review, parameter risk, and
scenario correlation. It never touches crawling, never raises confidence
to `confirmed`, and its output is always labelled as hypothesis or
needs-verification. Deeper AI roles add at most 3 sent calls per run.

- **Cache first.** Decisions are cached (`ai-cache.json`), so repeat runs
  do not re-spend quota. `clean` keeps the cache unless you say otherwise.
- **Estimate before you run.** `--estimate-only` prints expected calls,
  including payload-size chunking, before the target is touched.
- **If the AI limit runs out mid-run**, the run saves state, finishes the
  deterministic stages, and leaves pending decisions for `zer0x resume` /
  `zer0x reask`. Cached answers are applied even when the call cap is
  spent — the budget gates fresh calls only.
- **Every call is logged** (`model-calls.jsonl`): model, stage, prompt
  tokens (local estimate and provider-reported), cache tokens, thinking
  tokens, output, cap, and latency. Invalid model JSON is recorded as a
  skipped decision with its reason, never silently dropped.
- Measured on the local fixture, a full run costs about **2 model calls /
  ~2,229 tokens** (3 calls / ~4,362 with `--explain`). The binding
  free-tier constraint is calls per day, not tokens — check AI Studio for
  your current quota.

## Output files

Each run writes to its output directory (default `zer0x-run/`):

- `run.db` — full saved state (hosts, URLs, JS assets, APIs, secrets,
  findings, events). Reports and exports are rebuilt from it.
- Markdown report (English, terminal-friendly) + JSON payload.
- `crawl-urls` listing, inventory, manifest of executed commands, and
  `model-calls.jsonl`.

Output files are written with `0600` permissions. Remember: **secret
values appear in full in the report** so you can judge them at a glance.
Treat the report as sensitive and do not share it as-is.

## Quick examples

```bash
# Full proof with no real target (local fixture + model stub)
python3 -m zer0x self-test

# Check tools and key before a real run
python3 -m zer0x doctor

# See the AI cost before touching the target
python3 -m zer0x run -s example.com --estimate-only

# Real run, domain + subdomains, human checkpoints
python3 -m zer0x run -s example.com

# Single domain only
python3 -m zer0x run -d example.com

# Frugal: one AI conversation, no prose pass
python3 -m zer0x run -s example.com --ai-single-shot --frugal

# AI quota ran out mid-run? Finish pending decisions later
python3 -m zer0x resume

# Fully deterministic, zero model calls
python3 -m zer0x run -s example.com --offline
```

## State is not boolean

Hosts, findings, and secrets carry explicit states and confidence levels
(`confirmed`, `inferred`, `unknown`, needs-verification), and every
rejection keeps its reason. An empty section in the report says what was
checked instead of showing an unexplained blank.

## Limitations

- The bundled advisory table is a fixed snapshot; use `--feed` with an
  OSV export or searchsploit on Kali for wider CVE coverage.
- Complex authenticated flows (OAuth / 2FA / CAPTCHA) are out of scope;
  header-based auth from config is supported.
- Real katana/Kiterunner/Subzy/searchsploit output shapes vary by
  version; parsers are tolerant by design and unparseable lines are
  recorded, not fatal.
- The updater has no signatures (see above).
- Token estimates undercount Gemini by roughly 8%; provider-reported
  numbers in the call log are authoritative.

## Tests

```bash
.venv/bin/python -m pytest -q
python3 -m zer0x self-test
```

The suite (1000+ tests) covers the pipeline end to end on a local fixture:
liveness truth, crawl coverage, JS/API discovery, classification,
budgets, caching, resume, and the updater.

## Changelog (summary)

- **v1.17** — Resource-review fixes: separate OpenAPI spec budget, HTML
  reuse across stages, aggregate katana rate, source-map probe dedup,
  advisory wall clock, dead-config deprecation.
- **v1.16** — External-audit fixes: fixture scope locked to loopback,
  resume without wiping state, streaming crawl ingest, real HEAD probes,
  symlink-safe fixture writes, cache-first reask.
- **v1.15** — No crawl truncation, parallel host crawling, fast parallel
  JS analysis with live progress.
- **v1.14** — True liveness by final destination; katana invoked like a
  manual run; every external tool command audited against its official
  documentation.
- **v1.13** — Browser-header liveness recheck; nmap restored as primary
  scanner with stock top-1000 defaults; headless katana only when bot
  protection blocks normal crawling.
- **v1.12** — Deeper but bounded AI: JS logic, API surface, parameter
  risk, scenario correlation (max 3 extra calls/run).
- **v1.11** — Deterministic security checks on discovered surfaces,
  confirmed-vs-verify classification, scope/auth hardening.
- **v1.9–v1.10** — Live-run critique fixes: seeded high-value pages,
  secret/sink noise filtering, exact-duplicate-only URL dedup, no double
  crawl of www/apex.
- **v1.8** — Katana OOM root-cause fix, partial output kept, JS/API
  fallback independent of katana, English report.
- **v1.4–v1.7** — Single-shot AI, workflow inventory, AI-limit resume,
  simple `-d`/`-s` CLI, terminal UX with live progress, self-update,
  `clean` command.

## License

MIT © 2026 Ziad Abohashima. See [LICENSE](LICENSE). You may use, modify,
and distribute this software provided the copyright notice is kept; it is
provided without warranty.
