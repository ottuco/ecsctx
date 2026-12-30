# Changelog

## v0.20.0 (2026-12-30)

### Features
- Merge pull request #110 from ottuco/task/164322-token-reasons (c354be0)
- feat(auth): token_malformed, token_expired, token_invalid on auth.request_rejected (#164322) (ec75581)

### Other
- chore: secure coding rules, REVIEW.md and PR template from RUL-SD-003 1.2 (#160366) (#114) (598e613)
- docs(auth): token_invalid covers signature, issuer and audience only; a missing realm key is not a refused token (#164354) (83b0022)
- Merge pull request #91 from ottuco/security/161532-ci-pins (6605111)
- docs(changelog): point the token reasons at their own ticket (#164354) (44c354d)
- test(auth): token_malformed, token_expired, token_invalid reasons (#164322) (ed8f7dd)
- Merge pull request #109 from ottuco/task/164263 (44d4918)
- docs(changelog): v0.17.6, v0.18.0, v0.19.0 follow Keep a Changelog (#164263) (70f1649)
- Merge main into security/161532-ci-pins (#161532) (35eb322)
- ci: drop the issue_comment trigger and call our own workflows at @v1 (#161532) (32c3689)
- ci: pin claude-code-action to v1.0.289, what main's @v1 runs today (#161532) (8ee0743)
- ci: build with hatchling pinned by hash (build-constraints.txt) (#161532) (88f4a7a)
- ci: tests in their own jobs; later jobs take the uploads by artifact id (#161532) (05bbea6)
- ci: weekly Dependabot for action pins; matrix value via env; no default token in claude.yml (#161532) (fe0251b)
- ci: build and test in read-only jobs; write and publish jobs run no build code (#161532) (0722ec8)
- ci: pin pypi-publish to v1.14.3, the fix for GHSA-5xjx-3w67-w9x9 (#161532) (ff56463)
- ci: pin actions to SHAs, minimal permissions, no persisted credentials (#161532) (0efa95c)


## [Unreleased]

### Added

- `AuthRejection` reasons for a refused Bearer token on `auth.request_rejected`:
  `token_malformed` (not a decodable JWT), `token_expired` (past its `exp`) and
  `token_invalid` (decodes but is refused: signature, issuer or audience) (#164354, for
  #164322).

## [0.19.0] - 2026-12-15

### Fixed

- RQ: a call made from inside a job sent the wrong `traceparent`. `build_traceparent()`
  returned the worker process's trace, or `None`, because only the job's log lines
  carried its trace, not django-cid. `with_log_context` now sets the cid to the trace the
  job was queued in for the job's run and resets it after, so a call from the job sends
  the request's trace (#160121).
  - A job queued with no trace (a scheduler, a shell) starts a fresh W3C trace for each
    run.
  - A job queued inside a request or job that had a context but no trace gets a fresh
    one, which `LogContextWorker` shares with RQ's own lines.
  - A job that runs inside its caller (a sync queue) keeps the caller's trace.
  - The request's trace flags are not carried into a job: it sends `-01` (sampled).
- RQ: every scheduled job gets its own trace. With `CID_GENERATE` on, a scheduler sent
  django-cid's one trace for the process with every job it queued.
  `capture_log_context()` now sends a trace only from a request or a job (a context with
  a span), as the Celery publish hook does. In a request the span comes from
  `LoggingContextMiddleware`: a service that runs `CidMiddleware` without it now sends no
  trace with its jobs, and each job starts its own (#160121).

## [0.18.0] - 2026-12-15

### Added

- `new_trace_id()`: a W3C trace id, 32 lowercase hex. Set `CID_GENERATOR = new_trace_id`
  next to `CID_GENERATE = True`: a request with no `traceparent` then gets a trace id
  that Connect accepts, where django-cid's default (a dashed UUID) made
  `build_traceparent()` send a header Connect rejects (#160121).
- `ecsctx.contrib.django.ninja_logging.ninja_api_logging(api)`: the request and response
  lines `api_logging` writes for DRF views, for every operation of a django-ninja API
  (sync and async), with the same `api.*` events and masking. A throttled or invalid
  request is `api.request_rejected`, named by the exception ninja handled. Install
  `ecsctx[django,ninja]` (django-ninja 1.6 or later; `ecsctx[ninja]` alone also pulls in
  the `django` extra) (#163591).

### Changed

- **Breaking for DRF services:** the `django` extra no longer installs Django REST
  framework. A service that uses `api_logging` installs `ecsctx[django,drf]`; one that
  already lists `djangorestframework` itself needs nothing. `import ecsctx.contrib.django`
  works without DRF, and `from ecsctx.contrib.django import api_logging` still works with
  it; without it, that import says which extra to install. `api_logging` is no longer in
  the package's `__all__`, so `import *` works without DRF (#163591).
- A service on django-cid's default generator logs `trace.id` as 32 hex
  (`97e039f11c4b…`) where it logged the dashed UUID (`97e039f1-1c4b-…`). A saved
  search or dashboard on the dashed form misses lines from this version on.

### Fixed

- A stdlib log line's ECS fields reach the JSON: `ecs_event`, `http`, `url`, `error` and
  `labels` passed as `extra=` (as ottu-py logs `net.*` events) render as `event.*`,
  `http`, `url`, `error` and `labels`, masked as any other line. Every other `extra=`
  key is still dropped, and so is a listed one whose value is not an object (a flat
  `url` string would conflict with the ECS mapping) (`STDLIB_EXTRA_FIELDS`,
  `ecsctx.contrib.django.logging`). `labels` passed this way replace the labels bound in
  the logging context, as `labels=` on a structlog line does (#163593).
- Celery: a task's trace reaches django-cid, not only its log lines. `task_prerun`
  sets the cid to the caller's trace, or to a fresh one when none was propagated, and
  a span of the task's own; `task_postrun` resets both. Inside a task,
  `build_traceparent()` now returns `00-<the task's trace.id>-<span>-01`, where it
  returned `None` or the worker process's id (#160121).
- Celery: every beat run gets its own trace. The publish hook read the trace through
  django-cid, which with `CID_GENERATE` made one id per process (the first time anything
  asked for it) and sent it with every task; it now sends a trace only from a request or
  a task (a context with a span), so beat and a shell send none, and a prefork child no longer
  carries one task's trace into the next (#160121). In a request the span comes from
  `LoggingContextMiddleware`: a service that runs `CidMiddleware` without it now sends
  no trace with its tasks, and each task starts its own.
- Celery: an eager task with no headers keeps its caller's trace, under a new span.
  The trace's flags are not carried into a task: one sends `-01` (sampled), as a task
  did before, whatever flags the request arrived with.
- `get_trace_id()` converts a dashed UUID cid to its 32 hex digits, and
  `build_traceparent()` returns `None` for a trace id that is not W3C (32 lowercase
  hex, not all zeros) rather than a header the receiver rejects. `get_trace_flags()`
  returns `01` unless the cid's flags are two hex digits (#160121).

## [0.17.6] - 2026-12-10

### Added

- `ecsctx.pii.tokenize(value, field_type, *, wait=True)`: with `wait=False` the call
  never waits for a keyset to load. It raises `PIIKeysetNotReadyError` (new, in
  `ecsctx.pii`) while the provider has none. The logging path uses it, so a log record
  is never held up by Vault. `KeysetProvider.token_keyset_if_ready()` is the matching
  provider method. Its default calls `get_token_keyset()`, so a custom provider needs no
  change (#163351).

### Changed

- Vault provider: once keysets are cached, a caller that finds them stale starts one
  background refresh and gets the cached keysets at once. It no longer waits for Vault.
  A failed refresh is retried after 30 seconds (`FAILURE_BACKOFF_SECONDS`) (#163351).
- Vault down at boot: a log record no longer waits for the first keyset load. Until one
  loads, a value that would be tokenized gets its label (`[EMAIL-MASKED]`), never the raw
  value, and tokens resume once a keyset loads. Direct callers (`pii.tokenize()` with
  the default `wait=True`, `protect()`, `reveal()` and the `get_*_keyset()` methods)
  still wait for the first load and raise its error, as before (#163351).

### Fixed

- Vault provider: a failed keyset refresh hung the whole process. The refresh logged its
  warning while holding the provider's lock. Masking the warning's traceback asked the
  same provider for a keyset, so the thread blocked on its own lock while holding the log
  handler's lock, and every thread that logged or tokenized waited behind it. Seen in
  production on 2026-12-10 with `PII_PROVIDER=vault`; requests timed out. A service
  with `PII_PROVIDER=vault` should upgrade (#163351).
- Vault provider: a refresh that fails on the reveal keyset no longer leaves a new token
  keyset beside an old reveal keyset. Both swap in together or not at all (#163351).

## v0.17.5 (2026-12-02)

### Fixes
- fix(django): api_logging keeps the authenticator's refusal reason (#162363) (#94) (bcec676)


## v0.17.4 (2026-12-02)

### Fixes
- fix(masking): a W3C traceparent is never read as a card number (#162406) (#95) (c7d16a1)


## v0.17.3 (2026-11-25)

### Fixes
- Merge pull request #92 from ottuco/security/161533-vault-https (7e25d54)
- fix(pii): refuse a Vault address that is not https (#161533) (0acec73)

### Other
- build: cryptography floor at 46.0.2, what event_backend locks (#161533) (f73ddfd)
- build: keep the DRF floor at 3.15.2 so Django 4.2 services can take this release (#161533) (eaf58a9)
- build(deps): keep Django 4.2 supported (#161533) (3ae1050)
- build(deps): raise dependency floors past known advisories (#161533) (026c526)
- chore: secure coding rules and PR template from RUL-SD-003 1.0 (#160366) (#90) (013277b)
- Merge pull request #89 from ottuco/task/161044-ci-runners (5bad977)
- chore(ci): pin ubuntu-26.04 and move actions off Node 20 (#161044) (62434a9)
- chore: secure coding rules and PR template from RUL-SD-003 1.0 (#160366) [skip ci] (5b2b7c0)
- ci: dismiss approvals from bots (#87) (f69a03e)
- chore: secure coding rules and PR template from RUL-SD-003 1.0 (#160366) [skip ci] (21302ac)
- Merge pull request #85 from ottuco/ci/draft-pr-skip (433331a)
- ci: skip draft PRs and run checks on ready_for_review (7bb86bb)
- Merge pull request #80 from ottuco/ci/job-timeouts (d778716)
- Merge pull request #79 from ottuco/chore/ci-test-triggers (f4147f7)
- Merge pull request #82 from ottuco/test/xml-linear-time-budget (3090e2f)
- chore: secure coding rules and PR template from RUL-SD-003 1.0 (#160366) [skip ci] (1f4beb9)
- test: give the XML end-tag linear-time check a CI-safe budget (a6856c4)
- test: give the XML end-tag linear-time check a CI-safe budget (a018b87)
- test: give the XML end-tag linear-time check a CI-safe budget (ea97bda)
- ci: add timeout-minutes to jobs that had none (5f41b1a)
- ci: cancel superseded CI runs and cap job time (5dd1536)


## v0.17.2 (2026-10-13)

### Fixes
- fix(masking): keep every ecsctx-owned field on the masking-failure line (#160126) (8de6b9f)
- fix(masking): string keys under a skip key; _mask_dict uses its already-str key (#160126) (7cf68c7)
- fix(masking): a failed mask on a dict record ships a dict marker line, not a str (#160126) (99dc56e)
- fix(masking): never run a list subclass's constructor to rebuild a masked list (#160126) (18f9a5f)
- fix(masking): a body with integer keys or a list subclass that cannot be rebuilt keeps its line (#160126) (1ffc883)

### Other
- Merge pull request #76 from ottuco/fix/160126 (f31dff6)
- Merge pull request #77 from ottuco/chore/160284-release-by-pull-request (ea02487)
- ci(release): push the release branch and link the pull request, as workflows may not open one (#160364) (15d4180)
- ci(release): open a release pull request instead of pushing to main (#160284) (318f021)


## v0.17.1 (2026-10-02)

### Fixes
- fix(contrib): an Apple Pay token's network and type are words, as its display name (9efb3a6)
- fix(contrib): a wallet's base64 slot is never hex alone; its displayName never names a CVV (9dac34c)
- fix(masking): a whole hex id the guard skips holds a hex letter (9cf12af)
- fix(contrib): a displayName is letters, spaces and `.&-`, and optionally the last four (bac465b)
- fix(masking): the guard reads a text leaf's digits as the pci rules do, in one pass, skipping only a whole hex id (20a2877)
- fix(masking): the guard's card-number run skips a whole hex id of 24 characters or more (4285de8)
- fix(masking): a label rule that raises inside a keep match refuses the keep, raising nothing (4e7ac96)
- fix(contrib): a Google Pay token's signed message and signed key hold every field (56f2528)
- fix(contrib): a PKPaymentToken's displayName is the network's name and the last four (9b69a94)
- fix(masking): the guard refuses a keep match one of whose text leaves holds a card number (6f36003)
- fix(masking): text that names a CVV or SAD key anywhere keeps nothing (2594c71)
- fix(contrib): Ottu's wallet matchers keep a token only when every slot holds token text (f0c3662)
- fix(masking): a rule with both a field_type and keep = True is refused, not read as a keep rule (8f90e25)
- fix(masking): a label rule wins at any depth inside a keep match (74fc3c6)
- fix(masking): the text floor reads a CVV container that is not the key right before (7da3aca)
- fix(masking): a kept value's placeholder is named from the value it holds (2550cf4)

### Other
- Merge pull request #72 from ottuco/fix/160102-keep-rules-followups (20dbd5a)
- docs(masking): the guard's three exempt leaves, an XML tag's length, the hex letter (350f017)
- docs(masking): the cost paragraph's wallet-line figures after the guard's one-pass read (83dd6bd)
- docs(masking): what the text floor reads, and what only the key walk does (d49e060)
- docs(masking): what keep rules cost, measured; a label rule wins inside a keep match when it is the first match (011ad42)
- perf(masking): the text floor and the guard's card-run check read a wallet in microseconds (fc0bac9)
- docs(masking): what the text pass keeps of an entity-encoded or repr'd token, what never raises, what keep rules cost (e67140e)


## v0.17.0 (2026-10-01)

### Features
- feat(contrib)!: Ottu's WALLET_RULES ship wallet tokens as sent; WALLET_SAD_RULES label them as 0.16.0 did (e183276)
- feat(masking): is_kept and mask_outside_kept, for a service's own pass after ecsctx's (3d236eb)
- feat(net): redact_body leaves a kept value as it was sent (18173a9)
- feat(masking): a kept value is set aside before any content rule reads text (264c52a)
- feat(masking): keep rules, a service's own shapes of value that ship as sent (ECSCTX_MASK_VALUE_RULES) (efaad05)

### Fixes
- fix(masking): the guard's epoch-milliseconds exemption holds until 2065, not 2033 (c174b71)
- fix(masking): a keep decision on text parses it once (fae9f38)
- fix(masking): the guard exempts only epoch milliseconds from a card number's shape (eb9e1de)
- fix(contrib): Ottu's wallet matchers keep only a token whose every leaf is text (fdf734d)
- fix(masking): the guard reads a {name, value} pair labelled as card data (53d67ad)
- fix(masking): rule 2 reads a keep match the guard refuses as one nothing matches (3d4a6f0)
- fix(masking): a keep decision reads the text as written, so a duplicate key or a repr comment hides no card data (046acfb)
- fix(masking): configuring value rules forgets the strings known clean (aa5daf8)

### Other
- Merge pull request #71 from ottuco/feat/keep-rules (b1d1e55)
- docs(masking): a refused keep match asks no later rule; nothing but card data is read in a kept value (a403054)
- perf(masking): text whose hints select some rules asks the same tuple each time (21774f4)
- docs(masking): keep rules (c77385a)


## v0.16.0 (2026-10-01)

### Features
- feat(contrib): the wallet shapes are Ottu's WALLET_RULES, no longer in core (5a84d12)
- feat(masking): value rules, a service's own shapes of value masked as their label (ECSCTX_MASK_VALUE_RULES) (0801822)

### Fixes
- fix(net): a form value's end-tag check runs at a `<`, not at every character (3d60f6b)
- fix(masking): a `>` inside a quoted attribute value is the attribute's (492d64b)
- fix(masking): a record's rendering is masked again only where a placeholder can join a value (1d319f3)
- fix(masking): under pci, an email or phone number that holds a card-number run is the label (41f759b)
- fix(masking): XML card, CVV and SAD elements in free text (81675ea)
- fix(masking): an XML element's end tag is found once per text (4ff17e7)
- fix(masking): any key after a bare API-Key scheme is masked, before key=value (11f5ec3)
- fix(docs): the README and CLAUDE.md say what the code and Ottu's standard do (edc9111)
- fix(masking): cache a rule set's derived tuples by identity, never by hash (fd9599c)
- fix(masking): a bare API-Key scheme and its key are one value, as after Authorization (83773e4)
- fix(masking): a value split between a record's template and argument is masked in the record (a4c86bb)
- fix(masking): the text rules then redact_body never hash a token again (6815f03)
- fix(masking): a card truncation after an auth scheme is the credential's label (79193e0)
- fix(masking): a credential word before a container masks the whole container (4f6759a)
- fix(masking): a card-shaped user alone in a URL's userinfo is the label in text (1103bfd)
- fix(masking): the pci bare-digit CVV rule reads only a CVV beside its card (957f8d6)
- fix(masking): the filter reads a %-style template as CPython's % does (4da024d)
- fix(masking): a wallet token's payment data is [SAD-MASKED] in every pack (d30ff2f)
- fix(net): redact_body and the text rules mask an XML body's credentials (9cfa1ea)

### Other
- Merge pull request #70 from ottuco/fix/160054-masking-0156 (842ec51)
- test(masking): an argument whose __str__ raises RuntimeError leaves the marker (ff84e8a)
- test(net): many unclosed <key> and <token> tags in a body take linear time (3849f97)
- test(net): an element name holding a credential hint is a credential, as a query param is (fe921a5)


## v0.15.5 (2026-09-30)

### Fixes
- Merge pull request #69 from ottuco/fix/masking-followups (ac3735e)
- fix(masking): the docs name the one record that is still dropped, a dict msg with args (01082a5)
- fix(net): redact_body masks a bare token key as the key walk does (8419a90)
- fix(masking): a rendered record's arguments are masked with every pack (ce61e4a)
- fix(masking): a bytes template is read as masking decodes it, and keeps its arguments (8cbc1ff)
- fix(masking): a card key counts the digits it shows in a row, across truncations (67c59c4)
- fix(masking): the docs say what readers besides the formatter get, and list P-1 (82940f0)
- fix(masking): a filter's pci checks in the key walk read the process's packs too (253df69)
- fix(masking): a credential that is a card number's truncation is the label (e6e21a5)
- fix(masking): a card key counts a truncation's shown digits with those beside it (e5db615)
- fix(masking): a rendered record's arguments are masked with the process's packs too (f895b68)
- fix(masking): a record that would not format once masked is rendered and masked, never dropped (56d2e30)
- fix(net): redact_body masks in one call a card field that masking a credential uncovers (eda09cd)
- fix(masking): the README says where `#` ends a value, and that a token after a scheme is kept (8e916d1)
- fix(net): a run of quotes of either kind before a form value is structure (b8242a0)
- fix(masking): pci in force is the call's packs and the process's, together (f61d5c9)
- fix(masking): a card key refuses twelve digits showing beside its truncations, however joined (7d867a3)
- fix(masking): a %-style template masking rewrites is rendered and masked whole (1aa9c17)
- fix(masking): a masked card's 4-6-5 or 4-6-4 groups, and dashed ones, are read as one (f74e41b)
- fix(masking): a first-four mask is kept, and groups of four are read as one number (687ee5d)
- fix(masking): stars that could hide a card number are judged below twelve digits (cf70a2c)
- fix(masking): a card key's masked value is masked once (5b1dcd8)
- fix(masking): a card_num key, MIGS's vpc_CardNum among them, is a card key (2ab4706)
- fix(masking): a secret is judged as a URL or form encoding decodes it too (563db7c)
- fix(net): quotes doubled before a form value are structure, as in text (2e4ab9d)
- fix(masking): a credential value between escaped quotes runs to its matching one (b9fef18)
- fix(masking): a credential keyword that names a CVV masks its value as a CVV (c3402c3)
- fix(masking): a camelCase CVV key in text is masked (36cdd60)
- fix(masking): the keyed CVV rules are tried only near their words (297cfaa)
- fix(masking): a token after an Authorization scheme is not hashed again (58f3060)
- fix(masking): a token before a URL fragment is left as it is (39bdb9f)
- fix(masking): quotes doubled as CSV escapes one no longer hide the value after them (612f538)
- fix(masking): a filter's own packs decide whether a credential holding a card number is its label (e0d6e3a)
- fix(masking): a credential value in text never runs into a label (f7b2c53)
- fix(net): card, CVV and SAD query and form params are masked by their key (b816d6e)
- fix(masking): a keyed CVV in text is masked in every pack (69e2442)
- fix(masking): a URL's userinfo in text is masked, keeping its host (4713c1e)
- fix(net): redact_url masks a URL's userinfo and fragment (e493943)
- fix(masking): an Authorization header in text is masked as one value (e35571b)
- fix(masking): a credential value in text runs to its delimiter (f274067)
- fix(masking): with pci, a credential or payment id that holds a card number is its label (d0a5070)
- fix(masking): a token-shaped value that holds a card number is its label (64ad13f)
- fix(masking): a canonical UUID is never read as a card number (4a1a273)

### Other
- docs(masking): reflow the docstrings and comments this round touched (21447a1)
- docs(net): reflow redact_url's docstring (354f70f)


## v0.15.4 (2026-09-29)

### Features
- feat(masking): mask_secret masks a credential outside a mapping as its key would (48c0061)

### Fixes
- Merge pull request #68 from ottuco/fix/secret-masking (068dbb8)
- fix(net): literal secrets are masked in one pass (daa0813)
- fix(net): a closed JSON value that holds a card number is the label (5de3593)
- fix(net): a form value runs to & or whitespace, and only its end structure stays (2cfa7d5)
- fix(net): a form value in JSON-escaped quotes is masked as it unescapes (d22df7d)
- fix(masking): a marker in quotes is masked already, never hashed (f3b683b)
- fix(net): a JSON value's closing quote is left for the key it may open (53b9b67)
- fix(net): a JSON credential value runs to its closing quote or the end (27cefbf)
- fix(net): a quote ends a form value only where it could close a JSON string (d8b99bd)
- fix(masking): a quoted card number or placeholder is its label, not a hash of it bare (2d7e065)
- fix(net): a form value ends at an unescaped quote only (d7847ee)
- fix(net): credentials in URLs and bodies are masked as secrets, not [REDACTED] (3d61523)
- fix(masking): a card-shaped or placeholder credential is its label on every path (12c5685)

### Other
- docs(masking): mask_secret, mask_card_value and the net boundary's output (87e0335)


## v0.15.3 (2026-09-29)

### Fixes
- Merge pull request #67 from ottuco/fix/pair-locale-captions (9041d6e)
- fix(masking): a caption's translation reads through only beside its own caption (e069127)
- fix(masking): a pair's captions in other languages read through (8e1b046)


## v0.15.2 (2026-09-27)

### Fixes
- Merge pull request #66 from ottuco/fix/ottu-agreements-card-details (c65f6c0)
- fix(masking): an IBAN is found when a group of it looks like another's head (5c320e4)
- fix(masking): digits glued to a word that start a card number are a card's (49d182c)
- fix(masking): a card key counts a card number written with dots or slashes (92b5131)
- fix(masking): an IBAN is its country's registered length, not a mod-97 chance (e14ffb4)
- fix(masking): a card key refuses a value that could still show a card number (e6b68bb)
- fix(masking): the card rule's exclusions cover only what they name (c4b1a99)
- fix(masking): a truncation's stars are matched from the first one only (86c1131)
- fix(masking): a token ends a sentence; ptok: counts toward a credential (0f68e22)
- fix(masking): a card key refuses a value that still holds a card number (80ab2bc)
- fix(masking): the card rule reads a run of groups whole, and Luhn decides (9208ea7)
- fix(masking): only a real token passes as already masked, in values and in text (55bc9f6)
- fix(masking): a card number after a number that stands free is truncated (19b27bb)
- fix(masking): only the exact token shape passes as already tokenized (9e2fdc2)
- fix(masking): a card number touching other digits is still truncated (784503c)
- fix(masking): a "+" spares only a phone number in a phone field (b6c5464)
- fix(masking): a PII value with a PAN amid other text is its label, not a token (241792a)
- fix(masking): a card details value is masked as the holder's name (329db24)
- fix(masking): a saved card's agreements read through with Ottu's safe keys (a51faf3)

### Other
- docs(masking): the card rule's residuals and exclusions as the code has them (e3bc8f0)
- perf(masking): the card rule finds Luhn-valid stretches in one pass (46444ed)


## Unreleased

### Fixed

- A saved card's `agreements` read through with Ottu's safe keys
  (`ecsctx.contrib.ottu.masking.SAFE_KEYS`). Walked as part of the card, each
  auto-debit agreement id came out as `[CARD-MASKED]`. Without the list it
  stays masked.
- `card_details`, as a key or as a "Card Details" label beside a `value`, is
  masked as a name. It is one string of brand, holder's name, masked number and
  expiry, and nothing classified it, so the holder's name shipped in clear. A
  longer key (`card_details_url`) reads as before.
- With the `pci` pack, a value that a PII, secret, national-id or payment-id
  key would tokenize is its label (`[NAME-MASKED]`), not a token, when it holds
  a card number among other text. A card number typed beside a name
  (`customer_name: "Jane 4111…"`), or a full number in a card summary, was
  hashed with the rest of the value, beside the same PAN's truncation: the
  pairing PCI DSS FAQ 1117 forbids. The check fails closed: any run of 12 or
  more digits counts, so such a value holding a long reference number, a UUID
  or hex id with a long digit run, or (with `financial_ids`) a payment id gets
  the label too. In a phone field, a number written after `+` with at most 15
  digits (E.164) is the phone number and keeps its token.
- The `pci` card rule reads a whole run of digit groups, and truncates card
  numbers it shipped in clear under an unclassified key: one followed by a
  space and more digits (`5123450000000008 1234`), two side by side, one after
  a number that stands free (`point 1 <PAN>`, `qty 2 <PAN>`) or belongs to
  something else (`+965 5123450000000008`, `INV-2026 4508 7500 0000 1019`), a
  grouped one next to other digits (`2026 4111 1111 1111 1111`), one glued to
  a word in card-style groups (`Payer4508 7500 0000 1019`), and one grouped
  with invisible characters (a zero-width space) or Unicode dashes (an en dash
  for a hyphen; also under a card or name key). Unicode dashes group a card
  number only when its card-style groups are all of their run: with other
  digits in it (`5123–4500–0000–0008 12 25`) the dashes join a range, and the
  run is left whole, as in 0.15.1.
- Where the digits around a separator are one card or a card beside another
  number, Luhn decides: no output shows more than the first six and last four
  of any Luhn-valid reading of 12-19 digits, except over the digits the next
  two entries leave as something else's. `5123450000000008 12` is a card and a
  number (`512345******0008 12`; merged, it showed a last four of `0812`),
  while `4 111111111111111` and `6011000000000000 001` are one card each. Only
  an unbroken run splits off: a number written in groups is read whole with a
  short group after it (`5123 4500 0000 0008 12` → `512345********0812`), and
  `00` before a card is a Luhn-valid reading with it
  (`10:00:00 4111111111111111` → `10:00:004111********1111`). In a longer run
  written in groups, every Luhn-valid reading along the groups is truncated,
  overlapping ones as one span, including a card number's own when its
  card-style groups are glued to a word or to a truncation's stars
  (`Payer5123 4500 0000 0008 12 25` → `Payer512345******0008 12 25`). Accepted
  residual: a card that is not Luhn-valid itself (some 19-digit UnionPay),
  written as a Luhn-valid long group and a short tail, is read as a card and a
  number.
- Left whole, as before: a longer number written in groups with no Luhn-valid
  reading in it; an id glued to a word (`REF4111111111111111`,
  `req42 1695000000 123`); a phone number written after `+` with at most 15
  digits (E.164), even one that is also a card number's digits
  (`+378282246310005 12`); and a range joined by a Unicode dash, whose sides
  are read as two numbers, and never as one Luhn-valid reading across the dash
  (`20260901–20260903`). Accepted residuals: a card number in groups that are
  not card-style, glued to a word or to a truncation's stars
  (`Card5123 4500 000 00008 …`), or split by such a dash
  (`411111111111–1111`), shows what the rule reads of it; and the phone rule,
  which runs first in every pack, takes phone-shaped digits at a card number's
  end, and what is left of the card may no longer read as one: ten unbroken
  digits before a Unicode dash (`4731592604–8–7311` →
  `[PHONE-MASKED]–8–7311`), or a card's last digits with those after them
  (`2026-09-26 7112\t1817\t9153\t4791\t968 433 4111` →
  `2026-09-26 7112\t1817\t9153\t4791\t[PHONE-MASKED]`).
- An IBAN written in groups is left whole, and only the IBAN: its country's
  registered length, in groups of four joined by single spaces, with check
  digits that hold (mod 97). Digits after it, or after a tab or a line break,
  are read as any others (`DE89 3704 0044 0532 0130 00\t4111 1111 1111 1111`
  truncates the card, as in 0.15.1). After a bank code with letters
  (`GB33 BUKB`, `IT60 X054`) the digits start a run of their own, and are the
  IBAN's only when the IBAN ends where the run does:
  `GB33 BUKB 2020 1555 5555 55` is left whole (it was part-truncated), and
  `GB28 BUKB 4111 1111 1111 1111`, 24 characters where a UK IBAN has 22,
  truncates the card. Accepted residual: a card number after a country code,
  check digits and a bank code with letters, together exactly that country's
  IBAN length with check digits that hold (one time in 97), is read as that
  IBAN (a 16-digit card after a four-character bank code makes 24 characters:
  Saudi Arabia's, Pakistan's, Spain's and others' length). An unbroken
  12-19-digit run after an IBAN's check digits is a card number
  (`DE89 370400440532013000` → `DE89 370400********3000`).
- A card key refuses a value (`[CARD-MASKED]`) that could still show a card
  number once its card numbers are truncated: a run of card-number length
  beside the truncations, joined by the dots or slashes the rule never reads
  too (`4111.1111.1111.1111 5123450000000008`), the digits before a truncation
  counting with its first six (`Card5123 4500 000 00008 7354 6958 1147`), or a
  Luhn-valid reading the rule leaves in free text (a word's own digits, a
  truncation's, an IBAN's, a range's sides) showing more than its first six
  and last four.
  It showed the scan's result whenever the scan truncated anything, so a
  second card number in a shape the rule leaves went out beside the truncation
  (`REF5123450000000008 5123450000000008`), and a card number inside the exact
  token shape (`ptok:v1:4111111111111111AAA…`) passed as a token.
- A log message holding a long run of `*` is masked in linear time. The check
  for a truncated card number beside a possible CVV tried its stars from each
  one of them: about a second for 16,000 stars, and sixteen for 64,000.
- A value passes as already tokenized only in the exact shape ecsctx emits
  (`ptok:v1:` and 43 base64url characters): in `safe_tokenize`,
  `already_masked`, under a card key and in the credential text rules.
  Anything starting `ptok:` passed as one, so `customer_name: "ptok:Jane Payer"`
  shipped the name in clear, a phone field shipped `ptok:+378282246310005`, a
  card key shipped `ptok:<PAN>`, and `password=ptok:hunter2` shipped
  `hunter2`. In the credential text rules a real token may end a sentence
  (`password=<token>.` stays whole), and `ptok:` counts toward the eight
  characters a bare value needs (`Bearer ptok:hunter2` is masked).
- The phone rule no longer reads a country code and a truncated card number's
  first six as a phone number (`+965 512345******0008`).

## v0.15.1 (2026-09-25)

### Fixes
- Merge pull request #65 from ottuco/fix/crypto-key-names (b253e24)
- fix(masking): the key-algorithm text rule matches in linear time (ca06fdc)
- fix(masking): a key name that says it holds key material is a credential (8c6c40b)

### Other
- chore: shorter, generic comments for the key-material rules (2cdba49)


## Unreleased

### Fixed

- Key names that carry key material are credentials. A size, mode or
  algorithm between the stem and `key` let the value through (`aes256Key`).
  Now masked:
  - an algorithm, size or mode before `key`: `aes256Key`, `aesGcmKey`,
    `hmacSha256Key`, `3desKey`, `rsaKey`;
  - an encoding after it: `privateKeyPem`, `aesKeyBase64`;
  - `symmetricKey`, `cipherKey`, `cryptoKey`, `wrappedKey`, `rawKey`,
    `keyMaterial`;
  - payment-HSM keys as the last word: `zpk`, `zmk`, `tmk`, `bdk`, `ipek`,
    `kek`, `dek`.

  Names that only refer to a key stay readable (`sessionKeyId`, `keyAlias`,
  `tmkCheckValue`).
- The text rules mask the same algorithm- and encoding-named keys, for text
  that is not valid JSON.

## v0.15.0 (2026-09-24)

### Fixes
- fix(django): unhandled_exception masks the route's credentials in url.path (a4331e5)
- fix(django): mask the segments a route parameter fills, not every match (a61a49d)
- fix(django)!: api_logging names the route, not the path (d9d4234)

### Other
- Merge pull request #63 from ottuco/fix/api-logging-route-not-path (645c5a2)
- Merge pull request #64 from ottuco/fix/unhandled-exception-url-path (343df7a)


## Unreleased

### Changed (behaviour)

- `@api_logging`'s two messages name the route the request matched, not its
  path: `api request received: DELETE /v1/cards/<str:token>/`, where it was
  `… DELETE /v1/cards/9584184138614802/`. A path carries ids and credentials,
  and made every message unique, so the lines never grouped in Kibana. **The
  message text changes, so a Kibana saved search, alert or visualization on
  the old paths needs updating**: to the route, or to `url.path` for one
  specific path. The messages that change:
  - every route with a parameter;
  - every regex route (`re_path()`, DRF's routers), which reads as its
    pattern, parameters or not: `/api/payments/$`,
    `/api/payments/(?P<pk>[^/.]+)/$`;
  - every message of a service mounted under a prefix: the route leaves
    `FORCE_SCRIPT_NAME` out. Connect has both of the last two: `POST
    /b/pbl/v2/sign/` reads `POST /pbl/v2/sign/?$`, and its card deletion
    `DELETE /pbl/v2/card/(?P<token>[^/.]+)/?$`.

  A `path()` route without parameters, in a service with no mount prefix,
  reads as before. A view called without URL resolution (`APIRequestFactory`
  in a test) still names its path.

### Fixed

- `url.path` on the same two lines carried a credential in a path segment in
  clear (Connect's `DELETE /pbl/v2/card/<token>`, ottu_pg's
  `/v1/pbl/card/token/<str:token>/`). Each segment a route parameter fills is
  now masked by `mask_by_field_type(value, key_field_type(name))` when the
  engine classifies its name: `/v1/cards/[SECRET-MASKED]/`, or the bare
  `ptok:` token where PII tokenization is configured. A parameter it leaves
  alone (`pk`, `uid`) stays readable, and so does the mount prefix, unless it
  has the same text as a masked value. A value that shares its segment (a
  regex route's `(?P<token>[^/.]+)\.pdf`) is masked wherever it appears.
- `LoggingContextMiddleware`'s `unhandled_exception` line masks its
  `url.path` the same way. A view on a card route that raised logged the card
  token there in clear.

### Known

- Django's own `django.request` lines still write the raw path in their
  message ("Not Found: …", "Internal Server Error: …").

## v0.14.0 (2026-09-23)

### Features
- feat(masking): export key_field_type() for values that reach a log outside a mapping (e011a77)
- feat(masking): a key the service lists keeps its reference number readable (26b5799)
- feat(masking)!: walk a credential, CVV or SAD container instead of hashing it whole (1e92bda)

### Fixes
- fix(masking): an upper-case VALUE key is a pair too (43341b6)
- fix(masking): record timestamps read through a card object (659a2b8)
- fix(masking): an int that is a card number, and a bytes body, are masked like text (88f7807)
- fix(masking): skip keys skip the fields ecsctx owns, not whole subtrees (030f3f4)
- fix(masking): masking never makes a log call raise, nor lets the unmasked record out (1aacff6)
- fix(masking): mask a dataclass or namedtuple by its fields; never crash on one (469df2c)
- fix(masking): a {name, value} pair masks the value by the name beside it (cc18026)
- fix(masking): a bare `name` is a thing's name under a thing; amounts leave Ottu's billing (8fde3ca)
- fix(masking): never mask a boolean; keep a card list's PAN truncated (888c487)
- fix(masking): a national identity number is PII by its key, in every service (42c177f)
- fix(masking): classify the credential key names that reached logs in clear (c387fb7)
- fix(masking): a CVV key names the value and fails closed; a key about one is readable (2a20463)
- fix(masking): a tracking id is not track data; cryptograms and 3DS values are SAD (dc98c67)

### Other
- Merge pull request #62 from ottuco/fix/pairs-containers-false-positives (fb8ccb9)
- docs: describe the engine as this round leaves it (d4bd055)
- perf(masking): keep this round's rules off the hot path (c609215)


## Unreleased

From a live log review of ottu_pg and Connect on 0.13.0. Every change below
has a test that fails on 0.13.0.

### Changed (breaking)

- A credential, CVV or SAD key holding a container is walked, not hashed or
  labelled as one unit: the value in the log is a mapping. A card-shaped
  object under a credential key (a number plus an expiry — ottu_pg's saved
  card under `token`) is walked as the card it is.
- A PAN-shaped value under a credential key (`card_token`, a numeric
  `api_key`) is `[SECRET-MASKED]`, no longer truncated: truncation showed ten
  of its digits.
- A key the service lists (`ECSCTX_MASK_SAFE_KEYS`) keeps a digits-only
  reference number of up to 14 digits readable; 15–19 digits always truncate.
- `display_name` left the core safe keys (under a customer it is theirs).

### Added

- `ecsctx.masking.key_field_type(key)` — the type the engine gives a key name,
  for a value outside a mapping (a URL segment).
- Key rules: national ids (`civil_id`, `passport`, `qid`, `iqama`, `cpr`, …) →
  `ssn` in every pack; payment cryptograms and 3DS values (`cryptogram`,
  `cavv`, `ucaf`) and chip data → `sad`; credential names that reached logs in
  clear (`HTTP_AUTHORIZATION`, `Cookie`, `passphrase`, `vpc_AccessCode`, …).
- Ottu preset: MPGS's CVV verdict codes, acquirer references and the fee
  breakdown keys.

### Fixed

- A customer's name in a `{name, value}` pair (Connect's `order_description`)
  shipped in clear while the field id was tokenized; a pair's value is now
  masked by its identifier, whatever the case of its keys (`VALUE` too). The
  same closed `{"name": "cvv", "value": "123"}`.
- `track_id` / "Track ID" read as track data; a CVV key missed `security-code`
  and masked MPGS's CVV verdict; a bare `name` under a thing (payment method,
  merchant) was a person; booleans were masked; a card list lost its PAN
  truncation; an int PAN and a bytes body shipped in clear.
- A dataclass's fields shipped in clear inside its repr (the Trandata leak).
- Masking could make a log call raise (namedtuple, cyclic or deeply nested
  input); it now never does, and a failure replaces the message whole.
- `service`/`log`/`trace` skipped their whole subtrees, so a caller's
  `service.card_number` shipped in clear.

### Known

- `_mask_json_text` still rescans a whole JSON text as prose, so the
  reference-number exemption does not reach a body logged as text.

## v0.13.0 (2026-09-22)

### Features
- feat(masking)!: walk a card object; stop masking names that name no person (04a0b4b)

### Other
- Merge pull request #61 from ottuco/fix/card-container-and-key-false-positives (3f88c22)
- refactor(masking): the key-classification order is written out, not implied (eeeef78)


## v0.12.0 (2026-09-22)

### Features
- feat(masking)!: a PAN outranks its key; expiry is readable; a card key shows what is not a PAN (a86feaf)
- feat(masking)!: brackets mean nothing survived; a truncated PAN is bare (18ddcd8)

### Fixes
- fix(masking): the standalone-CVV rule stops eating response codes (e7fff60)

### Other
- Merge pull request #60 from ottuco/fix/masking-false-positives (dc72224)
- Stop documenting expiry as a name no service may whitelist (d220b55)
- docs+test: correct the deferred example, pin how narrow the pass-through is (785ab8c)


## v0.10.0 (2026-09-19)

### Features
- Merge pull request #59 from ottuco/feat/bare-tokens (9754685)
- feat(masking)!: log tokens bare (ptok:v1:…); a null under a sensitive key stays null (24f876e)


## Unreleased

### Changed (breaking)

- A tokenized value is the bare token again, `ptok:v1:…`, as it was in 0.6.x
  (and as the README showed), not `[EMAIL-MASKED:ptok:v1:…]`. A `[LABEL]`
  stands only where no token can: PII tokenization not configured or failing,
  or a type that is never tokenized (`[CVV-MASKED]`, `[EXPIRY-MASKED]`,
  `[CARD-MASKED:411111******1111]`). A search on a token that spans this
  release matches the new documents exactly and the older ones by substring.
- A null under a sensitive key stays null. It used to become a masked
  marker (a token of the text "None"), which read as a value that was hidden.

### Added

- `ecsctx.contrib.ottu.masking.SAFE_KEYS` includes MPGS's
  `authorizationResponse` (the acquirer's processing and response codes).

### Changed (breaking)

- **Brackets now mean nothing survived.** A masked value that still carries
  something real is rendered bare: a token was already bare since 0.10.0, and a
  card's truncation now joins it — `450875******1019`, not
  `[CARD-MASKED:450875******1019]`. A bracketed label stands only where the
  value is gone: `[CVV-MASKED]`, `[EXPIRY-MASKED]`, and `[EMAIL-MASKED]` and
  friends where no token could be made. One rule for a reader: brackets mean
  there is nothing here, bare text means this IS the value.

  The wrapper was doing three jobs that now need the truncation's own shape —
  the BIN, a run of stars, the last four — to be recognised directly:
  `already_masked()`, `mask_card_value()`'s `_SINGLE_MARKER`, and
  `_text_has_card_context()`. The last one matters most: rule 15 runs before
  rule 17, so by the time the CVV rule looks at a string the PAN is already
  truncated, and the truncation is the only card context left. Without it a
  CVV sitting beside a masked PAN would silently stop being masked.

  `already_masked()` is now an anchored `fullmatch` rather than a substring
  test, so a marker-shaped fragment can no longer vouch for the value around
  it. Values masked by an earlier release — `[CARD-MASKED:…]`,
  `[EMAIL-MASKED:ptok:…]` — are still recognised, so re-masking an old
  document is still a noop.

- **A PAN is truncated whatever key it arrived under**, instead of being
  tokenized when the key says PII. Customers mistype the card number into the
  name box, and the key used to win: with a keyset configured, a record holding
  the PAN in a card key and in a name key carried a truncation AND a keyed hash
  of the same PAN. That is the combination PCI DSS FAQ 1117 warns about, and
  the one `mask_card_value` already refuses by never tokenizing — the card path
  honoured the rule and every other path ignored it, so a key ecsctx recognised
  as PII came off worse than one it did not recognise at all. Now covers name,
  email, phone, address, generic, secret and the rest; gated on the `pci` pack,
  like every other card rule, so a service that never opted in is unaffected.

- **Expiry is no longer masked.** It is Cardholder Data, not Sensitive
  Authentication Data: PCI DSS forbids storing SAD (CVV, full track, PIN) at
  all, but permits storing expiry with protection, and only the PAN must be
  rendered unreadable. `[EXPIRY-MASKED]` sat above the requirement and cost the
  one thing worth reading — an expired-card decline. Expiry keys are no longer
  classified, and are listed in `SAFE_KEYS` so they also escape a PII
  container's sweep; their values are still content-scanned, so a PAN pasted
  into an expiry field is still truncated. CVV is unchanged.

- **A card key shows what is not a PAN.** `{"card_number": "not-a-number"}` was
  `[CARD-MASKED]`, and so were a gateway token, a scheme name and an error
  string — identical, in the one field someone debugging a decline looks at.
  Fewer than 12 digits cannot be a PAN (the shortest issued), so the value
  reads through. Twelve or more is content-scanned rather than collapsed, so an
  embedded PAN is truncated with its context intact
  (`card 4508 7500 0000 1019 visa` → `card 450875******1019 visa`); if the scan
  finds nothing to truncate the value is still refused, because
  `4508750**0001019` keeps 14 of 16 digits with no run for the rule to catch.

- An **empty value stays empty** instead of becoming its type's label.
  `{"address": ""}` used to render `[ADDRESS-MASKED]`, which reads as though
  something had been hidden; nothing was there. Same reasoning as a null
  staying null. The CVV rules no longer route through `mask_by_field_type("")`
  to spell their label, since that made them depend on this.

### Fixed

- The credential text rules no longer read an existing token as a credential
  value (`token=ptok:v1:…`), so masking masked text again changes nothing.
- The standalone-CVV rule — a bare 3-4 digit group, the loosest rule in the
  file — no longer destroys three- and four-digit data that is not a CVV. It
  fired on any such string whatever key it sat under, so a payment gateway's
  own logs rendered every PSP response code (`"000"`, `"101"`, `"199"`), every
  `Content-Length`, and every HTTP status inside a message as `[CVV-MASKED]`:
  the one field an operator needs to read a decline. Two fences now apply.

  It never runs over a **whole scalar field value**, only over prose. A field
  value has a key to be judged by, and the key rules have already had their
  say; this is the same reasoning that has always exempted ints and floats
  (`{"code": 400}` was safe, `{"code": "400"}` was not — and a PSP sends
  JSON, where codes are strings).

  In prose it runs only when the text carries **card context** — a card-shaped
  digit run, or the word card/pan/cardholder/credit/cvv/cvc/security. A CVV is
  worth nothing without the PAN it belongs to, and a 3-4 digit group with no
  card anywhere near it is a status, a count or an amount. A keyword-anchored
  CVV (`cvv=123`, `"cvv": "123"`, `the cvv is 123`) is unaffected: rules 4, 5
  and 9 match it whatever else the text holds.

  Two cases of the documented space-cascade bug are fixed by this and have
  been promoted out of its strict-xfail list.

### Known

- A 12-19 digit string still masks as a card under any key, so an epoch
  millisecond timestamp sent as a string (`"1727394279301"`) renders as
  `*********9301`. Narrowing it means gating the rule on a card
  IIN, which changes a deliberate fail-safe contract ("any 12-19 digit run is
  a card"). A Luhn check is **not** the fix: PANs in live test use exist that
  fail Luhn (`4508750000001019`), while epoch timestamps exist that pass it
  (`1727394280470`) — it would unmask a real card and keep a timestamp masked.

## v0.9.0 (2026-09-19)

### Features
- feat(masking)!: a service lists its own safe keys; Ottu's names leave the core list (4515b68)

### Fixes
- Merge pull request #58 from ottuco/fix/json-body-masking (1251b2e)
- fix(masking): refuse every card/expiry safe key and names ending in a CVV or credential word (e538bbe)
- fix(masking): mask JSON text by key, keep masked JSON valid, drop key false positives (3c5834b)


## Unreleased

### Added

- `ECSCTX_MASK_SAFE_KEYS` (Django setting or env var) and
  `ecsctx.masking.configure_masking_safe_keys()`: key names a service's own
  payloads use for things that are not PII, which the key rules then leave
  alone. It extends the built-in whitelist and cannot shrink it; a listed key's
  value is still content-scanned. A card or expiry key, or a name ending in a
  CVV or credential word (`card_number`, `pan_no`, `expiry_month`, `card_cvv`,
  `db_password`, `oauth_token`, …), names the value itself and is refused: the
  call raises, and from the setting or env var it stays masked, warns once and
  fails the Django boot check. A flag or status about one (`cvv_required`,
  `tokenization_status`) can be listed.
- `ecsctx.contrib.ottu.masking.SAFE_KEYS`: Ottu's names for that setting
  (`pg_name`, `cvv_required`, `cvv_required_for_card_payment`, and the six
  names below). A service opts in with
  `ECSCTX_MASK_SAFE_KEYS = [*SAFE_KEYS, ...]`; nothing installs it implicitly.

### Changed

- The built-in whitelist holds only names that mean the same in every service.
  `gateway_name`, `vendor_name`, `bank_name`, `install_name`,
  `installation_name` and `tokenization_status` moved to
  `ecsctx.contrib.ottu.masking.SAFE_KEYS`: a service that logs them lists them,
  or they are masked.

### Fixed

- A JSON object or list logged as a string is masked by its keys, as the same
  data logged as a dict is. A PSP callback's raw body used to get the content
  rules only, so a cardholder name or an expiry date inside it (`nameOnCard`,
  `name_on_card`, `expiry`, `expiry_month`) reached the index in clear. Strings
  up to `JSON_PARSE_LIMIT` (64 KiB) are parsed and walked with the key rules;
  a card or token object is masked as one unit, as in a dict; the text is
  re-serialised only when a key rule changed something, and the content rules
  still run once on the result.
- Masked text stays valid JSON. A quoted key with a bare `null`, `true` or
  `false` (or a repr's `None`, `True`, `False`) is left alone, where
  `"public_key": null` became `"public_key": [SECRET-MASKED]`; a masked
  number after a quoted key gets its marker in quotes (credential and CVV text
  rules). Unquoted `token=…` / `cvv: …` text is unchanged.
- `tel` is matched as a word of the key, so `hotel` and `hostel` are no longer
  phone numbers (`tel`, `tel_no`, `telNo`, `tel2` still are).
  `Sec-Ch-Ua-Mobile`, a standard client-hint header, is whitelisted.

## v0.8.3 (2026-09-19)

### Fixes
- fix(ottu)!: drop pg.payload_decrypted, a second name for crypto.payload_decrypted (b666cf0)

### Other
- Merge pull request #57 from ottuco/fix/drop-pg-payload-decrypted (0500198)


## Unreleased

### Removed

- `pg.payload_decrypted` (added in 0.8.2). The catalogue already had
  `crypto.payload_decrypted` for the same thing — an encrypted payload
  decrypted, `labels.cipher` naming the scheme, error when it failed — so the
  second name would have split every query that counts it. Log the KNET-family
  `trandata` failure as `crypto.payload_decrypted`.

### Added

- A catalogue test that fails when two domains name the same thing: an action's
  `<subject>_<verb>` may repeat across domains only for the boundary events
  (`request_sent`, `response_received`, `request_failed`, `request_rejected`).

## v0.8.2 (2026-09-18)

### Features
- feat(ottu): pg.payload_decrypted; mask a pre-serialised request body (c8e569a)

### Other
- Merge pull request #56 from ottuco/feat/pg-payload-decrypted (4e1a400)


## Unreleased

### Added

- `pg.payload_decrypted` (`PG_PAYLOAD_DECRYPTED`): a KNET-family PSP's
  encrypted `trandata` was decrypted, logged on failure at error. Connect and
  ottu_pg both decrypt it (ottu_pg's local `benefit.decryption_failed` is this
  event), so it is shared.

### Fixed

- `loggable_request_body` masks a body the caller serialised itself
  (`data=json.dumps(payload)`) by key, as it does a dict. A string body skipped
  key masking entirely, so only the eight OAuth-shaped body keys were redacted.
- `authkey` (Telr's merchant credential) joins the default secret body keys.

## v0.8.1 (2026-09-18)

### Features
- Merge pull request #55 from ottuco/feature/auth-reasons (c0ef34b)
- feat(ottu): auth reasons Connect logs — login refusals, revocations, token failures (d96a8b2)


## Unreleased

### Added

- Reasons Connect logs on shared auth events, declared in the catalogue so
  every service uses the same values: `AuthRejection.ACCOUNT_LOCKED` and
  `INVALID_CREDENTIALS` (login refusals), `TokenRevocation.USER_DEACTIVATED` on
  `auth.token_revoked`, and `TokenIssueFailure.CONNECTION_FAILED` / `REJECTED`
  on `auth.token_issued`.

## v0.8.0 (2026-09-18)

### Features
- Merge pull request #54 from ottuco/feature/catalogue-governance (8dda9d0)
- Merge pull request #53 from ottuco/feature/event-values (37ee704)
- feat(ottu): one vocabulary, enforced: naming rules, descriptions, docs page (70609ce)
- feat(events): Outcome and Reason; catalogue reasons are objects (1ac952f)

### Fixes
- fix(ottu): signature_verification_skipped requires the reason it promises (132caa0)
- fix(events): a reason needs a declared set; say why specs equal by value (f723e1e)
- fix(masking): keep exceptions, honour the exemption setting, walk PII containers (e57d2de)

### Other
- Merge pull request #52 from ottuco/refactor/remove-emit (9097484)
- Merge branch 'feature/event-values' into feature/catalogue-governance (909c012)
- Merge branch 'refactor/remove-emit' into feature/event-values (147dcb1)
- Merge remote-tracking branch 'origin/main' into refactor/remove-emit (b714bfb)
- Merge pull request #51 from ottuco/fix/masking-074 (f373b32)
- Merge branch 'feature/event-values' into feature/catalogue-governance (009cfd8)
- refactor(django): drop the exemption-setting bridge; one resolution path (34e84c3)
- Merge branch 'feature/event-values' into feature/catalogue-governance (e5b86d8)
- Merge branch 'refactor/remove-emit' into feature/event-values (5c1788d)
- docs: one blank line before v0.7.3 in the changelog (dbdf58c)
- refactor(events)!: remove emit(); one way to log an event (dd10c12)


## Unreleased

### Added

- **One vocabulary, enforced.**
  - `ecsctx.contrib.ottu.rules` holds the naming rules every Ottu event follows,
    shared or local: `<domain>.<subject>_<verb>`, a past-tense verb from
    `VERBS`, no known synonym (`SYNONYMS`: `inited` → `created`, `queued` →
    `enqueued`, …), no negation, and a description.
  - The catalogue's tests hold it to these rules. `register_ottu(local=...)`
    checks a service's own events at startup and raises `EventRuleError`
    listing every problem, before anything is registered.
- `EventSpec.description`: when to log the event and what success and failure
  mean. Every catalogue event has one.
- `docs/events.md`, generated from the catalogue with
  `python -m ecsctx.contrib.ottu.render_docs`, lists every shared event with its
  import, description, levels, reasons and fields. A test fails if it is stale.
- `docs/rules/log-events.md`: the rule each service copies into its
  `.claude/rules/`, so review catches what a rule cannot.
- `.github/CODEOWNERS` covers the catalogue.
- `ApiRejection.MISSING_HEADER` and `ApiRejection.INVALID_HEADER`: a header gate
  that refuses a request before the view reports `api.request_rejected`
  instead of an action of its own.

### Changed (breaking)

- `register_ottu(local=...)` refuses local events that break the naming rules.
- `pg.signature_verification_skipped` requires `event.reason`, as the #159487
  catalogue does; its description already promised one. It has no reason set
  yet, so it takes none until a service declares one.
- `registry.RESERVED_PREFIXES` covers every ECS field set (`file`, `host`,
  `network`, `process`, `source`, `destination`, `client`, `server`, …), not
  only eleven of them. A domain named after a field set reads, in every query,
  like the fields a document already carries.

- **`Outcome` and `Reason`** (`ecsctx.events`): outcomes and reasons are
  objects a call site imports, not strings it types. `Outcome` is ECS's closed
  set; an event's reasons are a `Reason` subclass passed as
  `EventSpec(reasons=...)`. `.ecs()` still accepts declared plain strings,
  rejects a member of another event's set even when its value matches, and
  always writes the plain value, so documents are unchanged.
- **Breaking:** `.ecs(reason=...)` on an event that declares no reasons raises.
  It used to accept any string, so a free-text reason reached the index
  unchecked. Declare the event's `Reason` class first. Eight catalogue events
  require `event.reason` but have no set yet, because no service logs one; the
  first that does adds the class to the catalogue.
- Every catalogue reason set is a `Reason` subclass next to its event:
  `OutboundFailure` (net/pg `request_failed`; `OUTBOUND_FAILURE_REASONS` is
  `tuple(OutboundFailure)`), `ApiRejection`, `AuthRejection`,
  `CacheWriteFailure`, `EligibilityRejection`, `OperationFailure`,
  `CheckoutFailure`, `CallbackRejection`, `CallbackSkip`, `TaskCancellation`,
  `WebhookFailure`, `WebhookSkip`.

### Removed (breaking)

- **`emit()` and everything built on it:** `emit`, `emit_pair`, `Call`,
  `UnknownEventError` (`ecsctx.events.emit`), and `route` / `FIELD_PATHS`
  (`ecsctx.events.fields`). There is one way to log an event — the service's
  own logger with the spec's payload:

  ```python
  # before
  emit(logger, PG_REQUEST_FAILED, "PSP rejected the call",
       outcome="failure", reason="http_client_error", status_code=400)
  # after
  logger.warning(
      "PSP rejected the call",
      ecs_event=PG_REQUEST_FAILED.ecs(outcome="failure", reason="http_client_error"),
      http={"response": {"status_code": 400}},
  )
  ```

  `emit()` chose the level out of sight of the call site, placed fields by
  kwarg name (an unknown or misspelled one silently became a `labels.*`
  value), and accepted an event as a string. `EventSpec.level` /
  `failure_level` stay as the declared intent; the call site picks the level.
  `Timer` and `timed()` stay: pass `duration_ns=t.ns` to `.ecs()`.
  A service still calling `emit` must convert before upgrading.

### Fixes

Found adopting 0.7.x in ottu_backend; each was present since 0.7.0.

- **Exceptions survive masking.** `exc_info` and `stack_info` are never masked.
  An exception passed as `exc_info=exc` (as the middleware's
  `unhandled_exception` line does) was turned into strings, so with
  `SentryIntegration` the line lost `error.stack_trace` and Sentry received no
  exception. The rendered `error.*` fields are masked as before.
- **`ECSCTX_MASK_EXEMPT_PATHS` always applies.** The exemptions now read the
  Django setting themselves (explicit call → setting → `PII_MASK_EXEMPT_PATHS`).
  Before, if anything masked before the first structlog line — the handler
  filter on a stdlib record — the env var was loaded and the setting ignored.
  The Django processor's bridge for the setting (`_auto_configure_masking`) is
  gone: one resolution path, not two that happened to agree.
- **PII containers keep their shape.** A dict or list under a PII key
  (`customer`, `billing`, `contact`, …) was masked into one string. Each field
  is now masked on its own: by its own key's type (an `email` field gets an
  email token, so the same address correlates across records), kept if a safe
  key (`id`, `customer_id`), else tokenized as the container's type. Card,
  CVV, expiry and secret containers are still masked as one unit. A service
  that logged such containers on 0.7.x sees the field change from a string
  back to an object in its index once.

## v0.7.3 (2026-09-18)

### Features
- feat(net): url_host, loggable_request_body, redact_url(secrets=), deny-list bodies (5704f40)
- feat(ottu): align the shared catalogue with Connect; register_ottu() (43a706d)
- feat(masking): content rules in packs; card/CVV/financial-id rules opt-in (e1e9e5e)

### Fixes
- fix(net): mask gateway bodies without log-record exemptions (242538e)
- fix(net): mask gateway bodies with nothing skipped (c6b5132)
- fix(events): warn once per retired name under concurrency; review nits (37ec549)
- fix(masking): mask each string to a fixed point; cache only fixed points (5382f3f)
- fix(masking): close the leaks review found; keep masking twice, cheaply (17104b1)
- fix(masking): mask every record in place again; keep the ADMINS rule (e7d6c34)
- fix(masking): JWT pre-check honours the rule's case-insensitivity (d698ba4)
- fix(masking): leave non-string args alone unless masking changed them (e02de78)
- fix(masking): never scan structural fields; exemption paths match at any depth (0e1b5ed)
- fix(masking): no match on digit runs touching letters; last 4 only below 15 digits (dc7f3d2)
- fix(masking): match key names by whole word, cache them, restore card keys (1063bec)

### Other
- Merge pull request #48 from ottuco/feature/catalogue-align (de1768f)
- Merge pull request #49 from ottuco/feature/net-parity (f0fb77e)
- Merge pull request #50 from ottuco/feature/masking-packs (f686c7a)
- Merge remote-tracking branch 'origin/feature/net-parity' into feature/masking-packs (206c124)
- Merge remote-tracking branch 'origin/feature/catalogue-align' into feature/net-parity (b459f06)
- Merge remote-tracking branch 'origin/feature/net-parity' into feature/masking-packs (d14ff26)
- docs: resolve the changelog merge left with conflict markers (5800653)
- Merge remote-tracking branch 'origin/feature/catalogue-align' into feature/net-parity (e6af61e)
- test: Connect's jade cases through the full logging pipeline (cd2e336)
- docs: masking packs, PCI opt-in and upgrade notes (4d2336f)
- perf(masking): try credential rules only near credential words; benchmark (05b8e3c)
- perf(masking): mask each record once; boot check accepts formatter masking (8481078)
- docs: implementation plan for masking packs (4bc9523)
- docs: design masking packs, one pass and precise rules for 0.8.0 (481dcb3)


## Unreleased

**Upgrading a PCI service (ottu_pg): enable the `pci` pack, or it loses PAN
and CVV content masking.** Card-number and CVV content rules, and the
IBAN/SSN/payment-id rules, are now opt-in packs:
`get_logging_config(masking_packs=("pci", "financial_ids"))`, or
`ECSCTX_MASKING_PACKS` as a Django setting or env var. That pair reproduces
0.7.x's content coverage. Key names (`card`, `pan`, `card_number`, `cvv`,
`securityCode`, `expiry`, `exp_month`, …) are masked in every service.

- Masking a Connect gateway-response record through `get_logging_config()`
  (handler filter + formatter): 486 µs → 47 µs, or 515 µs → 111 µs when the
  body holds a secret (0.6.8, formatter only: 18 µs; `scripts/bench_masking.py`).
  Content rules sit behind literal pre-checks with an early exit, credential
  rules are tried only near credential words, and key decisions are cached.
- A string is masked until a pass changes nothing (masking the CVV-shaped
  group after a PAN frees the PAN on the next pass), so the record the filter
  masks in place — what Sentry's logging integration reads — is complete on
  its own. Those fixed points are remembered, so the formatter's pass over
  them is a lookup.
- The correlation ids `session_id`, `trace` and `span` are never scanned
  (with `service`, `project`, `log`). A hex id starting with ten digits was
  being masked as a phone number: a digit run touching a letter is no longer
  a phone number. The card rule still matches a PAN followed by a letter
  (Track 2 data).
- Key names still match by substring, failing closed; `namespace`,
  `hostname`, `filename`, `token_type`, `tokenization_status` are safe keys.
  `user.name` is exempt from the name rule but content-scanned.
- PANs below 15 digits keep only their last 4 (PCI SSC FAQ 1091 covers them
  only for Discover); 15–19 digits keep first 6 + last 4.
- Card keys mask as in 0.6.8: a PAN value is truncated, a card object is one
  `[CARD-MASKED]`; expiry keys give `[EXPIRY-MASKED]` (they logged in clear
  since 0.7.0). Card values are never tokenized.
- `logger.info("%.3f", Decimal(...))` formats again: a number passed as a
  format argument stays a number unless its text holds something to mask. In
  structured fields every object, `Decimal` included, becomes its masked text,
  as in 0.7.x.
- Exemption paths anchor at the root or a payload container, so 0.6.x
  container-relative patterns (`payment_methods[*].name`) work again.
- A record masked with fewer packs is masked again by a filter with more
  (a PCI handler after a default one).
- `mask_sensitive_data` masks free-text `event.*` fields such as
  `event.reason`; only the bounded ones (action, kind, category, type,
  outcome, duration) are left alone.
- `ECSCTX_MASKING_PACKS` may be a list or a comma-separated string; an
  unknown pack name turns every pack on, warns once, and fails the boot
  check.
- The credential key prefix is bounded to 128 characters and the email rule
  to RFC 5321's lengths: a 20 KB run of `a-a-a-…` before `token` or `@` took
  seconds to scan. A credential whose key has 129+ characters before `_token`
  with no hyphen in them, or an email with a local part over 64 characters, is
  no longer masked by content (key-name masking is unchanged).
- The four non-ASCII letters `IGNORECASE` folds onto ASCII ones (`İ`, `ı`,
  `ſ`, `K`) are folded before the pre-checks, so they cannot skip a match.
- Boot check: Django's `AdminEmailHandler` counts as shipping only when
  `ADMINS` is set, so a stock project passes `manage.py check` with
  `ENVIRONMENT=prod`.
- The shared catalogue (`ecsctx.contrib.ottu`) carries ECS `category`, `type`
  and bounded `reasons` for all 63 events, aligned with Connect's
  definitions; `crypto.credential_resolved` is `debug` and
  `webhook.delivery_retried` is `warning`.
- A warning-level terminal event (`pg.request_failed`, `*_rejected`, …) now
  logs at **warning** through `emit(outcome="failure")`, not error; pass
  `level="error"` for an unexpected failure.
- `required` fields match what services emit: `cache.*` → `labels.cache`
  (+ `labels.cache_hit` on read, `labels.trigger` on invalidation), `net.*`
  → `labels.operation`, `task.*` → `labels.job`/`labels.queue`.
  `OUTBOUND_FAILURE_REASONS` is shared by `pg.request_failed` and
  `net.request_failed`.
- `ecsctx.contrib.ottu.api` is the `ecsctx.events.http` definition, so the
  catalogue and `register_http_events()` no longer conflict over `api`.
- `register_ottu(local=..., aliases=..., freeze=True)` registers the catalogue
  plus a service's own events (merged under shared prefixes).
- A retired event name warns once instead of on every log line.
- `ecsctx.contrib.net` gains `url_host()`, `loggable_request_body()` and
  `redact_url(url, secrets=...)` (literal values masked anywhere in the URL),
  so services can drop their own copies.
- `loggable_body()` uses a deny-list of unreadable content types instead of an
  allow-list of textual ones: JSON labelled `text/plain` or sent without a
  `Content-Type` is logged, and an HTML/PDF error body (4xx/5xx) is kept. A
  JSON body is masked by its keys before it is serialised.

## v0.7.2 (2026-09-17)

### Fixes
- Merge pull request #47 from ottuco/fix/159795-review-followup (a7415e2)
- fix(masking): address PR #46 review — doc drift and shared truncation (0f3a857)


## v0.7.1 (2026-09-17)

### Fixes
- fix(masking): truncate PANs to first6/last4 instead of full mask (07f80ed)

### Other
- Merge pull request #46 from ottuco/fix/159795-pan-truncation (ecd7800)


## v0.7.0 (2026-09-16)

### Features
- Merge pull request #29 from ottuco/task/158598-masking-filter (82319d5)
- feat(django): extend the masking check to the live logging tree (ab2eb8c)
- feat: expose MaskPIIFilter and install/uninstall_maskers at package root (614ffbc)
- feat(django): export validate_masking_config (0f5d6fc)
- feat(django): validate mask_pii_filter resolves to MaskPIIFilter (0b999f6)
- feat(django): add system check for PII masking configuration (39e3a22)
- feat(masking): tokenization, content/key rules, and MaskPIIFilter (e553341)

### Fixes
- test(django): cover the masking boot check (31d931d)
- test(masking): cover ecsctx.masking.install (89fdb3f)
- fix(django): wire mask_pii_filter into get_logging_config() by default (9ae7427)
- fix(masking): use tuples instead of dicts for pattern/keyword maps (fae01be)
- fix(pii): strip quotes and whitespace before AND after normalization (ac2a8e4)

### Other
- Merge pull request #45 from ottuco/chore/sync-init-version (0849dd2)
- Merge pull request #44 from ottuco/feature/shared-ottu-vocabulary (b409de7)
- Sync __version__ with pyproject (0.6.9) (4e7f81b)
- Merge origin/main (PR #43) into task/158598-masking-filter (bf19c6e)
- Merge pull request #43 from ottuco/feature/centralize-boundary-shapers (e4890da)
- Merge origin/main into task/158598-masking-filter + review fixes (4a4f0d4)
- Review fixes: UnicodeDecodeError catch, processor-order docs (496aa1d)
- Address review: outcome in required, auth mix note, renderer test (fda96be)
- Catalogue slice 3: threeds, net, task, cache, api, webhook, auth (8c45d63)
- Catalogue slice 2: payment + card domains (9eca7ec)
- Drop service legacy aliases from shared package (273c364)
- Add shared Ottu event catalogue (contrib.ottu), slice 1: pg + crypto (0e5f14c)
- Centralize ECS boundary shapers and normalizer processors (b52f8d0)
- docs(core): describe the masking engine and its submodules (1928a4c)
- docs(django): document the masking wiring and boot check (df4fe96)
- test(django): pin the callsite attribution assertions (da26844)
- test: assert whole values across the masking suites (f67b979)
- docs: describe the MaskPIIFilter masking setup (71f93d3)
- test: move the logging_state fixture into conftest (4698fca)
- refactor(masking): drop the unused _enabled flag (551b7e8)
- test(masking): port the full MaskPIIFilter case suite from ottu_pg (afc8bde)
- test(pii): cover ecsctx.pii.normalize (0961f57)
- test(masking): cover configure_masking_from_env, move normalize tests out (b64b11b)
- test(django): add end-to-end masking pipeline coverage, fix missing import (fb8a466)
- test(django): update test_django_processors.py for the MaskPIIFilter refactor (db08964)
- test(masking): drop stale _IS_MASKED_ expectation from empty-dict test (0639005)
- test(sentry): match masked auth-header assertion to current label format (237bf53)
- refactor(masking): drop the dict-level _IS_MASKED_ marker (9f57dfe)
- test(masking): update test_processors.py for the MaskPIIFilter refactor (315d5eb)
- refactor(django): move assert_masking_configured into contrib.django.checks (1696ffc)
- refactor(masking): unify already-masked marker for dicts and objects (bddb899)
- refactor(masking): move exemptions.py under masking/ (3d01d3f)
- refactor(masking): drop masking_is_disabled export (06b6fff)
- refactor(masking): split install_maskers()/uninstall_maskers() into config + handler variants (23beba9)
- refactor(masking): simplify install_maskers()/uninstall_maskers() (f7bcf7f)
- refactor(masking): delegate mask_sensitive_data processor to MaskPIIFilter (f0cbbe6)
- refactor(masking): move STRUCTURAL_ECS_KEYS to MaskPIIFilter as skip_keys default (1f8e2a2)
- refactor(masking): drop partial PAN reveal, always fully mask card numbers (a69c35f)
- refactor(masking): rename tokenize/mask/apply_all_patterns_masking for clarity (add4793)
- refactor(masking): centralize field-type rules via FieldRule, key detection via regex map (c7eda0b)
- chore: ignore __IGNORED__ directory (ec69ae2)
- refactor(processors): extract PII mask exemptions into ecsctx.exemptions (56043f0)


## Unreleased

- `ecsctx.contrib.net` gains the shared ECS boundary shapers: `ecs_url()`
(credential query redacted by default), `ecs_http()`, `parse_json_or_raw()`
- New structlog processors `normalize_url_field` / `normalize_payload_field`
(auto-shape `url=` / auto-parse bytes `payload=`), exported from `ecsctx`

## v0.6.9 (2026-09-12)

### Other
- Merge pull request #42 from ottuco/feature/pan-display-and-net-redact (ebe24ef)
- Review fixes: PAN idempotency, loggable_body fails closed, Django settings bridge (2813966)
- Display-mask PANs (12-19, first6/last4) and add contrib.net redaction (c92206f)


## Unreleased

- PANs are display-masked (`mask_pan`: first 6 + last 4, e.g. `411111******1111`) instead of tokenized, in free text and under card keys; coverage widened to 12–19 digits (Maestro–UnionPay) incl. bare `int` values
- New `ecsctx.contrib.net`: `redact_url` / `redact_body` / `loggable_body` ported from ottu_backend's net boundary, with `configure_redaction()` + `ECSCTX_REDACT_EXTRA_SECRET_KEYS` / `ECSCTX_REDACT_BODY_LOG_CAP` overrides
(explicit call > Django settings > env; no hard Django dependency)
- PAN display-masking is idempotent: a second pass leaves `mask_pan()` output
alone instead of degrading it to an opaque token
- `loggable_body` never raises: an unreadable body is omitted (`None`)

## v0.6.8 (2026-09-07)

### Other
- Merge pull request #41 from ottuco/fix/lowercase-boundary-messages (be9062e)
- Stop the mpgs masking test failing on a random token (b5ec357)
- Say what happened, not "inbound"/"outbound", on the API boundary (0.6.7) (0dce196)


## v0.6.6 (2026-09-05)

### Other
- Merge pull request #40 from ottuco/fix/service-target-clobber (2ebd7fd)
- Remove the committed .venv symlink, and stop it recurring (8baa4ca)
- CI: use setup-uv@v10.0.1 (no v10 major alias exists) (0976c6a)
- CI: upgrade actions to Node 24 versions (b7741a1)
- CI: pin uv to 0.12.9 (dbb3e8e)
- Regenerate uv.lock for 0.6.5 (e32366f)
- Stop clobbering caller-set service.* subfields, release 0.6.5 (514d4eb)


## v0.6.4 (2026-09-04)

### Other
- Merge pull request #39 from ottuco/fix/restore-http-boundary-events (209f7c5)
- Say why a refusal carries no error.type (8ef8982)
- Name the two boundary log lines, and time them (#159494) (be298ae)


## v0.6.3 (2026-09-04)

### Other
- Merge pull request #38 from ottuco/feature/159487 (9802e67)
- Merge pull request #36 from ottuco/task/159492 (2717770)
- Merge pull request #35 from ottuco/task/159491 (d5a7445)
- Merge pull request #34 from ottuco/task/159490 (4d6e509)
- Merge pull request #33 from ottuco/task/159489 (00a8c27)
- Merge pull request #32 from ottuco/task/159488 (bceb5b3)
- Say what CARD_KEYS holds, and test all seven token spellings (b8d58c7)
- Honour path exemptions for list elements, not just dict leaves (1a34df2)
- Mask the saved-card token too, not just the card (6b98f37)
- Stop reserving `level`, which never collided (7b38fab)
- Reject fields that collide with the ones emit_pair sets itself (93a8ffe)
- Add timed() and emit_pair(), so event.duration is implementable (#159492) (c1d360e)
- Pin the double-pass behaviour, and say in the README what is not repaired (d96a73d)
- Add the log-contract processor, in strict and repair modes (#159491) (597f2cc)
- Follow the live root allowlist, and reject a duplicated action (157a6a5)
- Add ecsctx.events: declared events, a registry and one emit() (#159490) (740a30f)
- Move the identity section out of the middle of the table (4394a87)
- Update the docs this change invalidated (d1ebc66)
- Resolve service identity from settings, not only the environment (13ecc55)
- Note what the container propagation widens (1a8631c)
- Sort imports and drop the one left unused (3a06ba5)
- Propagate card sensitivity into nested containers (ead6442)
- Teach the masker to recognise cardholder data (5bd4882)


## v0.6.2 (2026-08-11)

### Features
- Merge pull request #28 from ottuco/task/158768_sentry_integration_params (20a3583)
- feat(sentry): breadcrumb level + ignore_loggers on SentryIntegration (#158768) (0199b01)


## v0.6.1 (2026-08-10)

### Other
- Merge pull request #27 from ottuco/chore/158877_dependabot_upgrades (fdaa9ad)
- ci: warn future editors that the Django matrix pin dies on any re-sync (#158877) (c6859f6)
- chore(deps): upgrade vulnerable locked deps; test Django 4.2/5.2/6.0 explicitly in CI (#158877) (2783b92)


## v0.6.0 (2026-08-10)

### Features
- Merge pull request #22 from ottuco/bug/158767_sentry_processor (4bf322f)
- feat: ChainIntegration hook + ecsctx.contrib.sentry.SentryIntegration for masked in-chain Sentry events (#158767) (1b12a3a)

### Fixes
- Merge pull request #25 from ottuco/bug/158865-structlog-context-leak (08f2970)
- fix(contrib): clear stale structlog contextvars at request/job/task boundaries (ac296ff)

### Other
- Merge origin/main (v0.6.0 sentry work) — union test deps, regen uv.lock (d8547ee)
- docs(middleware): transport-neutral leak explanation — cover ASGI base-context inheritance, not just WSGI workers (#158865) (05b59be)
- docs: scope SentryIntegration to the native chain; drop vendor name from core docstring (#158767) (71479c3)


## v0.5.6 (2026-08-05)

### Features
- feat(processors): callsite_ecs_fields — log.logger + log.origin attribution (#158349) (c41f770)

### Fixes
- Merge pull request #21 from ottuco/bug/158762_log_level_exception (d4484bf)
- fix(formatters): normalize log.level "exception" -> "error" (#158762) (86c859e)
- fix(processors): consume exc_info fully in error_ecs_fields — safe for renderer-less pipelines (39ffdc2)
- fix(processors): render unhandled exc_info as ECS error.*, not stringified extra.exc_info (#158750) (6f530ac)

### Other
- style(formatters): add missing trailing newline (7340def)
- docs: add error_ecs_fields to the processor-chain order list (b563956)
- Merge task/158349-native-log-attribution (review fixes) into bug/158750_exc_info_error_fields (0c30db7)
- docs+test(attribution): address review — README chain/quickstart parity, import order, end-to-end tests (9a2eee5)
- chore: refresh uv.lock (5d81156)


## v0.5.5 (2026-06-11)

### Features
- Merge pull request #14 from ottuco/feat/configurable-root-fields (8c4024e)
- feat(processors): configurable root fields via ECSCTX_ROOT_FIELDS (1f84e42)


## v0.5.4 (2026-06-10)

### Fixes
- Merge pull request #12 from ottuco/133722-logging-correlation-fix (6bd921e)
- fix(processors): preserve log message, emit ECS event as dotted keys (b8e3372)

### Other
- Merge pull request #13 from ottuco/add-claude-github-actions-1781087512781 (b8621f8)
- "Claude PR Assistant workflow" (ec235f4)
- refactor(pii): make safe_tokenize public (was _tokenize) (b1eca74)
- chore: refresh uv.lock (stale ecsctx 0.4.2 -> 0.5.3) (2232186)
- refactor(context_binder): generic overridable base; no forced domain fields or auditlog (40f28b5)


## v0.5.3 (2026-06-03)

### Fixes
- fix(django): don't read settings in setup_logging (settings.py re-entrancy) (#11) (97e42cf)


## v0.5.2 (2026-06-03)

### Features
- feat(django): log ECS user.id + user.name in api_logging (#10) (b8ab412)


## v0.5.1 (2026-05-29)

### Fixes
- fix(django): honor ECSCTX_MASK_EXEMPT_PATHS at log time, not only in setup_logging() (769a89e)


## v0.5.0 (2026-05-29)

### Features
- feat(processors): path-aware PII masking with per-service path exemptions (62189d8)

### Other
- chore: stop tracking .serena/ and refresh uv.lock (ab61a63)
- docs: correct stale PII/crypto, Django, and naming claims in Markdown (ff3539c)


## v0.4.3 (2026-03-20)

### Fixes
- fix(processors): preserve structlog internal keys in reshape_log_event (7810539)

### Other
- chore: stop tracking .claude/settings.local.json (ed9bc72)


## v0.4.2 (2026-03-13)

### Features
- feat: add Django test project and fix lazy User import (ecd7fb9)


## v0.4.1 (2026-03-12)

### Features
- feat: enhance LoggingContext with labels support and reshape log event structure (e6ccb7b)
- feat: add timeout configuration for Vault HTTP requests and enhance PII provider documentation (2b043aa)
- feat: enhance PII configuration with environment variable support and access mode handling (ca3701c)
- feat: add PII tokenization and encryption module with normalization and keyset provider (73b0ebf)
- Merge pull request #5 from ottuco/readme_file_updated (dca15f0)
- feat : README.md file got updated. (2377b4a)
- feat(django): add Django middleware and processors with lazy settings loading (657f0f2)
- feat(django): add plug-and-play LOGGING configuration (99df5cf)
- feat: initial ecsctx package (4d18526)

### Fixes
- fix: enhance logging context reset handling to suppress RuntimeError (d33984b)
- fix: make Django processors read settings lazily (f53a486)
- fix: avoid circular import in django __init__.py (c71fb03)

### Other
- ci: add changelog generation to release workflow (996e000)
- refactor: rename package to ecsctx and update imports across the codebase (b95f626)
- refactor: rename package to ecsctx and update imports across the codebase (6b96482)
- Merge branch 'main' of github.com:ottuco/ecsctx (6b8f2de)
- Merge pull request #4 from ottuco/149309 (6167126)
- Fix: deep merge extra dict in LoggingContext.evolve() to preserve nested keys (63b72c5)
- Add: Celery context propagation utilities for logging context management (57f22de)
- Merge pull request #3 from ottuco/origin/Task-147936 (8a9ca7f)
- Add : missing `__doc__` (146517d)
- Update : `api_logging` decorator updated. (#2) (cc64510)
- Add : User Object serialization (#1) (69e457b)
- refactor: update LoggingContext attributes and ECS mapping for improved clarity (1a7da7c)
- refactor: simplify contextvars_injector and update README for dynamic merchant_id binding (16a5dbf)
- refactor: separate Django-specific code into contrib/django (56be223)

[0.19.0]: https://github.com/ottuco/ecsctx/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/ottuco/ecsctx/compare/v0.17.6...v0.18.0
[0.17.6]: https://github.com/ottuco/ecsctx/compare/v0.17.5...v0.17.6
