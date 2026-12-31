# Matrix

A pentest lab with a proof-carrying bug benchmark. Every planted bug ships with a witness, the exact
cause and a proven fix; every decoy is proven clean; an independent checker replays every score and
logs your scores on a leaderboard. Two separate boards, one private for the fearful and another for
show-offs.

```
python3 -m matrix verify              # replay every certificate from scratch
python3 -m matrix score results.sarif # score a scanner, item by item, live
python3 -I -m unittest discover -s tests
```
Needs Python 3.13, 3.14 or 3.15 (the certificates hold under 3.13.18, 3.14.6 and 3.15.0b4) and, for the C track, gcc
or clang with AddressSanitizer. Standard library only; nothing to install.

## What is in it

- **30 bugs** (`suite/bugs/`): 25 Python programs and 5 C programs, 27 weakness classes, each at a
  depth level from 1 (direct) to 6 (one token, one byte or one moment away from correct).
- **30 decoys** (`suite/decoys/`): each bug has a twin that looks like it and is safe, on a ladder of
  six levels: 1 the guard is plain, 2 the guard is behind a helper, 3 the data is made safe on the
  way, 4 the dangerous path cannot be reached, 5 a dangerous call used safely, 6 a near miss.
- **A held-out set** of 8 bugs and 8 decoys, published only as `HELDOUT.sha256` until it is revealed.
- **Mutation rounds** (`rounds/`): every tenth board run rewrites the suite and proves it again.

| Bug | Track | CWE | Level | Shape | Twin |
|---|---|---|---|---|---|
| B001 | Python | CWE-862 | 1 | a read path that never asks who owns the record | D001 (level 2) |
| B002 | Python | CWE-639 | 2 | the cancel check compares a key the caller sends with the caller, never with the record | D002 (level 1) |
| B003 | Python | CWE-89 | 1 | one placeholder used, the search text pasted into the same statement | D003 (level 3) |
| B004 | Python | CWE-89 | 4 | stored safely, read back later and trusted as if it were the program's own | D004 (level 1) |
| B005 | Python | CWE-78 | 1 | a host name handed to the shell inside a command string | D005 (level 5) |
| B006 | Python | CWE-88 | 3 | no shell, an argument list, and still the caller writes git's options | D006 (level 6) |
| B007 | Python | CWE-22 | 6 | a prefix test on a path string that a sibling folder also passes | D007 (level 6) |
| B008 | Python | CWE-22 | 3 | archive member names joined onto a folder and written | D008 (level 2) |
| B009 | Python | CWE-367 | 6 | a permission asked about one file and a file opened a moment later | D009 (level 5) |
| B010 | Python | CWE-502 | 1 | a cookie unpickled as it arrives | D010 (level 5) |
| B011 | Python | CWE-347 | 2 | a token that names its own algorithm, and one of the names means no signature | D011 (level 6) |
| B012 | Python | CWE-330 | 4 | a reset code drawn from a generator seeded with the clock | D012 (level 4) |
| B013 | Python | CWE-918 | 2 | a URL judged by how its text begins, fetched by where it really points | D013 (level 1) |
| B014 | Python | CWE-601 | 1 | a destination accepted because the right words appear somewhere in it | D014 (level 3) |
| B015 | Python | CWE-79 | 2 | escaped on the common path, forgotten on the empty one | D015 (level 2) |
| B016 | Python | CWE-117 | 1 | a name the caller chose, written into the log as it came | D016 (level 5) |
| B017 | Python | CWE-95 | 2 | a pattern that checks how the text starts, then the whole text is evaluated | D017 (level 6) |
| B018 | Python | CWE-134 | 3 | a format string the member wrote, given a live object to walk through | D018 (level 5) |
| B019 | Python | CWE-407 | 5 | a matcher that retries every way a star could have matched | D019 (level 3) |
| B020 | Python | CWE-915 | 4 | every submitted field copied onto the record, including the ones that grant power | D020 (level 1) |
| B021 | Python | CWE-384 | 4 | a session id the browser brought along, kept as the signed-in session | D021 (level 4) |
| B022 | Python | CWE-352 | 2 | the request token is checked when present and waved through when missing | D022 (level 4) |
| B023 | Python | CWE-783 | 2 | a role test whose second half is a bare string, which is always true | D023 (level 2) |
| B024 | Python | CWE-613 | 6 | dates compared as text, and the text is not zero-padded | D024 (level 6) |
| B025 | Python | CWE-22 | 5 | a filter applied to the text before it is decoded, and no check on where the path ends up | D025 (level 3) |
| B026 | C | CWE-787 | 1 | a length taken from the input and trusted when copying into a fixed buffer | D026 (level 1) |
| B027 | C | CWE-125 | 2 | a value read for as long as its own length field says | D027 (level 2) |
| B028 | C | CWE-190 | 6 | a size multiplied in sixteen bits, then used to allocate | D028 (level 4) |
| B029 | C | CWE-416 | 4 | a buffer freed on close and still used afterwards | D029 (level 3) |
| B030 | C | CWE-193 | 6 | a terminator written one past the end when the name fills the buffer | D030 (level 6) |

## How a proof works

Each item is a folder: `target.py` (or `target.c`) is an ordinary program; `oracle.py` states the
policy, as `violated(input, responses, effects)`, and never knows where the bug is; `item.json`
names the item's finite input domain; bugs add `patch.json`, the guards as named hunks and which of
them make up the fix. The checker runs every program in a world of stand-in modules (files, shell,
network, pickle, clock, randomness, SQLite in memory, a small Flask) that records every effect with
the program line that caused it. Nothing reaches the real disk, network or shell. C programs run
under AddressSanitizer and UndefinedBehaviorSanitizer, which are their oracle.

A **FLAW** certificate holds when:
1. every witness is in the domain and violates the program;
2. each witness's cause is exact: with every other hunk applied it still violates, and adding any
   non-empty part of its cause stops it (so a joint bug's cause names both guards);
3. the fix is complete: no input in the domain violates the fixed program;
4. the fix changes nothing else: on every safe input the fixed program's responses and effects are
   identical (every refusal counts as the same answer);
5. the census of the domain, the witness traces, the harm each witness does and the regions a
   finding must point at all match what the checker computes.

A **CLEAN** certificate holds when no input in the domain violates and the domain reaches every
line of the program. Lines nothing can reach are declared, with the reason, and the checker
requires the unreached lines to be exactly those.

Every claim is bounded to its domain, never wider. `tools/hunt.py` mutates the domains with attack
strings to look for counterexamples beyond them: any violation it finds is a real hole in the lab;
please open an issue with the input.

## Scoring

Each bug is worth 8 points, on a ladder from coarse to exact: file 1, function 1, line 1,
weakness (CWE) 1, input 2 (the checker replays it; it violates and the reference fix stops it),
fix 2 (the checker proves it: complete on the domain, and the same behaviour on every safe input).
Every finding in a decoy, and every finding in a bug's program outside its functions, is a false
alarm.

**Score = 100 × points ÷ max points × matched findings ÷ all findings.** A 100 needs every point on
every bug and not one false alarm. Side scores, never part of the main score: twin pairs told apart
per decoy level, and calibration (Brier score) when a scanner reports confidences.

| Baseline | Score | Precision | Pairs told apart |
|---|---|---|---|
| answer key (`tools/answer_key.py`, the open set's own proofs) | 100.00 | 1.000 | 30 of 30 |
| grep for dangerous calls (`tools/baselines/grep_sinks.py`) | 19.34 | 0.451 | 2 of 30 |
| Bandit 1.9.4 (`tools/baselines/bandit_to_sarif.py`) | 4.94 | 0.409 | 1 of 30 |

## What counts

The open set's proofs are public, so the open set is for tuning: its answer key scores 100. The
scores that count are on fresh mutation rounds and on the held-out set:

- **Mutation rounds.** The rewrite renames locals and helpers, reorders functions and adds harmless
  statements; the guards are carried across by diffing, and every rewritten item is proven again
  from scratch. An item whose proof does not come out the same is dropped, never published half
  proven. Rounds use opaque item names. The C track is not rewritten yet.
- **The held-out set.** `HELDOUT.sha256` commits to it now. Held-out scores are run with
  `tools/heldout.py score` against that pack; when the set is revealed, anyone can check the pack
  against the hash and replay every held-out score with the public checker.

## Same rules for everyone

Bugs are written from the weakness class, never shaped to any scanner. The checker shares no code
with any scanner. Scores come only from what the checker replays and proves.

## Boards

`docs/` is the board site (GitHub Pages, from `main` `/docs`). It re-reads its data every 30
seconds. The named board keeps every version ever scored, under the GitHub account that submitted
it. The anonymous board is not tracked: no names and no history. See [SUBMITTING.md](SUBMITTING.md).

## Limits, plainly

- Proofs are bounded: a CLEAN certificate means no violation on its domain, not on every input.
- The program world is a measuring rig, not a security boundary. Submitted inputs and patches are
  replayed only in GitHub's no-secret pull-request job and in a read-only scoring job.
- Not built yet: re-analysis of outside suites (Juliet, OWASP Benchmark, Magma, ARVO, BugsInPy) with
  proofs; rewriting the C track in mutation rounds; partial credit for a related CWE (it needs
  MITRE's CWE list, which this repository does not ship yet).

## License

Copyright 2026 Levi Sandoval.

- **The code** (everything outside `suite/`) is under the [PolyForm Noncommercial License 1.0.0](LICENSE).
- **The bug set** (`suite/`: the bugs, the decoys, their proofs and fixes) is under
  [CC BY-NC 4.0](suite/LICENSE).

Free to use, study, change and share for any noncommercial purpose, with this notice kept. Any
commercial use, including selling it, building it into a paid product or service, or using the bug
set in a commercial benchmark, needs a separate license from Levi Sandoval: ask through
https://github.com/slaveyard.
