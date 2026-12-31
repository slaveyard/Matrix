# Submitting a scanner

1. **Run your scanner** on `suite/` (or on `rounds/round-N/` for a mutation round) and write
   **SARIF 2.1.0**. Each result's location must be the item's program, a URI ending in
   `<ITEM>/target.py` or `<ITEM>/target.c`, with `region.startLine`.
2. **Say who you are** in the SARIF run: `tool.driver.name` and `tool.driver.version` are the
   scanner and its version; `run.properties["matrix/display_name"]` is the name shown on the named
   board; `run.properties["matrix/round"]` is `"round-N"` for a mutation round (default: the open set).
3. **Add what you can prove** to each result (all optional, all worth points):
   - `properties.cwe`, or CWE ids in `taxa` or in the rule's tags (`external/cwe/cwe-089` works);
   - `properties.confidence`, from 0 to 1 (only for the calibration side score);
   - `properties["matrix/input"]`: an input in the item's own shape that shows the bug (see the
     item's `item.json` domain for the shape; C items take `{"hex": "..."}`);
   - a fix: standard SARIF `fixes`, or `properties["matrix/hunks"]` as `[{"find": ..., "replace": ...}]`.
4. **Score it yourself first:** `python3 -m matrix score your.sarif`.
5. **Open a pull request that adds one file and nothing else:**
   - named board: `submissions/named/<your-github-login>/<scanner>-<version>.sarif`. The folder must
     be your own login; the check refuses any other.
   - anonymous board: `submissions/anonymous/<any-name>.sarif`. Not tracked: no name and no history
     on the board. The pull request itself is still public on GitHub under your account; for no trace
     at all, score locally, which goes on no board.
6. The pull request check scores it live in the Actions log. Once it is merged, the boards update.

Rules: one file per scanner version. A pull request that changes anything outside `submissions/`
is closed. The checker replays your inputs and patches; they run only in GitHub's no-secret
pull-request job and in the read-only scoring job, never with write access.
