# repo-autopush

Keeps a sanitized copy of my local projects on GitHub, as private repositories, once a day.

The original project folders are never touched. For every project the script:

1. picks source files only (code, markdown, a few config names), skipping data, logs, build output, backups, bundled files and personal notes;
2. replaces personal details: e-mail addresses, user folder names, private hostnames and IPs, phone numbers and a private list of names and words kept outside this repo;
3. removes secret values found in local `.env` files and environment variables, then runs `gitleaks` on the result and redacts every finding;
4. refuses to push the project if any rule still matches or gitleaks still reports something;
5. commits the result into a separate mirror repository and pushes it to a private GitHub repo.

Repositories are created as private. Nothing here makes a repository public: `precheck <repo>` scans the mirror's whole history and prints the command to flip it, which is run by hand.

After each run the HEAD commit of every mirror is written to a daily manifest and stamped with [OpenTimestamps](https://opentimestamps.org/), so the date of each commit can be checked later against the Bitcoin chain. The manifests live in a separate `work-timestamps` repository.

## Use

```
python repo_autopush.py run --dry-run     # sanitize into a staging folder and report, push nothing
python repo_autopush.py run               # the daily job
python repo_autopush.py run --only NAME   # one project
python repo_autopush.py discover          # which folders would be picked up automatically
python repo_autopush.py precheck REPO     # before making a repository public
```

Projects come from `config.json` (explicit list with include and exclude patterns) and from automatic discovery under a few root folders: a folder is picked up when it has at least 5 source files, was edited on at least 3 different days and was touched in the last 60 days. Unchanged projects are skipped by comparing file sizes and modification times, so a normal run only reads what changed.

Status after each run is written to `state/STATUS.md`.

Note: redacting gitleaks findings is deliberately aggressive. A false positive, like a long constant that looks like a key, is replaced too, which can leave the mirror slightly different from the working code.

Built with coding agents.
