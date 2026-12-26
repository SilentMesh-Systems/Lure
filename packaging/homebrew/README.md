# Homebrew

`Formula/lure.rb` is the formula for a Homebrew tap. It installs Lure from the PyPI sdist into its own
virtualenv (Lure has no dependencies, so there are no `resource` blocks). It is pinned to
**0.1.0b6**: sdist sha256 `581b10f946e4ab0c62e039358e8ba64e3b0d08389e55b09d500b395e215c8b1d`, which matches
PyPI and the `SHA256SUMS` attached to the v0.1.0b6 GitHub release.

The `packaging` workflow installs and tests this formula on Linux and macOS runners on every pull request
that changes it, from a throwaway local tap. Nothing is published.

Once the tap exists, people install with:

```
brew install silentmesh-systems/tap/lure
```

## Published 26 Dec 2026

The tap is live at https://github.com/SilentMesh-Systems/homebrew-tap; its own CI installs and tests the formula on Linux and macOS. The steps below are how it was set up.

## Setup steps

1. Create a public repository **`SilentMesh-Systems/homebrew-tap`** (the `homebrew-` prefix is required for
   the short `silentmesh-systems/tap` name). An empty repo with a README and the licence is enough.
2. Copy `packaging/homebrew/Formula/lure.rb` to `Formula/lure.rb` in that repo and push to its main branch.
3. Check from any Mac or Linux machine with Homebrew:
   ```
   brew install silentmesh-systems/tap/lure
   brew test silentmesh-systems/tap/lure
   lure --version
   ```
4. Add the line to the README's Install section (already there, marked "after the tap is live").

## On each new release

Change `url` and `sha256` in the tap's `Formula/lure.rb` to the new sdist (both are on
`https://pypi.org/pypi/silentmesh-lure/<version>/json` and in the release's `SHA256SUMS`), then push.
`brew bump-formula-pr --url <sdist url> silentmesh-systems/tap/lure` does the same in one command.

## Notes

- **macOS:** Lure is tested on Linux and Windows only. The formula installs on macOS, and its caveats say macOS
  is not yet supported. Most Homebrew users are on macOS, so decide whether to announce the tap before macOS
  support lands, or announce it as "Linux (Linuxbrew), macOS preview".
- **homebrew-core** (plain `brew install lure`) would need a stable (non-beta) release, enough users to pass
  the notability check, and telemetry that is off by default or opt-in. The own tap has none of these limits.
- `lure update` upgrades pip installs; Homebrew users upgrade with `brew upgrade lure` (the caveats say so).
