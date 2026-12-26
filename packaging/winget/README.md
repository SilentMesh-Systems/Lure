# winget (Windows Package Manager)

`manifests/s/SilentMesh/Lure/0.1.0b6/` holds the three manifests for **`SilentMesh.Lure`**
(version, installer, en-US locale), laid out as they would be in `microsoft/winget-pkgs`.

## Blocker: Lure ships no Windows installer or executable yet

winget installs only real installers (MSI, MSIX, EXE installers) or portable executables (a bare `.exe`, or a
zip containing one). It cannot install a Python wheel or run `pip`. Lure is released only as a wheel and an
sdist on PyPI, so **these manifests cannot be submitted today**. The installer manifest points at a file that
does not exist yet, with a placeholder (all-zero) hash.

## Smallest route: a portable `lure.exe` built with PyInstaller

- `lure_entry.py` is the entry point; `windows-exe.yml` is a **proposed** release workflow (not active: it is
  outside `.github/workflows/`) that builds `lure-<version>-windows-x64.exe` on each published release, checks
  it reports the right version, and attaches it and its `.sha256` to the GitHub release.
- Checked locally on Windows 11 with PyInstaller 6.22.3 and Python 3.13: a one-file `lure.exe` of about 10 MB
  builds, runs `lure --version` (`lure v0.1.0b6 by SilentMesh`) and writes a bait set with `lure generate`.
- The manifest uses `InstallerType: portable` with `Commands: [lure]`, so `winget install SilentMesh.Lure`
  puts `lure` on the PATH. No installer, registry entries or admin rights.

## To publish (founder approval needed; not done)

1. Approve the exe: move `windows-exe.yml` into `.github/workflows/`. The next release then carries
   `lure-<version>-windows-x64.exe`.
2. In the three manifests, set `PackageVersion` (and the `InstallerUrl` / `ReleaseNotesUrl` version) to that
   release, set `InstallerSha256` from the attached `.sha256`, and move the folder to
   `manifests/s/SilentMesh/Lure/<version>/`.
3. Check on a Windows machine: `winget validate --manifest <folder>` and
   `winget install --manifest <folder>`, then `lure --version`.
4. Submit with `wingetcreate submit <folder>` (or a pull request to `microsoft/winget-pkgs`). A Microsoft
   reviewer and their automated malware scan check it; first submissions take a few days.

## Risks to weigh before step 1

- **Unsigned exe.** SmartScreen warns on first run, and PyInstaller one-file builds are a common antivirus
  false positive. A tool that writes files named `passwords_FINAL_v2.xlsx` may be flagged more readily.
  Code signing (an Authenticode certificate, a paid item) removes most of this; winget accepts unsigned
  portable apps, but its malware scan can still reject one.
- **`lure update`** installs with pip, which does not apply to the exe. Exe users update with
  `winget upgrade SilentMesh.Lure`; `lure update` should say so when run from a frozen build (a small code
  change, not in this PR).
- The optional `[ai]` extra (Anthropic triage) is not in the exe; Ollama triage needs nothing extra.
