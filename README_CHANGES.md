# Changes in vscpl2drv-tcpipsrv

Every change that goes into a release is listed here, newest release first.
Add each change under **Unreleased** when it is made. When a release is
tagged, rename **Unreleased** to the version and date, and start a new
**Unreleased** section above it.

## Unreleased

- Docs: link to the documentation at the top of the README
- vscp library b77097bc: VSCP event dates read from JSON and XML were one month late, and the legacy JSON key `vscpObId` is read
- Docs: install with apt from the VSCP apt repository, https://apt.vscp.org

## v15.2.0 - 2026-12-01

- Build against vscp v26.12.1.3 (was d75d4f5c6)
- Build against the latest vscp master (d75d4f5c6)
- Man page vscpl2drv-tcpipsrv(1) describes the driver and its configuration file. It is converted from man/vscpl2drv-tcpipsrv.1.md with pandoc when the driver is built and installed in share/man/man1; old man page scripts and generated files are removed
- Binary mode uses the stream prefix from the specification, `[0x55][version:3 | length:13]`, instead of a two byte length. Clients using the old framing must be updated
- Fix the sample users.json: passwords are md5("user:password") as the driver expects, so admin/secret works
- Add license and CI build badges to the README
- Fix the CI checksum step: readable SHA256SUMS files, bash 3.2 on macOS, and jobs that run in a subfolder
- Add scripts/download-artifacts.sh to download and verify the newest CI build artifacts
- CI writes a SHA256SUMS-<artifact> checksum file into every uploaded build artifact
- Fetch third-party sources with CMake FetchContent instead of submodules (0ed5cb7)
- Copyright year changed (7c95bcb)
- Change the license to GPL version 2 only (340bea0)
- Finish the move to mongoose and add authenticated binary mode (0477ecc)
- Updated mongoose to latest (69fe740)
- Updated submodules (ccd2913)
- Fix Windows CMake generator for VS 2026 runner (2c2241f)
- Fix Windows CI: update VS generator from VS17 2022 to VS18 2025 (edeb7e7)
- Exclude legacy tcpipsrv source from driver build (7d982bb)
- Fix macOS varargs compile error in command history output (2f980e0)
- Fix CMakeLists.txt: use correct path for vscp's mustache submodule (hyphen not underscore) and remove spdlog include directory from source files (e7a2f00)
- Fix CMakeLists.txt: use correct path third_party/crypto-algorithms (underscore not hyphen) (9d066a0)
- Fix: add missing submodule URL entries in .gitmodules for third-party/* paths (286621a)
- Initial plan (8f082b7)
- Updated submodules (56cabd2)
- Fixed missing images (5cf63c2)
- Updated copyright year (acff696)
- Added missing files (f246b8d)
- Submodules updated to latest (7847bf5)
- Added expat to macOS buildy (c7370d8)
- Another WIN32 fix try (84fb946)
- Added WIN32 _WIN32 define to make sure it is defined (b1042fe)
- Curl added (bda3160)
- Added doc skeleton (fe87a96)
- Fixed version parsing (9c43f3f)
- Added crosscompile for github actions (40515b2)
- Now compiles on windows (c40bb82)
- Added platform independet files (f45aab2)
- Added i/f picture (178198a)
- version information parsed fron version.h (c672c3b)
- Fixed github build action (a6b1890)
- Fixed console logging (72de455)
- Fixed error in vscode tasks file (c64587c)
- Added recurse of submodules to clone command (29332bf)
- Added compile switches for utf-8 support on the windows platform (23f82ac)
- Fixed problem with config read (a21b2dc)
- Readded vscode (13cf5c5)
- Bumbed version (c9aec3d)
- Updated readme with latest info (f200afd)
- Added vscp as submodule (125456f)
- Removed vscp submodule (b2fcd35)
- Added "receive-sent-events" switch to make it possible to filter events sent from our own client. Default is true. (4eff7dc)
- Updated version (fa5ab6b)
- Added info about CHANGELOG deprecation (efbf771)
- password samples changed to md5 hash (6bda550)
- Added .vscode to .gitignore to separated windows development easier (06ea4b7)
- Removed .vscode from repository (168dc31)
- Update (799b253)
- Update (74fac9d)
- Update (5c1ef4b)
- ...and 12 earlier commits (see `git log`)
- The Linux packages are built on Ubuntu 22.04, so they install and load on Debian 12 and Ubuntu 22.04/24.04, and the .deb depends on the runtime libraries the driver needs (it depended on libexpat-dev and libssl-dev)

## v15.0.0 - 2021-06-30

- Added changelog (1b20a64)
- Spelling fixed (00f0de4)
- Added compiler switch to remove abi warning for json lib. (14c088f)
- Added proper workflow action build script (aa37fa6)
- Fixed logging (2c7dc4e)
- Removed prefix from log (0e4a115)
- Fixed GUID mismatch (0eee014)
- Fixed bug in diagnostic flags (42d7fa6)
- First tests pass: Server starting and accept commands (faa0abf)
- Added config read (b9c78a8)
- Updated userlist (58ecd10)
- Updated encryption key (310f5e9)
- More clean up (9f5d4ec)
- Cleaned up (6a4f6d5)
- Updated copyright (fa8a6f4)
- Removed devicelist dep. from clientlist (03105f6)
- Turned on exception handling (50018f6)
- Raised privilieges for pack (0753862)
- NSIS installer is now automatically built on windows (f7404f0)
- First version of NSIS install s Please enter the commit message for your changes. Lines starting (dea748c)
- Fixed strdup incosistency (aca366d)
- Removed unused files (b4eeb99)
- Format (89f8a1c)
- Windows port changes (d5dedd9)
- Renamed (d921450)
- Added precompiled header file for windows (a4e5a1d)
- Added finder of pthreads on windows (1e81cc3)
- test (7f22926)
- Removed configure based files (a0bd6bb)
- Generator "zip" changed to "ZIP" for cpack (3133d0f)
- Fixed pandoc install (3dd571f)
- Added cpack (e245468)
- Added Pandoc to CI (97d18f2)
- Fixed typo (4e154c0)
- Added vscp base repo (f141a74)
- Rearranged cmake structure to be more modular (7a7f64a)
- Create cmake.yml (65c8d00)
- Changed build system to cmake (530bcfb)
- Removed VSCP base project as submodule (52d8fcd)
- Fixed excessive cpu usage (8d123ad)
- Added JSON debug config (b3103ae)
- HLO (untested) in place (86fd48d)
- Fixed Makefile (bba37f9)
- Initial functionality in place (6632c28)
- Setup of repository from template (be05347)
- Initial commit (19b692f)
