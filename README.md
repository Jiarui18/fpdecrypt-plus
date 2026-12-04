# fpdecrypt-plus

FairPlay decryption for iOS App Store apps, using a development-signed helper app and Developer Mode. No jailbreak, no TrollStore.

This is a modified version of [morzelowski/FairPlayed](https://github.com/morzelowski/FairPlayed), which I got from that project. The changes make it work on larger apps: very large Mach-O binaries (hundreds of MB, for example TikTok's `MusicallyCore`) are decrypted in streamed chunks instead of being mapped and copied in one piece. The upstream project has no LICENSE file, so this repo does not have one yet. See the note at the bottom.

> **Disclosure status:** This research was reported to Apple before publication. Apple reviewed the report and responded that “this is not a security issue.”

> **Research tool.** Use it only on apps you own a license for, for security research or interoperability. The device must be signed in to the Apple ID that purchased the app.

## Tested on

- iPhone 8 (`iPhone10,4`), stock iOS 16.7.16 (20H392), not jailbroken
- Host: macOS with Xcode 14.2 and `ios-deploy`
- Target: TikTok 47.9.0, 26 Mach-O files decrypted, 0 failed (`verify_ipa.sh` reports all `cryptid 0`)

Other iOS versions have not been tested. The upstream README mentions iOS 27.0.1; that has not been checked against this build.

## How it works

1. **`mremap_encrypted` has no privilege check.** Any process can ask the kernel to run a mapped range through FairPlay.
2. **`cryptid=2` avoids `PROT_EXEC`.** A plain read-only mapping is enough, so AMFI library validation is not involved.
3. **FairPlay finds the license by path.** `fairplayd` opens `<dir>/SC_Info/<name>.sinf` next to the binary.
4. **The target app has to be embedded in the helper's own bundle at build time**, because `fairplayd` cannot read app data containers.

A slice is accepted as decrypted only when `mremap_encrypted` returns 0, every page reads back, the bytes changed, entropy falls from about 8.0 to below 7.5 bits per byte, and new `ret`/`retab`/`pacibsp` instructions appear.

### What the streaming change does

Ranges over 64 MiB go through `stream_decrypt_slice` in `FairPlayed/FairPlayed/fpcore.c`:

- Map 32 MiB chunks, call `mremap_encrypted`, read the plaintext, write it to the output, unmap.
- Halve the chunk size on mapping or read failures.
- Before streaming, a self-test checks that split ranges decrypt identically to one whole range.

Smaller binaries use the original single-mapping path.

## Requirements

- macOS with Xcode and command-line tools (`xcodebuild`, `otool`, plus `xcrun devicectl` on Xcode 15+ or `ios-deploy` on Xcode 14)
- An Apple Developer account (a free one works) to sign the helper
- iPhone with Developer Mode enabled: *Settings → Privacy & Security → Developer Mode*
- The iPhone signed in to the Apple ID that owns the app
- An encrypted App Store `.ipa` for that app

## Setup

1. Add your Apple Developer account in **Xcode → Settings → Apple Accounts**.
2. Open `FairPlayed/FairPlayed.xcodeproj`, select the **FairPlayed** target, open **Signing & Capabilities**, enable **Automatically manage signing**, and choose your Team. Save and close Xcode.
3. Run `./fpdecrypt.sh`. It reads the Team ID Xcode wrote, saves it to the local, Git-ignored `.fairplayed.env`, and removes it from `project.pbxproj` so it cannot be committed.
4. Connect and unlock the iPhone, trust the Mac, and enable Developer Mode.

## Usage

```bash
./fpdecrypt.sh path/to/encrypted.ipa
```

Options and environment variables are listed in `./fpdecrypt.sh --help`. The script embeds the IPA, builds and signs the helper, installs it, runs the decryption on the phone, pulls `<App>-decrypted.ipa` into `FairPlayed/out/`, and verifies it.

On Xcode 14, install `ios-deploy` and set `IOS_DEPLOY` to its path if it is not on `PATH`.

### Verifying an IPA

```bash
./verify_ipa.sh FairPlayed/out/<name>-decrypted.ipa
```

It prints the `cryptid` of every Mach-O and exits with 1 if any arm64 slice is still encrypted.

## Limitations

- One target per build. The target app must be embedded in the helper's bundle.
- arm64 slices only.
- A licensed Apple ID is required. Without one, FairPlay returns `EPERM`, `-42004` or `-42110`.
- Confirmed only on iOS 16.7.16 with an iPhone 8.

## Credits

- Original FairPlayed project and decryption method: [morzelowski/FairPlayed](https://github.com/morzelowski/FairPlayed)
- Modifications for large binaries, diagnostics and the Xcode 14 path: this repo

## License

**Not yet chosen.** The upstream project does not publish a license, so its code is all-rights-reserved by default. Before this repo is published, either get the upstream author's permission to relicense or rewrite the parts that came from them.
