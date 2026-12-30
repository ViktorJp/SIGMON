# SIGMON v1.5.2
Asuswrt-Merlin Secure Script Signature and Authentication Tool

Released: 2026-Dec-27

![The main menu, with three example projects: one switching keys through a bridge release, one with a step to do, one ready](screenshots/sigmon-main-menu.png)

# SIGMON - release signing for your scripts

SIGMON (`signing/sigmon.sh`) signs shell scripts and web pages so that copies of them, and anyone checking them, can confirm
a file really came from you and wasn't changed on the way. This guide describes SIGMON v1.5.2; its screenshots show made-up
keys, projects and paths.

SIGMON runs on your PC in Git Bash, or any POSIX shell with openssl. Signing ECDSA needs OpenSSL 3.2 or later (for
deterministic signatures), and ML-DSA and SLH-DSA need 3.5 or later. The machines that only check signatures can use any
OpenSSL version for ECDSA and RSA-PSS; checking ML-DSA or SLH-DSA needs 3.5 or later there too.

## Setting up on Windows (Git Bash)

SIGMON is meant to run on your PC, where your private key and the files you sign are kept. On Windows it runs in Git Bash:

1. **Install Git for Windows** from https://git-scm.com. It includes Git Bash, and the `openssl` and `curl` SIGMON uses.
   Recent versions come with OpenSSL 3.5, which covers every key type; `openssl version` in Git Bash shows yours.
2. **Make a folder for SIGMON** on your PC, for example `C:\Users\you\sigmon`, and put `sigmon.sh` in it: the `sigmon.sh`
   file of the latest release, https://github.com/ViktorJp/SIGMON/releases/latest
3. **Open Git Bash** from the Start menu and start SIGMON:

   ```
   cd /c/Users/you/sigmon
   sh sigmon.sh
   ```

   Use Git Bash, not PuTTY: PuTTY opens a terminal on your router, so whatever you start there runs on the router.
4. **Choose a key folder** when SIGMON asks at its first run, for example `C:\Users\you\.signing-keys`. It is created if it
   doesn't exist. Keep it outside any git repository, and back it up (see "First run" below).
5. **Keep your scripts' source files on the PC.** If they only exist on your router, copy them over first, for example with
   WinSCP (a file-copy tool that works like PuTTY) or `scp`. Sign them on the PC, then copy the signed files from the
   release folder to the router, or publish them.

Folders and files can be typed as `C:\Users\you\...` or in the shell's own form (`/c/Users/you/...` in Git Bash). SIGMON
converts a `C:\` path with `cygpath` (Git Bash, MSYS2, Cygwin) or `wslpath` (WSL). A shell with neither gets the `C:/...`
form when it can see that drive; otherwise SIGMON asks for the path in the shell's own form.

### On a router

SIGMON isn't meant to run on a router, but it can if you truly want it to. On a router (one with `/jffs` and `nvram`) it warns
every time it starts: the private key would be kept on a device that faces the internet, and the files to sign must be on the
router too. At a terminal it then asks whether to go on; run from a script, it only warns. If SIGMON's settings folder is in
RAM there (as `~/.sigmon` is on Asuswrt-Merlin), the warning says so: set `SIGMON_HOME` to a folder on `/jffs` or a USB drive
to keep the settings across reboots.

If you tried SIGMON on the router before setting it up on your PC, delete the copy of `sigmon.sh` there, and its settings
folder `.sigmon` in the home folder if there is one. The settings folder holds no keys: keys are only ever in the key folder
you chose, so if you made a key on the router, move that folder to your PC.

## How signing works, in short

- **A key pair** is two matching keys. The **private key** makes signatures; it stays on this PC, encrypted with a passphrase
  you type each time you sign (unless you choose to store it, which is not secure). The **public key** checks signatures; it goes into your scripts and is safe to publish.
- **Signing** adds a signature block at the end of each file, worked out from everything above it. If one character of the
  file changes, the signature no longer matches.
- **Checking** uses the public key inside the copy the user already has: tools that confirm a script is genuine read it
  there, and your script itself can check a downloaded update with it before installing it (step 6 below).
- **Why the key inside the installed copy matters:** a download can't vouch for itself. A tampered copy could carry its own
  key, so the check always uses the key in the copy the user already trusts.

## Good practice

- Keep the key folder **outside** any git repository or synced folder (SIGMON refuses a folder inside a git work tree).
- **Back up** the key folder to somewhere offline, such as a USB stick (Keys, Back up keys). The private keys stay
  encrypted with your passphrase in the backup.
- Use a long passphrase (12 characters or more) and don't store it next to the key.
- Leave **storing passphrases** off (Tools, Settings, 5) unless you accept the risk described in "Storing passphrases".
- Keep each private key protected with **600,000 iterations** (the Keys screen shows it). After SIGMON re-protects an older
  key, make a new backup and destroy the old ones, which keep the weaker protection.
- In your script's update code, **install an update only when the check returns 0**, and pass the file's name (see "The
  update check").
- **Publish your key's fingerprint** (Keys, Full public keys), for example in your README, so users can confirm
  a signature came from your key.
- Use **one key per type for all of your scripts**: one key of each type to protect, back up and publish.
- Never edit a key block by hand: SIGMON keeps it current, and a wrong key there makes every update fail its check.

## Key types and signing methods

You can have a key pair of each type; one pair per type signs all of your scripts. **Add a key** (Keys) asks for the
family, then the level, with the sizes shown; SLH-DSA also asks for the hash (SHA2 or SHAKE).

![Add a key: the four key families, then the SLH-DSA levels and the hash](screenshots/sigmon-add-key-slhdsa.png)

The level tables for ECDSA and ML-DSA: [ECDSA](screenshots/sigmon-add-key-ecdsa.png),
[ML-DSA](screenshots/sigmon-add-key-mldsa.png). A level marked "(you have this key)" is one you already hold.

| Type | Security | Signature | Lines added | Checked by |
|---|---|---|---|---|
| ECDSA P-256 + SHA-256 | 128 bits | 72 B | 4 | any openssl |
| ECDSA P-384 + SHA-384 | 192 bits | 104 B | 5 | any openssl |
| ECDSA P-521 + SHA-512 | 256 bits | 139 B | 5 | any openssl |
| RSA-PSS 4096 + SHA-256 (salt 32) | about 140 bits | 512 B | 13 | any openssl |
| ML-DSA-44 / 65 / 87 (FIPS 204) | 128 / 192 / 256 bits (Cat 2 / 3 / 5) | 2,420 / 3,309 / 4,627 B | 53 / 71 / 99 | OpenSSL 3.5+ |
| SLH-DSA-128s / 128f (FIPS 205) | 128 bits (Cat 1) | 7,856 / 17,088 B | 166 / 358 | OpenSSL 3.5+ |
| SLH-DSA-192s / 192f | 192 bits (Cat 3) | 16,224 / 35,664 B | 340 / 745 | OpenSSL 3.5+ |
| SLH-DSA-256s / 256f | 256 bits (Cat 5) | 29,792 / 49,856 B | 623 / 1,041 | OpenSSL 3.5+ |

Each SLH-DSA level comes in SHA2 and SHAKE flavours with the same sizes (12 sets: `slhsha2128s` ... `slhshake256f`). `s` has
the small signature and signs more slowly; `f` signs fast with a signature about twice the size. All signing is
deterministic: signing the same file twice gives the same bytes (RFC 6979 for ECDSA).

Each project picks one **signing method**, made of these keys:

- **An ECDSA/RSA key alone** (`ecdsa384`): every openssl checks it.
- **An ECDSA/RSA key plus a post-quantum key** (`ecdsa384+mldsa87`, `ecdsa521+slhsha2128s`): two signatures. A copy whose
  openssl is 3.5 or later requires **both**; an older one checks the ECDSA/RSA one.
- **A post-quantum key alone** (`mldsa65`): only copies with OpenSSL 3.5 or later can check it. An older one can't check the
  release at all: SIGMON's check returns 2 (can't check here), and older checks read it as unsigned.

Step 1 lists the common methods first; **Other (o)** asks for the ECDSA/RSA key (or None) and then the post-quantum key (or
None). Pick what your users' copies, and their update check, expect. A project can switch later through a bridge release
(see Switching a project's method). The method code is kept in one place in `sigmon.sh` (the `m*` functions; `classiclist`
and `pqlist` for key types, `schemelist` for the methods offered first).

**Why both signatures, and why the check requires both:** an older openssl can't read a post-quantum key, so the ECDSA/RSA
signature keeps those copies checking. Where openssl can read a trusted post-quantum key, the check refuses a copy whose
post-quantum signature is missing or wrong, even if the ECDSA/RSA one matches; otherwise someone able to forge ECDSA could
just cut the post-quantum part out.

## What it signs

- **Shell scripts** (`.sh`, for Asuswrt-Merlin routers): the signature is a `#` comment block at the very end, after a
  `#Signature: ...` line naming the file and how it was signed, and a `#Signed: <UTC date> (v<version>)` line. Each is checked
  with `bash -n` (a bash shebang), else `dash -n` or `sh -n`. The exact layout is under "Signature format" below.
- **Web pages** that go with a script (`.asp`, `.htm`, `.html`): the same block wrapped in `<!-- -->`, after
  `<!-- Signature: ... -->` and `<!-- Signed: ... -->`.
- **With a post-quantum key:** its signature comes first, in its own section (`#-----BEGIN ML-DSA-87 SIGNATURE-----` to
  `#-----END ML-DSA-87 SIGNATURE-----`, named after the type, such as `SLH-DSA-SHA2-128s`, inside its own `<!-- -->` on a
  page), signing everything above it. The usual block follows, with the ECDSA/RSA signature over everything above it, the
  section included. Checks that know only the usual block (older copies of your script, other tools that check scripts) read
  the section as comments and keep working.
- **A post-quantum key alone:** the section is the last thing in the file, and there is no usual block.
- Every other file is refused, including scripts without the `.sh` extension. Rename one to `.sh` in the source folder to
  sign it. A `.sh` or page file holding binary data is refused too.
- Files signed before are fine: SIGMON takes the old signature off when it signs again, and says how many lines it took off.
- **A marker line in the content is refused.** A line reading exactly `#-----BEGIN SIGNATURE-----` is where every check starts
  reading the signature. If one sits in the middle of a file (in code, in text the script prints, or in a page comment), or an
  old signature at the end is damaged, SIGMON refuses to sign and names the line, rather than cutting the file there. Build such
  a line from two strings in your code. After signing, SIGMON also checks that the signed copy holds every line of the file.

The version on the Signed line comes from a script's `version=`, `Version=` or `toolversion=` line, or from a `vN.N` in a
comment on a page's first five lines. If your scripts keep it under another name, add that name (see "Version names"). With no
version, SIGMON shows a note and signs with only the date.

## First run: choose the key folder

```
sh signing/sigmon.sh
```

SIGMON explains the key pair, then asks where your keys live. Type a full path (`C:\...` works).

- A relative path, or one holding an invisible control character (such as a Ctrl+V typed into the terminal), is refused.
- A folder inside a git work tree is refused, so a key can never be committed.
- **To keep a key you already have:** enter its folder. SIGMON finds the key pair there (`<name>.key` with `<name>.pub`)
  and asks to use it.
- **To start fresh:** enter an empty folder. Your first project makes the key, named `sigmon-release`
  (`sigmon-release-rsa` for RSA-PSS, `-p384` and `-p521` for P-384 and P-521, `-mldsa87` for ML-DSA-87,
  `-slhdsa-sha2-128s` for SLH-DSA-SHA2-128s, and so on).

SIGMON's own settings and project list are in `~/.sigmon/` (`SIGMON_HOME` moves them).

## The main menu

![The main menu, with three example projects: one switching keys through a bridge release, one with a step to do, one ready](screenshots/sigmon-main-menu.png)

The top line shows the key folder. Under it, **SIGMON Authenticity** says whether this copy of SIGMON is the one that was
signed, and its path. SIGMON checks itself against the release key in its own `SIGMONKEYS` block, with the check it uses on
updates, once each time it starts (and again if the file changes):

| Status | Meaning |
|---|---|
| **verified** | Its signature matches. The next two lines give its Signed line (date, version, file name and project) and the key or keys that signed it, marked **your key** when one of them is in your key folder, with the time of the check |
| **NOT VALID** | It was changed after it was signed, or signed as another file; the reason follows. SIGMON asks before it goes on (below), and a red banner above the title says so on every main menu: download the release from GitHub to be sure you have a genuine copy |
| **not checked** | It can't be checked here (the reason follows): no openssl that reads its key (post-quantum keys need OpenSSL 3.5), or a shell that can't run the check |
| **not signed** | A working copy: it holds a release key but no signature. When it is a project's source file, the line names the signed copy to run |
| **no release key** | Its `SIGMONKEYS` block is empty, so it can't check itself |

**A copy that reads NOT VALID asks first.** Before the menu opens, and before `-sign`, `-signfile` and `-putkey`, it shows the
reason and asks "Use this copy anyway? [y/n]". `n`, or no answer, stops it. When SIGMON isn't at a terminal (a script, or
its input or output piped) it can't ask, so it refuses and exits with 1. The other states never ask, so a working copy
starts as usual. This catches a damaged or edited copy; someone who alters SIGMON on purpose can take the check out too.
An update is safer: the copy you already have checks it before installing it.

Below that come your keys, one per line: the type, the start of its fingerprint, and what
each project uses it for (`MYSCRIPT: signs now`, `switch target`, `signs the bridge releases`, `old key kept in the key
block`, or `spare: no project uses it`). Then it lists your projects. Each entry shows its state (**ready**, **step N to
do**, **step N to do before signing** or **ready, N warning(s)**), the keys it signs with and their fingerprints, its
folders and files, and the last signed date. A project in the middle of a method switch reads **BRIDGE: switching A ->
B**, with the keys that sign its bridge releases now, the keys it switches to, and whether a bridge release is out yet. A
script on its way from another tool reads **moving to SIGMON**, with the old signatures it still gets and how many releases
went out signed both ways, or how many handover releases were published. A **Next:** line says what to do. Its items:

| Key | Item |
|---|---|
| a number | **Release that project**: its seven steps, then signing |
| `n` | **New project**: the same seven steps, from the start |
| `i` | **Import a script you already sign**, and its keys: SIGMON takes it over step by step (see "Moving an already signed script to SIGMON") |
| `k` | **Keys**: every key with its details and use, and their upkeep (below) |
| `t` | **Tools**: verify signed files, sign a single file, delete a project, settings (key folder, key set in use, openssl, the daily update check, storing passphrases) |
| `h` | **Help**: the steps, the code SIGMON adds and how your script uses it, and a practice project |
| `u` | **Update SIGMON**: check GitHub for a new version, see what's new, and install it (see "Updating SIGMON") |
| `e` | Exit |

When the last check found a newer SIGMON on GitHub, a yellow banner at the top of the main menu says so, and `u` reads
**Update SIGMON: vX is available**.

## Keys (k)

The Keys screen shows each key you hold:

- its **type and strength** (security in bits; NIST category for post-quantum types) and the **date** its file was made;
- its full **fingerprint**;
- its **files**, whether the private key is encrypted, and its **protection**: how many PBKDF2-SHA256 iterations turn your
  passphrase into the file's key. Keys SIGMON makes use 600,000. A key made with openssl's default (2,048, also SIGMON's
  before) shows in yellow; after you next sign with it at a terminal, SIGMON offers to re-protect it with 600,000. The key and
  the passphrase stay the same, so no project or user is affected, and the new file replaces the old one only once it opens
  with your passphrase and holds the same key. Backups made before keep the old protection: make a new backup and destroy
  the old ones. Run from a script (input not typed), signing only prints a note;
- a yellow **passphrase** line while SIGMON stores that key's passphrase (see "Storing passphrases");
- its **last signing**: the date (UTC), project, file and version of the newest file it signed. SIGMON records every file it
  signs in `~/.sigmon/history.log`, and also checks each project's release copies with every key, so releases signed before
  the history existed count too. It keeps what it found for each copy in `~/.sigmon/keyscan.cache` and checks a copy again
  only once its content changes (or the keys, the openssl command or SIGMON itself do);
- what each project **uses it for** (a key no project uses reads "spare: it can be deleted"), and a new key waiting during
  a key change.

![The Keys screen, with four example keys](screenshots/sigmon-keys.png)

Its items:

| Key | Item |
|---|---|
| `a` | **Add a key**: the family, then the level (SLH-DSA also asks for the hash) |
| `r` | **Rename the key files**: every file of the set (pairs, a waiting pair, retired copies) is renamed, for example `my-release.*` to `vkjaep.*`, and the new name saved. Only the names change: the keys, passphrases and fingerprints stay the same, so projects, key blocks and users' copies are not affected (projects record the key type, never a file name). It lists the files and asks first; a name already used by another key set, or a file in the way, stops it before anything is renamed, and a failure puts back the files already renamed |
| `m` | **Move the key folder**: every file of the set is copied to the new folder and compared, the folder is saved, and only then are the old files removed. A folder inside a git repository, the same folder, or one already holding one of the files is refused |
| `b` | **Back up keys**: everything (private and public keys, and a waiting pair), or public keys only |
| `d` | **Delete a key**: refused while a project uses it or a change of it is under way. Otherwise it asks y/n, then whether to retire it (moved to `retired/` as `<name>-deleted-<date>`) or delete it for good, then for the key's file name typed exactly |
| `f` | **Full public keys** and their fingerprints, to publish |
| `c` | **Change a key**, step by step (see below) |

**Tools, Settings, Key set in use** picks among the key sets already in the key folder; it never saves a name with no files.
To rename your key files, use Rename here.

## Version names (Tools, Settings, 6)

SIGMON looks for `version=`, `Version=` and `toolversion=`. If your scripts use other names, such as `SCRIPT_VERSION` or
`VERSION`, enter them in Settings item 6: one or more, with a space between them. You can also paste the whole line.

- **Your names come first,** in the order you enter them, in every project. If a script has none of them, SIGMON tries `version`
  and `Version`, then `toolversion`. If the same name is set more than once, the first one with a real value counts.
- **The line must start with the name,** or with `readonly`, `export`, `declare` or `typeset` before it. Capitals matter, and
  indented lines aren't read. A value made by a command or from another variable (`version="$(...)"`) is passed over.
- **A `v` in front of the number is left off,** so `"v2.5.49"` is signed as version 2.5.49.

After you save, SIGMON lists the version it now finds in each project's scripts, so a mistyped name shows at once.

## Storing passphrases (Tools, Settings, 5)

By default SIGMON asks for a key's passphrase each time it signs, and never stores it. Settings item 5 can store it instead.
It is **off** until you turn it on, and SIGMON shows a warning and asks y/n first:

> **A stored passphrase is not secure, and you store it at your own risk.** It is kept in `~/.sigmon/sigmon.cfg` as base64
> text. Base64 is not encryption: anyone who can read that file can turn it back into your passphrase in a second.

- It doesn't protect you from malicious actors. Any person, program or malware able to read your files gets the passphrase, and
  so does anyone who obtains a copy of the file (a stolen PC or disk, a backup, a synced folder). With your key files as
  well, they can sign files as you, and copies of your scripts accept those as genuine updates.
- Anyone, or any program, using your account can sign with SIGMON without typing anything.

**How it works:** turning it on stores nothing yet. The next time you type a passphrase, to sign or to make a key, SIGMON
stores it once it has opened its key. Each one is stored for its own key, by the key's fingerprint, so a method with two keys
stores two, and renaming, moving or changing keys never mixes them up. From then on signing uses it, and says so. If a stored
passphrase doesn't open its key, SIGMON asks for the right one and replaces it.

**Where it shows:** Settings lists the keys with a stored passphrase, and the Keys screen marks each one, in yellow.

**Turning it off** (item 5 again) erases every stored passphrase. SIGMON can't show them, and a key can't sign without its
passphrase, so make sure you know them first; Back up keys doesn't copy them either. Copies of `sigmon.cfg` made while it
held them still do: destroy those. Deleting a key, or replacing it in a key change, erases its stored passphrase.

**From the command line:** once every key a project signs with has a stored passphrase, `-sign` and `-signfile` ask
nothing (see "Commands").

## Help and the practice project (h)

Help explains the seven steps, the code SIGMON adds to your script and how to use it: checking a downloaded update before
installing it, and a script checking itself (`releasesigverify "$0" sh`). **Make a practice project** writes `hello.sh` (a
small script with a `selfcheck`) and `hello.asp` into a folder you pick and adds them as a project. Its steps add the key
block and the update check to `hello.sh` and sign both files into the folder's `release` subfolder; then
`sh release/hello.sh selfcheck` shows the script checking its own signature.

## A release, step by step

Every release of a project goes through the same seven steps, in order, on one screen. Each step shows its state; the one
being worked on is marked `>`:

```
    1  Signing key     done      ECDSA P-256, key 4b2962ddb4f158c4...
    2  Project         done      MYSCRIPT, source /c/Users/you/src/myscript
    3  Files           done      myscript.sh v1.4.0, myscript.asp v1.2
    4  Release folder  done      /c/Users/you/src/myscript/release, last signed 2026-11-21 14:12:24 UTC (v1.3.9)
  > 5  Key block       to do     MYSCRIPTKEYS in myscript.sh, line 212 holds another key, not your ECDSA P-256 key
    6  Update check    done      releasesigverify in myscript.sh, line 245 checks ECDSA P-256
    7  Sign            waiting   after the steps marked to do
```

For a **new project** SIGMON walks through each step with an explanation. For a **later release**, the steps already done
show as one line each and SIGMON goes straight to "Enter = sign now". Anything that changed since (a file missing, Windows
line endings, a key block that no longer holds your key) stops the flow at that step. Type a step's number to change it.

| Step | What it does |
|---|---|
| 1 Signing key | Pick the method. If you have no key for it, SIGMON makes one now (you choose the passphrase). For a project already released with a key, picking another method starts the switch through a bridge release; while it is under way, and until the old key is taken out, step 1 shows the switch screen. |
| 2 Project | A name (for menus and `-sign NAME`) and the source folder: your working copies, the files you edit. |
| 3 Files | The files you publish: usually the script, plus its web page. Optional: a check command SIGMON runs in the source folder before every signing; if it fails, nothing is signed. |
| 4 Release folder | Where the signed copies go (default: `release/` in the source folder). It must differ from the source folder, so working copies stay unsigned. Going back to this step (type 4) also asks for an optional **after-signing command** (below). |
| 5 Key block | Finds the script's key block and writes your public key into it, or adds one. See The key block. |
| 6 Update check | Optional: adds the function your script calls to check a downloaded update. See The update check. |
| 7 Sign | Checks, asks for your passphrase, signs, checks each signed copy the way users' copies will, and writes the release folder. |

**The after-signing command** runs in the release folder once for each file, after SIGMON has signed and checked it, with the
file's name as `"$1"`. Use it for anything that must be made from the signed copy: a checksum file, or a signature by another
tool. For example `sh /c/Users/you/make-checksum.sh "$1"`. If it fails, or changes the signed file, the release reads FAILED
and must not be published. `-` at its prompt removes it.

Marks: **done**; **ready** (step 7, when everything is in place); **to do** (the flow stops there; for steps 1-5 signing
waits until it's done); **warning** (signing is allowed, but read it first); **skipped** (an optional step you said no to);
**not used**; **waiting**.

`sh signing/sigmon.sh -status <project>` prints the seven steps, with what to do under any that need it, and exits
non-zero while signing would be refused.

**Screens:** every menu and step starts on a cleared screen, a step's results stay up until you press Enter, and an error
shown after you type something stays up for 3 seconds. When SIGMON's input isn't a terminal (input piped in by a script or
the tests), it doesn't clear, pause or wait. `SIGMON_INTERACTIVE=1` forces the terminal behaviour.

## The key block

The key block is the part of your script that holds your **public** key as plain text, between a line ending in
`<<'NAME'` and a line holding only `NAME`. It isn't a separate file. Usually it sits in a small function:

```sh
releasepubkeys()
{
  cat <<'MYSCRIPTKEYS'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEuw2XS4J+Hup62ji8zp8C3IXj2Vlj
T42wPOIwAy/IEnbU20DwG9FKDqWBmkfdQ7e2R0yoOFaJkXFuU0r+uUvy0Q==
-----END PUBLIC KEY-----
MYSCRIPTKEYS
}
```

- **Found by what it holds:** SIGMON looks for a block holding `BEGIN PUBLIC KEY` lines, or the one inside
  `releasepubkeys()`, whatever its name. You never have to type the name.
- **Written over:** step 5 shows the keys in the block now and the keys it will write, each with its fingerprint and whose
  it is (your key, your new key, a retired key, or not one of yours). It asks, then writes. If it takes out a key that
  isn't yours, it warns: copies of your script holding only that key will refuse releases signed with yours, so their users
  would reinstall by hand once. If your users run a release carrying that key and you still have its private key, use
  Import (`i` on the main menu) instead: it takes in the key you sign with now.
- **Keys your script's own check uses are protected.** When the script checks signatures with code of its own (not
  `releasesigverify`), replacing the keys that code reads would break it: copies made from the script would refuse every
  update signed the way you sign now. Step 5 says so, and offers to move the script to SIGMON step by step (recommended), or
  to add SIGMON's own key block and leave yours as it is. `-putkey` refuses such a block.
- **Several blocks:** step 5 lists them with the keys they hold and the functions they are in, and asks which one to keep
  current, or `n` to add SIGMON's own beside them. Two blocks with the same name can't be told apart, so SIGMON doesn't
  write to either.
- **A key outside any block** (for example in a variable): SIGMON says where it is and that it can't keep it current. Move
  it into a block yourself, or let SIGMON add its own and delete the old lines.
- **No block yet:** SIGMON offers to add `releasepubkeys()` (with a block named `<PROJECT>KEYS`) above the script's first
  function and its comment lines, so it is defined before any of your code runs. In a script with no functions it goes
  after the header comments. It shows the lines around that spot first, asks, then reports the exact lines it added.
  Saying no is allowed: the project then signs without a key block (a warning on step 5), and nothing can check its
  signature. Step 5 adds it later.
- **What's inside:** only public keys, never a private one. It is safe to publish.

## The update check (optional)

If your script downloads its own updates, it can check each download's signature before installing it, and refuse a copy
that was altered or signed by someone else. Step 6 offers to add that check: `relsigopensslpaths`, `relsigopenssl` and
`releasesigverify`, placed right after the function holding your key block, with the lines reported. Say no if your script
doesn't update itself, or if you write your own; the choice is remembered.

Your script then calls it on a downloaded copy, and installs it **only on 0**:

```sh
releasesigverify "$newcopy" sh "" myscript.sh
case $? in
  0) mv -f "$newcopy" "$script" ;;                          # genuine, signed as myscript.sh: install it
  *) rm -f "$newcopy"; echo "Update refused: $relsigerr" ;;  # anything else: don't install it
esac
```

The results are 0 genuine; 1 altered, signed with another key, or (with a name) signed as another file; 2 can't be checked
here (no `openssl`, or a post-quantum signature alone where openssl is older than 3.5); 3 not signed; 4 no key in this copy.
The reason is in `$relsigerr`; on success `$relsigfp` and `$relsigsigned` hold the key fingerprint and the Signed line,
`$relsigfile` and `$relsigproject` the file and project named on the Signature line, and `$relsigpq` is 1 when the
post-quantum signature was checked too (`$relsigpqkind` its type, `$relsigpqfp` its key). Use `asp` instead of `sh` for a
web page, with the page's name.

Why only 0 should install, and what each argument guards against:

- **Unsigned (3) and can't check (2) are not safe to install.** Whoever can replace your download (a stolen account, a
  hijacked mirror) just leaves the signature out, and an unsigned copy plus a fake post-quantum section reads 2 on a router
  whose openssl is older than 3.5. A router with no `openssl` can then never update itself; its users install by hand.
- **The name** (the fourth argument, empty third for the default key) refuses a genuine file you signed for another script
  with the same key. It reads the Signature line, so releases signed before SIGMON wrote that line are refused when a name
  is given: start passing the name in a release signed with this SIGMON, and the next release is checked by it.
- **An older release** passes the signature check: it is genuine, just old. If your script decides "newer" from an
  unsigned version file, compare the new copy's own version line with your script's before installing it.
- A copy checking **itself** (for example at startup) can't be stopped this way: someone who changes the script on purpose
  can take the check out too. The check that protects users is the one their installed copy runs on an update. The check reads an RSA key as RSA-PSS (salt length 32), a P-384 key with SHA-384, a P-521 key with SHA-512, and
any other ECDSA key as P-256. It prefers an `openssl` that knows the file's post-quantum type, and then requires a matching
post-quantum signature whenever the key block holds a post-quantum key that openssl can read. It was tested under bash, dash
and BusyBox ash, with OpenSSL 3.5 and with an openssl that has no ML-DSA or SLH-DSA.

If the script already has a `releasesigverify` that can't check the project's method, step 6 warns, and offers to replace
that function (the lines it replaces are reported) with SIGMON's version, which is called the same way. A check added by an
earlier SIGMON ignores the name argument; step 6 says so, and `sh signing/sigmon.sh -snippet <project>` prints the current
one to put in its place.

**Backups:** before SIGMON writes a key or code into a script, it copies the file as it was to `~/.sigmon/backups/`.
Every change is checked with the script's syntax checker first (`bash -n`, else `dash -n`), and a script with Windows (CRLF)
line endings is never edited.

## Signature format

So that anyone can check a signed file without SIGMON, this is the exact layout. Every line ends with a single LF (no CR),
and nothing follows the last line. A script signed with an ECDSA/RSA key and a post-quantum key:

```
<the file's content, ending with LF (SIGMON adds one if it was missing)>
#Signature: sigmon/1 project=<project> file=<file> version=<version> sig=<algorithm> key=sha256:<64 hex> pq=<type> pqkey=sha256:<64 hex>
#Signed: <YYYY-MM-DD HH:MM:SS> UTC (v<version>)
#-----BEGIN <type> SIGNATURE-----
#<post-quantum signature, base64, 64 characters a line>
#-----END <type> SIGNATURE-----
#-----BEGIN SIGNATURE-----
#<ECDSA/RSA signature, base64, 64 characters a line>
#-----END SIGNATURE-----
```

- The **post-quantum signature** covers every byte above its BEGIN line (the content, the Signature line and the Signed
  line). The **ECDSA/RSA signature** covers every byte above `#-----BEGIN SIGNATURE-----`, the post-quantum section included.
- With an ECDSA/RSA key alone there is no post-quantum section, and no `pq=`/`pqkey=`. With a post-quantum key alone there is
  no `#-----BEGIN SIGNATURE-----` block, no `sig=`/`key=`, and the post-quantum section is the last thing in the file.
- On a **page**, the Signature and Signed lines are `<!-- Signature: ... -->` and `<!-- Signed: ... -->`, and each signature
  part sits in its own comment: a line `<!--`, the `#` lines as above, a line `-->`. Each signature covers every byte above its
  own `<!--` line.
- The **Signature line** holds, separated by single spaces: `sigmon/1` (the format; a later format changes the number);
  `project=` (absent for a file signed on its own); `file=` (the file's name); `version=` (absent when the file has none);
  `sig=` and `key=`, the ECDSA/RSA algorithm and key; `pq=` and `pqkey=`, the post-quantum type and key. The algorithms are
  `ecdsa-p256-sha256`, `ecdsa-p384-sha384`, `ecdsa-p521-sha512` and `rsa-pss-sha256-salt32` (PSS, MGF1 with SHA-256, salt
  length 32); the post-quantum type is the word in its marker lines (`ML-DSA-87`, `SLH-DSA-SHA2-128s`, ...). A key is the
  SHA-256 of the public key in DER form, the fingerprint SIGMON shows. The line is covered by both signatures, so it can't
  be changed without breaking them. It describes the file; a checker still decides how to check from the key it trusts,
  never from this line.
- ECDSA signatures are DER-encoded and deterministic (RFC 6979); ML-DSA and SLH-DSA sign the bytes themselves (no separate
  hash), deterministically too.

Checking a signed script by hand (here P-384 with ML-DSA-87; use `-sha256` for P-256, `-sha512` for P-521, and add
`-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32` for RSA-PSS):

```sh
f=myscript.sh
n=$(grep -n '^#-----BEGIN SIGNATURE-----$' "$f" | cut -d: -f1)
head -n $((n - 1)) "$f" > body
sed -n "$((n + 1)),\$p" "$f" | sed '$d; s/^#//' | openssl base64 -d > sig
openssl dgst -sha384 -verify p384.pub -signature sig body
q=$(grep -n '^#-----BEGIN ML-DSA-87 SIGNATURE-----$' "$f" | cut -d: -f1)
head -n $((q - 1)) "$f" > pqbody
sed -n "$((q + 1)),$((n - 2))p" "$f" | sed 's/^#//' | openssl base64 -d > pqsig
openssl pkeyutl -verify -pubin -inkey mldsa87.pub -rawin -in pqbody -sigfile pqsig
```

For a page, each part starts one line earlier (its `<!--`) and ends one line later (its `-->`):

```sh
f=mypage.asp
n=$(grep -n '^#-----BEGIN SIGNATURE-----$' "$f" | cut -d: -f1)
head -n $((n - 2)) "$f" > body
sed -n "$((n + 1)),\$p" "$f" | sed '$d' | sed '$d; s/^#//' | openssl base64 -d > sig
openssl dgst -sha384 -verify p384.pub -signature sig body
q=$(grep -n '^#-----BEGIN ML-DSA-87 SIGNATURE-----$' "$f" | cut -d: -f1)
head -n $((q - 2)) "$f" > pqbody
sed -n "$((q + 1)),$((n - 4))p" "$f" | sed 's/^#//' | openssl base64 -d > pqsig
openssl pkeyutl -verify -pubin -inkey mldsa87.pub -rawin -in pqbody -sigfile pqsig
```

Each `openssl` line prints `Verified OK` or `Signature Verified Successfully` for a genuine file. Files signed before SIGMON
wrote the Signature line have the same layout without that line.

## Moving an already signed script to SIGMON

For a script you publish now with signatures of another tool or of your own making. **Import** (`i` on the main menu) does the
move with you, one step at a time. New project offers it too when it finds a signature file beside your script or code in it
that checks signatures, and so does step 5 when it finds keys your script's own check uses.

**Why it takes a few releases.** The copies your users have now know one way to check an update: the old one. They refuse a
release signed only by SIGMON, whatever the script holds. So the first releases still carry the old signature, which those
copies accept, and already hold SIGMON's keys and check, which the copies made from them use from then on. Nobody has to
reinstall anything, as long as they update once in that time.

How that goes depends on where your signature is. SIGMON finds out from your last published release, and picks the way:

| Your releases are signed with | SIGMON's way | Who makes the old signature |
|---|---|---|
| **Files beside the script** (`.sig`, `.sig2`, `.asc`...) | Both signatures on each release | SIGMON, with copies of your old keys |
| **A signature inside the script** (a block or a line in it) | A handover | You, with your own tool, once or twice more |
| A signature inside it that SIGMON or openssl made in SIGMON's own layout | Nothing to move: SIGMON takes in your key | |

Nothing is changed until you say yes, every changed script is backed up first, and you can stop at any step: open the project
again and SIGMON goes on where you were.

### Signature files beside the script

**Have ready:** your working copy, your last published release with its signature file(s) exactly as published, and your
private keys.

![Starting an import: SIGMON finds an Ed25519 .sig and an SLH-DSA .sig2 file, and what each one signs](screenshots/sigmon-import-start.png)

| Step | What happens |
|---|---|
| 1 How your releases are signed now | SIGMON reads the published copy and the signature files beside it, and works out which key made each one, what it signs (the file, or its SHA-256) and how it is written. It knows Ed25519, Ed448, ECDSA, RSA, ML-DSA and SLH-DSA signatures made with openssl, raw or in base64. |
| 2 Your old private keys | Give the folder they are in, whatever their names. SIGMON finds the ones your release was signed with, and keeps an encrypted copy of each in `<key folder>/old`. A key without a passphrase, or with a blank one, gets one for that copy only. Your own files are only read, and go on working as they do now. |
| 3 The new method and its keys | As in step 1 of any project. |
| 4 SIGMON's key block and check | Added to your script beside your old keys and code, which stay as they are. |
| 5 Your update code | Your script's own check function gets one line at its start, so that the code that calls it now uses the signature inside the file. A line that stops an update because a separate signature file can't be downloaded is changed to go on without it. SIGMON shows each change and asks; what it can't change safely it lists for you to change by hand. |
| 6 Releases signed both ways | Sign as usual. SIGMON makes its own signature first, then the old one(s) over the finished file, and checks each the way your users' copies do. **Publish all the files it names, together.** It counts these releases by version. |
| 7 Finish | After 2 such releases, and once your users have had time to update, SIGMON stops making the old signatures, moves its copies of the old keys to `retired/`, and lists the old functions and keys you can take out of the script. |

The steps partway through, with the update code next:

![The seven steps of a move, the first four done and step 5 to do](screenshots/sigmon-import-steps.png)

Step 5 shows each change to your own code before it makes it:

![Step 5: the line SIGMON adds to the script's check function, and a download line it changes, each with a y/k/e question](screenshots/sigmon-import-code.png)

After step 7 it is a project like any other. Good to know:

- **Order matters.** An old signature covers the whole file, so it must be made after SIGMON's. A `.sig` made before SIGMON
  signs doesn't match the published file. SIGMON does this in the right order; a script of your own belongs in the
  after-signing command.
- **Don't stop too early.** Someone who skipped every release signed both ways can't update by itself after step 7, and has
  to install your script by hand once.
- **The separate signature files** may still be downloaded by your script during and after the move. They no longer decide
  anything, so it doesn't matter when they are gone.
- **A signature SIGMON can't make** (gpg, minisign, a key in a hardware token): choose "a command of mine makes it" and give the
  command that makes it now. SIGMON runs it after signing each file.
- **A lost old key** can't sign the releases in between. Cancel the move (`c`), sign with SIGMON as an ordinary project, and ask your
  users to install that release by hand once.
- **From the command line,** `-sign <project>` makes the old signatures too, and `-status <project>` shows the steps of the move.

### A signature inside the script: the handover

Two signatures inside one file usually break each other: each has to cover the finished file, or stand last in it. So SIGMON
doesn't add its own beside yours, and doesn't need to know how yours is made. Instead you sign one or two more releases
yourself, with your own tool. Those already hold SIGMON's keys and check, and accept **either** signature. Then SIGMON takes over.

**Have ready:** your working copy and your last published release. Your old private key stays with your own tool.

| Step | What happens |
|---|---|
| 1 How your releases are signed now | SIGMON finds the signature in your published copy, whatever its layout, and the code in the script that checks it. |
| 2 Your old private keys | Not used: SIGMON never needs them. |
| 3, 4 The new method, SIGMON's keys and check | As above. Your own keys and code stay as they are. |
| 5 Your update code | Your own check function gets one line at its start: a file with SIGMON's signature is accepted there, and any other goes on to your own check, as now. Where your check isn't in a function of its own, SIGMON says which line to change by hand and how. |
| 6 Handover releases | Raise the version, sign with your own tool as you do now, and publish. **Test it first:** let a copy of your last release update itself to it. Then give SIGMON the folder with that signed copy; it checks that the copy holds its keys, accepts both signatures and is signed, and counts it. |
| 7 Finish | After 2 of them (or 1, if all of your users have it), SIGMON signs every release from then on. It shows one more change to that line, after which only its own signature counts. |

- **SIGMON refuses to sign** the project until step 7, from the menu and with `-sign`, because copies without a handover release
  would refuse its signature.
- **Someone who skipped every handover release** has to install your script by hand once after step 7.
- **Keep accepting both** (`k` at step 7) if that function also checks other files or other people's keys, such as a verify command
  in your script. Your old key then stays trusted, so go on keeping it safe.
- **SIGMON asks when it isn't sure.** When it finds a signature but no code that checks it, or code but no signature, it says
  what it found and lets you choose: another folder, an ordinary project, or the handover.
- **A checksum file** (`.sha256`, `.md5`) isn't a signature. Signing changes the file, so make the checksum from the signed
  copy; an after-signing command can do that.

## Changing a key (Keys, c)

A user's copy only accepts files signed with a key it already holds. So a new key first travels to your users inside a
release signed with the current key, and only then takes over. The **Change a key** screen shows the five steps, each
project's part in them, and what to do next:

| Step | What happens |
|---|---|
| 1 Make the new key | It gets its own passphrase. You keep signing with the current key until step 4. |
| 2 Write it into each project's key block, beside the current key | Done for you after step 1; the screen shows each project. |
| 3 Sign and publish a release of each project, with your CURRENT key | Users who install it learn the new key. The screen marks each project done once its release folder's copy holds the new key, and `3` opens a project's release. |
| 4 Switch | The new key becomes your signing key, the old one moves to `retired/`, and the key blocks hold only the new key. SIGMON warns first if a project's last release doesn't hold the new key yet. |
| 5 Sign and publish each project again, with the new key | This takes the old key out of users' copies. When every project is done, SIGMON says the change is complete. |

`c` cancels a change before step 4: the new key moves to `retired/` and comes out of the key blocks.

- **If you think the key was stolen,** go through the steps without waiting at step 4: until users install the step 5
  release, their copies also accept files signed with the stolen key.
- **If the key or its passphrase is lost,** nothing can be signed with it, so step 3 is impossible. `l` replaces it at
  once: the old key's files (if any) move to `retired/`, a new key is made and written into the key blocks, and the screen
  tracks step 5. Copies of your scripts holding only the lost key will refuse every new release, so their users must
  reinstall by hand once. Tell them, and publish the new fingerprint.

## Switching a project's method

Changing the method in step 1 of a project that has been released with a key opens a screen with the same idea. Step 1 of
the release flow shows that screen while a switch is under way, and until the old key is taken out:

1. Make the new method's key(s) (any you don't have yet; each gets its own passphrase).
2. Write them into the key block beside the current key (`s` does steps 1 and 2).
3. Make sure the update check can verify the new method (step 6 of the release flow replaces an old one).
4. Sign and publish a **bridge release**, still signed with the current method, so copies of your last release accept it.
   It carries the new keys, and when the new method has a post-quantum key it already carries that signature too.
   Sign as many bridge releases as you need (betas, test builds): nothing switches by itself.
5. Switch once your users have had time to install a bridge release. Once one is out (the release folder's copy holds the
   new keys), every signing asks "Make this release the switch?": `n` signs another bridge release, `y` switches and signs
   this release with the new method. If that release then isn't signed (a wrong passphrase, a failed check), the switch
   is undone and asked again next time. `5` on the screen also switches at once (it warns first if step 4 isn't done).
   Copies that skipped every bridge release refuse later ones, and their users must reinstall by hand once.
6. Sign and publish releases with the new method. The old key stays in the key block meanwhile, so copies keep accepting
   it if you need to go back. SIGMON counts the releases (by version, so signing one version twice counts once).
7. After 2 releases, step 1 shows a warning, the main menu an **Old key** line, and the screen's step 7 is to do: `7` takes
   the old key out of the key block. Copies that install your next release refuse anything signed with the old key. `7`
   before 2 releases asks first.

A project never released with a key switches at once. `c` cancels a switch under way and takes the new keys back out.

## Updating SIGMON (u)

`u` on the main menu reads `version.txt` from SIGMON's GitHub repository and compares it with this copy's version. When
GitHub lists a newer one, it shows the release notes of every version since yours and asks before installing it. It then
downloads `sigmon.sh` from the latest GitHub release and installs it only when:

- it is the version `version.txt` names (a release not published yet is refused, and you can try again later);
- its signature checks out with a release key held in this copy, in the `SIGMONKEYS` block of `sigmonkeys()`, using the
  same check SIGMON adds to your scripts. Where openssl can read a post-quantum key there, that signature must match too;
- it was signed as `sigmon.sh`;
- it passes a shell syntax check.

Anything else is refused, with the reason, and this copy stays as it is. The copy an update replaces goes to
`~/.sigmon/backups/sigmon.sh.<date>`, and the new version starts by itself. A copy holding no key in `SIGMONKEYS` can't
check a download, so it installs nothing: download the new version from the release page yourself and replace your copy.

**The daily check:** when the main menu opens at a terminal, SIGMON asks GitHub at most once a day (when, and the version
found, are kept in `~/.sigmon/update.check`). A failed check waits for the next day too, and nothing is downloaded until you
choose `u`. Tools, Settings, item 4 turns the daily check off; `u` still checks when you choose it. SIGMON run from a script
or with a command-line switch never checks.

**Publishing a SIGMON release** (for SIGMON's maintainer): sign `sigmon.sh` as a SIGMON project. Step 5 finds the
`SIGMONKEYS` block and writes your release key into it, so the published copy can check the next one. Step 6 reads
**done**: SIGMON checks its own updates with the code it already holds, so nothing is added. Publish the signed copy as the
release's `sigmon.sh` first, then `version.txt`, and run the signed copy: its main menu reads **verified**.

## Commands

```
sh signing/sigmon.sh                                      the menu
sh signing/sigmon.sh -sign <project> [file ...]           sign all of a project's files, or the ones named
sh signing/sigmon.sh -signfile <file> [folder] [method]   sign one file outside any project (into release/ beside it)
sh signing/sigmon.sh -verify <file> [file ...]            check signed files against every public key on this PC
sh signing/sigmon.sh -status <project>                    the seven steps; non-zero while signing would be refused
sh signing/sigmon.sh -putkey <project>                    write your public key(s) into the project's key block
sh signing/sigmon.sh -snippet <project>                   print the code SIGMON adds to a script (key block, then check)
sh signing/sigmon.sh -projects                            list the projects
sh signing/sigmon.sh -fingerprint                         show the public keys and their fingerprints
```

`-sign` shows the seven steps first and refuses while one of steps 1-5 is to do. Before asking for the passphrase it checks
LF line endings, the shell syntax, that the key block holds your current key, and the check command. It warns when a file's
version is older than its last signed copy. It warns, and asks before going on, when users of the last signed copy don't hold
the signing key, or when the script's update check can't verify the method. With two keys it asks for both passphrases,
checks each key is in the key block, and the tamper test must read BAD for each signature on its own.

**Signing without prompts** (a script, a scheduled task, a build): store the passphrases first (Tools, Settings, 5; read the
warning there), and sign once with each key so they are saved. When every key the run needs has a stored passphrase, `-sign`
and `-signfile` ask nothing, at a terminal or not, and exit with 0 when every file was signed:

- a warning that would ask "Sign anyway?" stops the run with exit code 1, because your users' copies could refuse that file. To
  sign it anyway, use the menu;
- during a method switch it signs another bridge release. It never makes the switch; the menu does;
- a passphrase that is missing or no longer opens its key is asked for at a terminal. Without one, the run stops with exit code 1.

Two safety questions stay, at a terminal only: a copy of SIGMON that fails its own signature check, and SIGMON started on a
router. In a script the first refuses and the second only warns.

## Files

| Path | What |
|---|---|
| `~/.sigmon/sigmon.cfg` | Key folder, key set in use (the key files' name), openssl command, the daily update check, your version names, and your passphrases as base64 text if you turned that on (not secure) |
| `~/.sigmon/history.log` | Every file SIGMON signed: date, project, file, version, key type and fingerprint |
| `~/.sigmon/keyscan.cache` | What the Keys screen found when it checked each release copy, kept until the copy, the keys, the openssl command or SIGMON change; safe to delete |
| `~/.sigmon/projects/<name>.cfg` | One per project: folders, files, method (and a switch under way, or the old key kept after one and the releases signed since), key block, your choices on steps 5 and 6, the check and after-signing commands, and a move to SIGMON under way (how the old signatures are made) |
| `~/.sigmon/backups/<file>.<date>` | A script as it was before SIGMON wrote a key or code into it, or SIGMON itself before an update replaced it |
| `~/.sigmon/update.check` | The last check for a new SIGMON on GitHub: when, and the version found |
| `~/.sigmon/keychange-<method>` | A key change between its switch and the last project's release |
| `<key folder>/<key name>.key`, `.pub` | The ECDSA key pair; the private key is AES-256 encrypted with your passphrase |
| `<key folder>/<key name>-rsa.key`, `-rsa.pub` | The RSA-PSS key pair |
| `<key folder>/<key name>-p384.*`, `-p521.*` | The ECDSA P-384 and P-521 key pairs |
| `<key folder>/<key name>-mldsa44.*` ... `-slhdsa-shake-256f.*` | Post-quantum key pairs, one per type |
| `<key folder>/<key name>[-<type>]-next.*` | A new key waiting for step 4 of a key change |
| `<key folder>/retired/` | Replaced, lost, cancelled or deleted (retired) keys |
| `<key folder>/old/` | Encrypted copies of the old keys of scripts being moved to SIGMON; Back up keys (everything) and Move include them |

