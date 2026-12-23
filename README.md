# SIGMON v1.4.2
Asuswrt-Merlin Secure Script Signature and Authentication Tool

Released: 2026-Dec-22

![The main menu, with three example projects: one switching keys through a bridge release, one with a step to do, one ready](screenshots/sigmon-main-menu.png)

# SIGMON - release signing for your scripts

SIGMON (`signing/sigmon.sh`) signs shell scripts and web pages so that copies of them, and anyone checking them, can confirm
a file really came from you and wasn't changed on the way. This guide describes SIGMON v1.4.0; its screenshots show made-up
keys, projects and paths.

SIGMON ideally runs on your PC in Git Bash, or any POSIX shell with openssl. Signing ECDSA needs OpenSSL 3.2 or later (for
deterministic signatures), and ML-DSA and SLH-DSA need 3.5 or later. The machines that only check signatures can use any
OpenSSL version for ECDSA and RSA-PSS; checking ML-DSA or SLH-DSA needs 3.5 or later there too.

## How signing works, in short

- **A key pair** is two matching keys. The **private key** makes signatures; it stays on this PC, encrypted with a passphrase
  you type each time you sign. The **public key** checks signatures; it goes into your scripts and is safe to publish.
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
  `#Signed: <UTC date> (v<version>)` line. Each is checked with `bash -n` (a bash shebang), else `dash -n` or `sh -n`.
- **Web pages** that go with a script (`.asp`, `.htm`, `.html`): the same block wrapped in `<!-- -->`, after `<!-- Signed: ... -->`.
- **With a post-quantum key:** its signature comes first, in its own section (`#-----BEGIN ML-DSA-87 SIGNATURE-----` to
  `#-----END ML-DSA-87 SIGNATURE-----`, named after the type, such as `SLH-DSA-SHA2-128s`, inside its own `<!-- -->` on a
  page), signing everything above it. The usual block follows, with the ECDSA/RSA signature over everything above it, the
  section included. Checks that know only the usual block (older copies of your script, other tools that check scripts) read
  the section as comments and keep working.
- **A post-quantum key alone:** the section is the last thing in the file, and there is no usual block.
- Every other file is refused, including scripts without the `.sh` extension. Rename one to `.sh` in the source folder to
  sign it. A `.sh` or page file holding binary data is refused too.
- Files signed before are fine: SIGMON replaces the old signature when it signs again.

The version on the Signed line comes from a `version=` or `Version=` line (quoted or not) in a script, or from a `vN.N` in
a comment on a page's first five lines. With none, the Signed line has only the date.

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

The top line shows the key folder. Below it come your keys, one per line: the type, the start of its fingerprint, and what
each project uses it for (`MYSCRIPT: signs now`, `switch target`, `signs the bridge releases`, `old key kept in the key
block`, or `spare: no project uses it`). Then it lists your projects. Each entry shows its state (**ready**, **step N to
do**, **step N to do before signing** or **ready, N warning(s)**), the keys it signs with and their fingerprints, its
folders and files, and the last signed date. A project in the middle of a method switch reads **BRIDGE: switching A ->
B**, with the keys that sign its bridge releases now, the keys it switches to, and whether a bridge release is out yet. A
**Next:** line says what to do. Its items:

| Key | Item |
|---|---|
| a number | **Release that project**: its seven steps, then signing |
| `n` | **New project**: the same seven steps, from the start |
| `k` | **Keys**: every key with its details and use, and their upkeep (below) |
| `t` | **Tools**: verify signed files, sign a single file, delete a project, settings (key folder, key set in use, openssl) |
| `h` | **Help**: the steps, the code SIGMON adds and how your script uses it, and a practice project |
| `e` | Exit |

## Keys (k)

The Keys screen shows each key you hold:

- its **type and strength** (security in bits; NIST category for post-quantum types) and the **date** its file was made;
- its full **fingerprint**;
- its **files**, and whether the private key is encrypted;
- its **last signing**: the date (UTC), project, file and version of the newest file it signed. SIGMON records every file it
  signs in `~/.sigmon/history.log`, and also checks each project's release copies with every key, so releases signed before
  the history existed count too;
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
| 4 Release folder | Where the signed copies go (default: `release/` in the source folder). It must differ from the source folder, so working copies stay unsigned. |
| 5 Key block | Finds the script's key block and writes your public key into it, or adds one. See The key block. |
| 6 Update check | Optional: adds the function your script calls to check a downloaded update. See The update check. |
| 7 Sign | Checks, asks for your passphrase, signs, checks each signed copy the way users' copies will, and writes the release folder. |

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
  would reinstall by hand once. If your users run a release carrying that key and you still have its private key, sign with
  that key instead.
- **Several blocks:** step 5 lists them and asks which one to keep current.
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

Your script then calls it on a downloaded copy:

```sh
releasesigverify "$newcopy" sh
case $? in
  0) mv -f "$newcopy" "$script" ;;                          # genuine: install it
  1) rm -f "$newcopy"; echo "Update refused: $relsigerr" ;;  # altered: don't install it
  *) echo "Update could not be checked: $relsigerr" ;;       # unsigned, or no openssl: your choice
esac
```

The results are 0 genuine; 1 altered, or signed with another key; 2 can't be checked here (no `openssl`, or a post-quantum
signature alone where openssl is older than 3.5); 3 not signed; 4 no key in this copy. The reason is in `$relsigerr`; on
success `$relsigfp` and `$relsigsigned` hold the key fingerprint and the Signed line, and `$relsigpq` is 1 when the
post-quantum signature was checked too (`$relsigpqkind` its type, `$relsigpqfp` its key). Use `asp` instead of `sh` for a
web page. The check reads an RSA key as RSA-PSS (salt length 32), a P-384 key with SHA-384, a P-521 key with SHA-512, and
any other ECDSA key as P-256. It prefers an `openssl` that knows the file's post-quantum type, and then requires a matching
post-quantum signature whenever the key block holds a post-quantum key that openssl can read. It was tested under bash, dash
and BusyBox ash, with OpenSSL 3.5 and with an openssl that has no ML-DSA or SLH-DSA.

If the script already has a `releasesigverify` that can't check the project's method, step 6 warns, and offers to replace
that function (the lines it replaces are reported) with SIGMON's version, which is called the same way.

**Backups:** before SIGMON writes a key or code into a script, it copies the file as it was to `~/.sigmon/backups/`.
Every change is checked with the script's syntax checker first (`bash -n`, else `dash -n`), and a script with Windows (CRLF)
line endings is never edited.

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
LF line endings, the shell syntax, that the key block holds your current key, and the check command. It warns, and asks
before going on, when a file's version is older than its last signed copy, when users of the last signed copy don't hold
the signing key, or when the script's update check can't verify the method. With two keys it asks for both passphrases,
checks each key is in the key block, and the tamper test must read BAD for each signature on its own.

## Files

| Path | What |
|---|---|
| `~/.sigmon/sigmon.cfg` | Key folder, key set in use (the key files' name), openssl command |
| `~/.sigmon/history.log` | Every file SIGMON signed: date, project, file, version, key type and fingerprint |
| `~/.sigmon/projects/<name>.cfg` | One per project: folders, files, method (and a switch under way, or the old key kept after one and the releases signed since), key block, your choices on steps 5 and 6, check command |
| `~/.sigmon/backups/<file>.<date>` | A script as it was before SIGMON wrote a key or code into it |
| `~/.sigmon/keychange-<method>` | A key change between its switch and the last project's release |
| `<key folder>/<key name>.key`, `.pub` | The ECDSA key pair; the private key is AES-256 encrypted with your passphrase |
| `<key folder>/<key name>-rsa.key`, `-rsa.pub` | The RSA-PSS key pair |
| `<key folder>/<key name>-p384.*`, `-p521.*` | The ECDSA P-384 and P-521 key pairs |
| `<key folder>/<key name>-mldsa44.*` ... `-slhdsa-shake-256f.*` | Post-quantum key pairs, one per type |
| `<key folder>/<key name>[-<type>]-next.*` | A new key waiting for step 4 of a key change |
| `<key folder>/retired/` | Replaced, lost, cancelled or deleted (retired) keys |

