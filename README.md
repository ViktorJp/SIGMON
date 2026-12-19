# SIGMON v1.3.1
Secure Script Signature and Authentication Tool

<img width="959" height="308" alt="image" src="https://github.com/user-attachments/assets/dbf3d27d-03c8-405b-9788-ec09f0a12433" />

SIGMON (`signing/sigmon.sh`) signs shell scripts and web pages so that copies of them, and anyone checking them, can confirm
a file really came from you and wasn't changed on the way. It runs in Git Bash on this PC. Signing ECDSA needs OpenSSL 3.2 or
later (for deterministic signatures), and ML-DSA-87 needs 3.5 or later. The machines that only check signatures can use any
OpenSSL version for ECDSA and RSA-PSS; checking ML-DSA-87 needs 3.5 or later there too.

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
- **Back up** the key folder to somewhere offline, such as a USB stick (Tools, Back up keys). The private keys stay
  encrypted with your passphrase in the backup.
- Use a long passphrase (12 characters or more) and don't store it next to the key.
- **Publish your key's fingerprint** (Tools, Public keys and fingerprints), for example in your README, so users can confirm
  a signature came from your key.
- Use **one key per type for all of your scripts**: one key of each type to protect, back up and publish.
- Never edit a key block by hand: SIGMON keeps it current, and a wrong key there makes every update fail its check.

## Signing methods

Each project picks one method. You can have a key pair of each type; one pair per type signs all of your scripts.

| Method | Signature size | Notes |
|---|---|---|
| **ECDSA P-256 + SHA-256** | 2 lines | Small and quick to check, by any openssl. Signatures are deterministic (RFC 6979): signing the same file twice gives the same bytes. |
| **RSA-PSS 4096 + SHA-256** | 11 lines | The older, widely supported method. Salt length 32; a check must verify with `-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32`. |
| **ECDSA P-384 + SHA-384** | 2 lines | Stronger ECDSA, deterministic too; any openssl checks it with `dgst -sha384`. |
| **P-384 + ML-DSA-87** | 2 + 97 lines | Post-quantum: two signatures, ML-DSA-87 (FIPS 204, deterministic) and ECDSA P-384. A copy whose openssl is 3.5 or later requires **both**; an older one checks P-384. |

All are secure today; only the last holds up against a future quantum computer. Pick the one your users' copies, and their
update check, expect. A project can switch later through a bridge release (see Switching a project's method). The method
code is kept in one place in `sigmon.sh` (the `m*` functions, `methodlist` for key types and `schemelist` for methods).

**Why both signatures, and why the check requires both:** an older openssl can't read ML-DSA-87, so P-384 keeps those copies
checking. Where openssl can read it, the check refuses a copy whose ML-DSA-87 signature is missing or wrong, even if P-384
matches; otherwise someone able to forge P-384 could just cut the ML-DSA-87 part out.

## What it signs

- **Shell-style files** (`.sh`, any file starting with `#!`, and other files where `#` starts a comment): the signature
  is a `#` comment block at the very end, after a `#Signed: <UTC date> (v<version>)` line.
- **Web pages** (`.asp`, `.htm`, `.html`): the same block wrapped in `<!-- -->`, after `<!-- Signed: ... -->`.
- **P-384 + ML-DSA-87:** the ML-DSA-87 signature comes first, in its own section (`#-----BEGIN ML-DSA-87 SIGNATURE-----` to
  `#-----END ML-DSA-87 SIGNATURE-----`, inside its own `<!-- -->` on a page), signing everything above it. The usual block
  follows, with the P-384 signature over everything above it, the ML-DSA-87 section included. Checks that know only the usual
  block (older copies of your script, other tools that check scripts) read the section as comments and keep working.
- JavaScript, CSS, JSON, images, archives and any file holding binary data are refused.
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
  (`sigmon-release-rsa` for RSA-PSS, `-p384` for P-384, `-mldsa87` for ML-DSA-87).

SIGMON's own settings and project list are in `~/.sigmon/` (`SIGMON_HOME` moves them).

## The main menu

The main menu lists your projects, each with its method, folders, files and state (**ready**, **step N to do** or
**ready, N warning(s)**), and a **Next:** line saying what to do. Its items:

| Key | Item |
|---|---|
| a number | **Release that project**: its seven steps, then signing |
| `n` | **New project**: the same seven steps, from the start |
| `k` | **Change a key**, step by step |
| `t` | **Tools**: verify signed files, sign a single file, public keys and fingerprints, back up keys, make a key, delete a project, settings |
| `e` | Exit |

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

Marks: **done**; **to do** (the flow stops there; for steps 1-5 signing waits until it's done); **warning** (signing is
allowed, but read it first); **skipped** (an optional step you said no to); **not used**; **waiting**.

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

The results are 0 genuine; 1 altered, or signed with another key; 2 no `openssl`; 3 not signed; 4 no key in this copy. The
reason is in `$relsigerr`; on success `$relsigfp` and `$relsigsigned` hold the key fingerprint and the Signed line, and
`$relsigpq` is 1 when the ML-DSA-87 signature was checked too (`$relsigpqfp` its key). Use `asp` instead of `sh` for a web
page. The check reads an RSA key as RSA-PSS (salt length 32), a P-384 key with SHA-384, and any other as ECDSA P-256. It
prefers an `openssl` that knows ML-DSA-87, and then requires the ML-DSA-87 signature whenever the key block holds an
ML-DSA-87 key. It was tested under bash, dash and BusyBox ash, with OpenSSL 3.5 and with an openssl that has no ML-DSA.

If the script already has a `releasesigverify` that can't check the project's method, step 6 warns, and offers to replace
that function (the lines it replaces are reported) with SIGMON's version, which is called the same way.

**Backups:** before SIGMON writes a key or code into a script, it copies the file as it was to `~/.sigmon/backups/`.
Every change is checked with the script's syntax checker first (`bash -n`, else `dash -n`), and a script with Windows (CRLF)
line endings is never edited.

## Changing a key (k)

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
the signing key, or when the script's update check can't verify the method. With P-384 + ML-DSA-87 it asks for both
passphrases, checks each key is in the key block, and the tamper test must read BAD for each signature on its own.

## Files

| Path | What |
|---|---|
| `~/.sigmon/sigmon.cfg` | Key folder, key name, openssl command |
| `~/.sigmon/projects/<name>.cfg` | One per project: folders, files, method (and a switch under way, or the old key kept after one and the releases signed since), key block, your choices on steps 5 and 6, check command |
| `~/.sigmon/backups/<file>.<date>` | A script as it was before SIGMON wrote a key or code into it |
| `~/.sigmon/keychange-<method>` | A key change between its switch and the last project's release |
| `<key folder>/<key name>.key`, `.pub` | The ECDSA key pair; the private key is AES-256 encrypted with your passphrase |
| `<key folder>/<key name>-rsa.key`, `-rsa.pub` | The RSA-PSS key pair |
| `<key folder>/<key name>-p384.*`, `-mldsa87.*` | The ECDSA P-384 and ML-DSA-87 key pairs |
| `<key folder>/<key name>[-<type>]-next.*` | A new key waiting for step 4 of a key change |
| `<key folder>/retired/` | Replaced, lost or cancelled keys |
