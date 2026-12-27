#!/bin/sh
# ============================================================================================================================
# SIGMON - release signing for .sh scripts and their web pages (private: never publish this tool, its settings or your keys)
# Runs in Git Bash, or any POSIX shell with OpenSSL 3.5 or later (3.2 without ML-DSA/SLH-DSA). Signs files with ECDSA
# (P-256, P-384, P-521) or RSA-PSS 4096, with or without a post-quantum ML-DSA or SLH-DSA signature, or with a post-quantum
# key alone; the signature sits at the end of each file in comment blocks
# (inside <!-- --> for web pages), and the public keys that check it sit inside the script, in its key block.
#
# Usage:
#   sh signing/sigmon.sh                                : menu: each project's release flow step by step, key changes, tools, and
#                                                         importing a script that is signed already, with its keys (i)
#   sh signing/sigmon.sh -sign <project> [file ...]     : sign a project's files (all, or the ones named) into its release folder
#   sh signing/sigmon.sh -signfile <file> [folder] [m]  : sign one file into a folder (default: release/ beside it); m = method
#   sh signing/sigmon.sh -verify <file> [file ...]      : check signed files against your public key(s)
#   sh signing/sigmon.sh -status <project>              : show a project's seven steps: what is done, and what to do
#   sh signing/sigmon.sh -putkey <project>              : write your public key(s) into the project's key block
#   sh signing/sigmon.sh -snippet <project>             : print the code SIGMON adds to a script (key block and update check)
#   sh signing/sigmon.sh -projects                      : list the projects
#   sh signing/sigmon.sh -fingerprint                   : show the public keys and their fingerprints
#   Meant for your PC. On a router (/jffs and nvram) it warns at every start, and at a terminal asks y/n before going on.
#   With a stored passphrase for every key they need (Settings, 5), -sign and -signfile ask nothing: a warning that would ask
#   stops them with exit 1, and during a method switch -sign signs a bridge release (the menu makes the switch).
#   A copy of SIGMON changed after it was signed asks y/n before the menu, -sign, -signfile and -putkey, and refuses in a script.
#
# Key types: ecdsa = ECDSA P-256 + SHA-256, ecdsa384 = P-384 + SHA-384, ecdsa521 = P-521 + SHA-512 (deterministic, RFC 6979);
#   rsapss = RSA-PSS 4096 + SHA-256, salt length 32; mldsa44/65/87 = ML-DSA (FIPS 204); slhsha2128s ... slhshake256f = SLH-DSA
#   (FIPS 205, SHA2 or SHAKE, 128/192/256, s = small or f = fast). All post-quantum signing is deterministic.
# Signing methods (m): one ECDSA/RSA type (ecdsa384), one plus a post-quantum type (ecdsa384+mldsa87), or a post-quantum type
#   alone (mldsa65). A post-quantum signature sits in its own section above the ECDSA/RSA block, or last when it signs alone.
#   Copies with OpenSSL 3.5 or later require it; older ones check the ECDSA/RSA block, and can't check a post-quantum one alone.
#
# Files:
#   ~/.sigmon/sigmon.cfg                                : settings: key folder, key name, openssl command (SIGMON_HOME moves it), your
#                                                         version names, and your passphrases, only if you turn that on (not secure)
#   ~/.sigmon/projects/<name>.cfg                       : one per project: folders, files, method (and a switch under way, or
#                                                         the old key kept after one), key block, check and after-signing
#                                                         commands, and a move to SIGMON under way (how the old signatures are made)
#   ~/.sigmon/backups/<file>.<date>                     : a script as it was before SIGMON wrote a key or code into it
#   ~/.sigmon/keychange-<method>                        : a key change between its switch and the last project's release
#   ~/.sigmon/history.log                               : every file signed: date, project, file, version, key type, fingerprint
#   ~/.sigmon/keyscan.cache                             : the Keys screen's check of each release copy, reused until it changes
#   ~/.sigmon/update.check                              : the last check for a new SIGMON on GitHub: when, and the version found
#   ~/.sigmon/backups/sigmon.sh.<date>                  : the copy of SIGMON that an update replaced
#   <key folder>/<key name>.key, .pub                   : the ECDSA key pair (private key AES-256 encrypted with your passphrase)
#   <key folder>/<key name>-rsa.key, -rsa.pub           : the RSA-PSS key pair
#   <key folder>/<key name>-p384.key, -p521.key         : the ECDSA P-384 and P-521 key pairs (each with its .pub)
#   <key folder>/<key name>-mldsa65.key, -slhdsa-sha2-128s.key, ... : post-quantum key pairs, one per type
#   <key folder>/<key name>[-<type>]-next.key, .pub     : a new key pair waiting to take over (Change a key)
#   <key folder>/retired/                               : keys that were replaced, cancelled or deleted (retired)
#   <key folder>/old/                                   : encrypted copies of the old keys of scripts being moved to SIGMON
# ============================================================================================================================

toolversion="1.5.2"
sigmonhome="${SIGMON_HOME:-$HOME/.sigmon}"
cfgfile="$sigmonhome/sigmon.cfg"
projdir="$sigmonhome/projects"
historyfile="$sigmonhome/history.log"  # one line per signed file: date|project|file|version|key type|fingerprint
sa_warn="WARNING: this copy of SIGMON fails its own signature check, so it may have been changed after it was signed."
keyscanfile="$sigmonhome/keyscan.cache"  # the Keys screen's results per release copy, by content; void once SIGMON, the keys or openssl change
updateurl="https://raw.githubusercontent.com/ViktorJp/SIGMON/refs/heads/main"  # where version.txt and releasenotes.txt are published
updatescripturl="https://github.com/ViktorJp/SIGMON/releases/latest/download/sigmon.sh"  # the latest release's sigmon.sh, which Update SIGMON (u) installs
updatestamp="$sigmonhome/update.check"  # the last update check: when (epoch seconds), and the version GitHub listed then
updatehours=24  # hours between the main menu's own update checks
routerjffs="/jffs"  # a folder Asuswrt routers have; with nvram on PATH too, SIGMON is running on a router and warns at every start
classiclist="ecdsa rsapss ecdsa384 ecdsa521"  # ECDSA/RSA key types, for the main signature block (every openssl checks them)
pqlist="mldsa44 mldsa65 mldsa87 slhsha2128s slhsha2128f slhsha2192s slhsha2192f slhsha2256s slhsha2256f slhshake128s slhshake128f slhshake192s slhshake192f slhshake256s slhshake256f"  # post-quantum key types (OpenSSL 3.5+)
methodlist="$classiclist $pqlist"  # every key type; a new one adds its name to a list above and a branch in each m* function
schemelist="ecdsa rsapss ecdsa384 ecdsa384+mldsa87"  # the signing methods offered first; any ECDSA/RSA type, alone or with a post-quantum type, or a post-quantum type alone is valid
oldkeyreleases=2  # releases signed after a method switch before SIGMON asks to take the old key out of the key block
keyiter=600000  # PBKDF2-HMAC-SHA256 iterations protecting a private key file (openssl genpkey's own default is 2048)
sighdrver="sigmon/1"  # the format word that starts the signed Signature line SIGMON writes above the Signed line
nl='
'  # a line break, separating the lines of a step's text in the release flow (flowshow prints each on its own line)

# Defaults, overridden by sigmon.cfg
keydir=""
keyname="sigmon-release"
opensslbin="openssl"
autoupdatecheck=1  # 1: the main menu checks GitHub for a new SIGMON once a day (Settings, 4)
vernames=""  # names of the variables your scripts keep their version in, checked before version, Version and toolversion (Settings, 6)
storepass=0  # 1: passphrases you type are kept in sigmon.cfg as base64 text, which is not secure (Settings, 5)
storedpass=""  # the passphrases kept, space separated: <public key fingerprint>:<base64 of the passphrase>

CRed="\033[1;31m"
CGreen="\033[1;32m"
CYellow="\033[1;33m"
CWhite="\033[1;37m"
CDkGray="\033[1;90m"
InvGreen="\033[1;42m"
InvRed="\033[1;41m"
InvYellow="\033[1;43m"
InvDkGray="\033[1;100m"
CClear="\033[0m"

typesonly="SIGMON signs shell scripts (.sh) and their web pages (.asp, .htm, .html) only"  # the refusal for any other file
sigbegin="#-----BEGIN SIGNATURE-----"
sigend="#-----END SIGNATURE-----"
work=""
sigproj=""  # the project being signed, for the signing history (empty for a single file)
interactive=0  # 1 when typing at a terminal: screens are cleared, results wait for Enter, errors stay 3 s; off for piped input
[ -t 0 ] && [ -t 1 ] && interactive=1
[ -n "$SIGMON_INTERACTIVE" ] && interactive="$SIGMON_INTERACTIVE"
im_ctx=0  # 1 while a step runs from the screen that moves a signed script to SIGMON
im_go=0  # 1 when a move has just begun, so the screen that follows is the move's
im_own=0  # 1 while importing keys SIGMON goes on signing with (not old ones to phase out)
kb_beside=0  # 1 while adding SIGMON's own key block next to one the script's own check uses
oldpassvars=""  # the variables holding the passphrases of old keys typed in this run
cliuse=0  # 1 for -sign and -signfile, which ask nothing when every passphrase they need is stored (unattended)
autocheck=0  # 1 lets the main menu check for a new SIGMON: at a terminal only, so scripts never reach GitHub (SIGMON_AUTOCHECK overrides)
[ -t 0 ] && [ -t 1 ] && autocheck=1
[ -n "$SIGMON_AUTOCHECK" ] && autocheck="$SIGMON_AUTOCHECK"
selfpath="$0"  # this script's full path, the file an update replaces (no subshell: it is worked out at every start)
case "$selfpath" in /*|[A-Za-z]:*) ;; *) selfpath="$PWD/${selfpath#./}" ;; esac

# ----------------------------------------------------------------------------------------------------------------------------
# cleanup removes the scratch folder on exit and restores terminal echo

cleanup() {
  [ -n "$work" ] && rm -rf "$work"
  stty echo 2>/dev/null
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ===== Signing methods: everything that differs between methods lives in the m* functions below =====

# ----------------------------------------------------------------------------------------------------------------------------
# mvalid $1=key type succeeds for a key type SIGMON knows

mvalid() {
  case " $methodlist " in *" $1 "*) [ -n "$1" ] ;; *) return 1 ;; esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# svalid $1=signing method succeeds for one a project can sign with: an ECDSA/RSA type, one plus a post-quantum type, or a post-quantum type

svalid() {
  case "$1" in
    *+*) mvalid "${1%%+*}" && ! mispq "${1%%+*}" && mvalid "${1#*+}" && mispq "${1#*+}" ;;
    *) mvalid "$1" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# schparts $1=signing method sets sc (its ECDSA or RSA key type, for the main block, or empty) and sq (its post-quantum key type, or empty)

schparts() {
  sc="${1%%+*}"; sq=""
  case "$1" in
    *+*) sq="${1#*+}" ;;
    *) mispq "$sc" && { sq="$sc"; sc=""; } ;;
  esac
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# schkeys $1=signing method prints its key types, the main one first

schkeys() {
  schparts "$1"
  echo $sc $sq
}

# ----------------------------------------------------------------------------------------------------------------------------
# schjoin $1=ECDSA/RSA key type or empty $2=post-quantum key type or empty prints the signing method made of them

schjoin() {
  if [ -n "$1" ] && [ -n "$2" ]; then echo "$1+$2"; else echo "$1$2"; fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# allschemes prints every valid signing method, space separated

allschemes() {
  local c q out="$classiclist"
  for c in $classiclist; do for q in $pqlist; do out="$out $c+$q"; done; done
  echo "$out $pqlist"
}

# ----------------------------------------------------------------------------------------------------------------------------
# mispq $1=key type succeeds for a post-quantum key, which signs in its own section

mispq() {
  case "$1" in mldsa*|slh*) mvalid "$1" ;; *) return 1 ;; esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# mpqtag $1=post-quantum key type prints openssl's name for it, also used in its signature section's marker lines

mpqtag() {
  case "$1" in
    mldsa*) echo "ML-DSA-${1#mldsa}" ;;
    slhsha2*) echo "SLH-DSA-SHA2-${1#slhsha2}" ;;
    slhshake*) echo "SLH-DSA-SHAKE-${1#slhshake}" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# mfromtag $1=openssl's name for a post-quantum key type prints SIGMON's name for it

mfromtag() {
  local m=""
  case "$1" in
    ML-DSA-*) m="mldsa${1#ML-DSA-}" ;;
    SLH-DSA-SHA2-*) m="slhsha2${1#SLH-DSA-SHA2-}" ;;
    SLH-DSA-SHAKE-*) m="slhshake${1#SLH-DSA-SHAKE-}" ;;
  esac
  mispq "$m" && echo "$m"
}

# ----------------------------------------------------------------------------------------------------------------------------
# mlabel $1=key type or signing method prints its full name

mlabel() {
  mnames "$1"
  echo "$ml"
}

# ----------------------------------------------------------------------------------------------------------------------------
# mshort $1=key type or signing method prints its short name

mshort() {
  mnames "$1"
  echo "$ms"
}

# ----------------------------------------------------------------------------------------------------------------------------
# msecbits $1=key type prints its security level in bits, also set in msb (NIST category for post-quantum types in mcat)

msecbits() {
  mcat=""
  case "$1" in
    ecdsa) msb=128 ;;
    rsapss) msb=140 ;;
    ecdsa384) msb=192 ;;
    ecdsa521) msb=256 ;;
    mldsa44) mcat=2; msb=128 ;;
    mldsa65) mcat=3; msb=192 ;;
    mldsa87) mcat=5; msb=256 ;;
    slh*128?) mcat=1; msb=128 ;;
    slh*192?) mcat=3; msb=192 ;;
    slh*256?) mcat=5; msb=256 ;;
    *) msb="" ;;
  esac
  [ -n "$msb" ] && echo "$msb"
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# msigbytes $1=key type prints its signature's size in bytes (the largest, for ECDSA's DER form)

msigbytes() {
  case "$1" in
    ecdsa) echo 72 ;;
    ecdsa384) echo 104 ;;
    ecdsa521) echo 139 ;;
    rsapss) echo 512 ;;
    mldsa44) echo 2420 ;;
    mldsa65) echo 3309 ;;
    mldsa87) echo 4627 ;;
    slh*128s) echo 7856 ;;
    slh*128f) echo 17088 ;;
    slh*192s) echo 16224 ;;
    slh*192f) echo 35664 ;;
    slh*256s) echo 29792 ;;
    slh*256f) echo 49856 ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# mpubbytes $1=key type prints its public key's size in bytes

mpubbytes() {
  case "$1" in
    ecdsa) echo 65 ;;
    ecdsa384) echo 97 ;;
    ecdsa521) echo 133 ;;
    rsapss) echo 512 ;;
    mldsa44) echo 1312 ;;
    mldsa65) echo 1952 ;;
    mldsa87) echo 2592 ;;
    slh*128?) echo 32 ;;
    slh*192?) echo 48 ;;
    slh*256?) echo 64 ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# msiglines $1=key type prints about how many lines its signature adds to a signed file (base64, 64 per line, plus 2 marker lines)

msiglines() {
  local b
  b="$(msigbytes "$1")"
  [ -n "$b" ] || return 0
  echo $(( (((b + 2) / 3) * 4 + 63) / 64 + 2 ))
}

# ----------------------------------------------------------------------------------------------------------------------------
# mabout $1=key type or signing method prints one plain line on when to choose it

mabout() {
  local l
  case "$1" in
    ecdsa) echo "small (the signature is 2 lines) and quick to check; checked by every openssl" ;;
    rsapss) echo "the older, widely supported method; larger (the signature is 11 lines)" ;;
    ecdsa384) echo "stronger ECDSA, still 2 lines; checked by every openssl" ;;
    ecdsa521) echo "strongest ECDSA, 3 lines; checked by every openssl" ;;
    *+*) l=$(( $(msiglines "${1#*+}") + $(msiglines "${1%%+*}") ))
         [ "$l" -ge 20 ] && l=$(( (l + 5) / 10 * 10 ))
         mnames "${1%%+*}"
         echo "post-quantum: OpenSSL 3.5+ checks both signatures, older ones ${ms#ECDSA } (adds about $l lines)" ;;
    *) mispq "$1" || return 0
       l="$(msiglines "$1")"; [ "$l" -ge 20 ] && l=$(( (l + 5) / 10 * 10 ))
       echo "post-quantum alone: OpenSSL 3.5+ only, older systems can't check it (adds about $l lines)" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# msuffix $1=key type prints what its key files add to the key name (ECDSA P-256 has none, so a plain <name>.key pair is P-256)

msuffix() {
  msuffixv "$1"
  echo "$msx"
}

# ----------------------------------------------------------------------------------------------------------------------------
# msuffixv $1=key type sets msx to msuffix's text without starting a subshell

msuffixv() {
  case "$1" in
    rsapss) msx="-rsa" ;;
    ecdsa384) msx="-p384" ;;
    ecdsa521) msx="-p521" ;;
    mldsa*) msx="-$1" ;;
    slhsha2*) msx="-slhdsa-sha2-${1#slhsha2}" ;;
    slhshake*) msx="-slhdsa-shake-${1#slhshake}" ;;
    *) msx="" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# mgenargs $1=key type prints the openssl genpkey arguments that make its key

mgenargs() {
  case "$1" in
    ecdsa) echo "-algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve" ;;
    rsapss) echo "-algorithm RSA -pkeyopt rsa_keygen_bits:4096" ;;
    ecdsa384) echo "-algorithm EC -pkeyopt ec_paramgen_curve:P-384 -pkeyopt ec_param_enc:named_curve" ;;
    ecdsa521) echo "-algorithm EC -pkeyopt ec_paramgen_curve:P-521 -pkeyopt ec_param_enc:named_curve" ;;
    *) mispq "$1" && echo "-algorithm $(mpqtag "$1")" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# mdigest $1=key type prints the digest its signature uses with openssl dgst (none for post-quantum types, which sign the file itself)

mdigest() {
  case "$1" in
    ecdsa384) echo "sha384" ;;
    ecdsa521) echo "sha512" ;;
    mldsa*|slh*) ;;
    *) echo "sha256" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# msignargs $1=key type prints its signing options (ECDSA: deterministic nonces, RFC 6979; RSA: PSS, salt 32; post-quantum: deterministic)

msignargs() {
  case "$1" in
    ecdsa|ecdsa384|ecdsa521) echo "-sigopt nonce-type:1" ;;
    rsapss) echo "-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32" ;;
    mldsa*|slh*) echo "-pkeyopt deterministic:1" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# mverifyargs $1=key type prints the openssl dgst -verify options

mverifyargs() {
  case "$1" in
    rsapss) echo "-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# mrouterhint $1=key type prints text found in a script's own releasesigverify when that check can verify it (| separates choices)

mrouterhint() {
  mrouterhintv "$1"
  echo "$mrh"
}

# ----------------------------------------------------------------------------------------------------------------------------
# mrouterhintv $1=key type sets mrh to mrouterhint's text without starting a subshell

mrouterhintv() {
  case "$1" in
    ecdsa) mrh="dgst -sha256 -verify|kind=ec" ;;
    rsapss) mrh="rsa_padding_mode:pss" ;;
    ecdsa384) mrh="kind=p384" ;;
    ecdsa521) mrh="kind=p521" ;;
    mldsa87) mrh="kind=mldsa87|kind=pq" ;;
    mldsa*|slh*) mrh="kind=pq" ;;
    *) mrh="" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# mofkey $1=public key file prints the key type it holds

mofkey() {
  local t
  t="$(ossl pkey -pubin -in "$1" -text -noout 2>/dev/null | tr -d '\r')"
  case "$t" in
    ML-DSA-*|SLH-DSA-*) mfromtag "${t%% *}" ;;
    *Modulus*) echo rsapss ;;
    *P-384*|*secp384r1*) echo ecdsa384 ;;
    *P-521*|*secp521r1*) echo ecdsa521 ;;
    *prime256v1*|*P-256*) echo ecdsa ;;
    *) return 1 ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# mkeypaths $1=key type sets mk, mp (key pair) and mnk, mnp (the next pair) for that type

mkeypaths() {
  local s
  msuffixv "$1"; s="$msx"
  mk="$keydir/$keyname$s.key"; mp="$keydir/$keyname$s.pub"
  mnk="$keydir/$keyname$s-next.key"; mnp="$keydir/$keyname$s-next.pub"
}

# ----------------------------------------------------------------------------------------------------------------------------
# mkeyinfo $1=key type sets mfp (its public key's fingerprint) and mtype (the type the key file really holds), cached for this run

mkeyinfo() {
  local v l v2
  mkeypaths "$1"
  eval "v=\${kic_$1:-}"
  if [ -z "$v" ]; then
    if [ -f "$mp" ]; then v="$(pubfingerprint "$mp")|$(mofkey "$mp")"; else v="|"; fi
    eval "kic_$1=\$v"
    v2=""
    if [ -f "$mp" ]; then while IFS= read -r l; do v2="$v2$l
"; done < "$mp"; fi
    eval "kpt_$1=\${v2%?}"
  fi
  mfp="${v%|*}"; mtype="${v#*|}"
  mfps="${mfp%"${mfp#????????????????}"}"
  eval "mpt=\${kpt_$1:-}"
}

# ----------------------------------------------------------------------------------------------------------------------------
# keycachereset forgets the cached key facts, after a key or the key settings change

keycachereset() {
  local m
  for m in $methodlist; do unset "kic_$m" "kpt_$m"; done
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# mnames $1=key type or signing method sets ml (full name) and ms (short name) without starting a subshell

mnames() {
  local a
  case "$1" in
    ecdsa) ml="ECDSA P-256 + SHA-256"; ms="ECDSA P-256" ;;
    rsapss) ml="RSA-PSS 4096 + SHA-256"; ms="RSA-PSS 4096" ;;
    ecdsa384) ml="ECDSA P-384 + SHA-384"; ms="ECDSA P-384" ;;
    ecdsa521) ml="ECDSA P-521 + SHA-512"; ms="ECDSA P-521" ;;
    *+*) if svalid "$1"; then mnames "${1%%+*}"; a="$ms"; mnames "${1#*+}"; ml="$a + $ms"; ms="${a#ECDSA } + $ms"
         else ml="unknown method ($1)"; ms="$1"; fi ;;
    *) if mispq "$1"; then
         case "$1" in mldsa*) ms="ML-DSA-${1#mldsa}" ;; slhsha2*) ms="SLH-DSA-SHA2-${1#slhsha2}" ;; *) ms="SLH-DSA-SHAKE-${1#slhshake}" ;; esac
         ml="$ms (post-quantum)"
       else ml="unknown method ($1)"; ms="$1"; fi ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# mhintsall prints "type=hint;..." for every key type, the text that shows a script's own check can verify it

mhintsall() {
  local m
  for m in $methodlist; do mrouterhintv "$m"; printf '%s=%s;' "$m" "$mrh"; done
}

# ----------------------------------------------------------------------------------------------------------------------------
# mhaskey $1=key type succeeds when that type's key pair exists

mhaskey() {
  mkeypaths "$1"
  [ -f "$mk" ] && [ -f "$mp" ]
}

# ----------------------------------------------------------------------------------------------------------------------------
# schhaskeys $1=signing method succeeds when every key it signs with exists

schhaskeys() {
  local m
  for m in $(schkeys "$1"); do mhaskey "$m" || return 1; done
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# methodswithkeys prints the key types that have a key pair, space separated

methodswithkeys() {
  local m out=""
  for m in $methodlist; do mhaskey "$m" && out="${out:+$out }$m"; done
  echo "$out"
}

# ----------------------------------------------------------------------------------------------------------------------------
# schemeswithkeys prints the signing methods whose keys all exist (ECDSA/RSA alone, with a post-quantum key, then post-quantum alone)

schemeswithkeys() {
  local c q cs="" qs="" out=""
  for c in $classiclist; do mhaskey "$c" && cs="${cs:+$cs }$c"; done
  for q in $pqlist; do mhaskey "$q" && qs="${qs:+$qs }$q"; done
  out="$cs"
  for c in $cs; do for q in $qs; do out="${out:+$out }$c+$q"; done; done
  for q in $qs; do out="${out:+$out }$q"; done
  echo "$out"
}

# ===== General helpers =====

# ----------------------------------------------------------------------------------------------------------------------------
# loadcfg reads the settings

loadcfg() {
  [ -f "$cfgfile" ] && . "$cfgfile"
  case "$vernames" in *[!A-Za-z0-9_" "]*) vernames="" ;; esac
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# savecfg [pass] writes the settings; without pass, the stored passphrases are kept as the file has them now (another open SIGMON may have erased them)

savecfg() {
  [ "$1" = "pass" ] || passreload
  mkdir -p "$sigmonhome" || return 1
  (
    umask 077
    {
      echo "keydir=\"$keydir\""
      echo "keyname=\"$keyname\""
      echo "opensslbin=\"$opensslbin\""
      echo "autoupdatecheck=\"$autoupdatecheck\""
      echo "vernames=\"$vernames\""
      echo "storepass=\"$storepass\""
      [ -n "$storedpass" ] && echo "storedpass=\"$storedpass\""
    } > "$cfgfile"
  )
  chmod 600 "$cfgfile" 2>/dev/null
  keycachereset
  loadcfg
}

# ----------------------------------------------------------------------------------------------------------------------------
# needcfg stops a command when the first-run setup hasn't chosen a key folder yet

needcfg() {
  [ -n "$keydir" ] && return 0
  say fail "SIGMON has no key folder yet. Run sh signing/sigmon.sh once to choose it."
  return 1
}

# ----------------------------------------------------------------------------------------------------------------------------
# mkwork makes the private scratch folder

mkwork() {
  [ -n "$work" ] && [ -d "$work" ] && return 0
  work="$(mktemp -d 2>/dev/null)" || work="${TMPDIR:-/tmp}/sigmon.$$"
  mkdir -p "$work" && chmod 700 "$work" 2>/dev/null
}

# ----------------------------------------------------------------------------------------------------------------------------
# ossl runs the configured openssl (callers strip CR, since the Windows build writes CRLF)

ossl() {
  "$opensslbin" "$@"
}

# ----------------------------------------------------------------------------------------------------------------------------
# say $1=ok|fail|warn|info $2=text prints one status line

say() {
  case "$1" in
    ok) printf "  ${CGreen}PASS${CClear}  %s\n" "$2" ;;
    fail) printf "  ${CRed}FAIL${CClear}  %s\n" "$2"; [ -n "$work" ] && : > "$work/errshown" 2>/dev/null ;;
    warn) printf "  ${CYellow}WARN${CClear}  %s\n" "$2" ;;
    note) printf "  ${CYellow}NOTE${CClear}  %s\n" "$2" ;;
    *) printf "        %s\n" "$2" ;;
  esac
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# cls starts a new screen; an error shown since the last screen first stays up for 3 seconds (interactive only)

cls() {
  if [ "$interactive" != "1" ]; then rm -f "$work/errshown" 2>/dev/null; return 0; fi
  if [ -f "$work/errshown" ]; then sleep 3; rm -f "$work/errshown"; fi
  clear 2>/dev/null || printf '\033[H\033[2J'
}

# ----------------------------------------------------------------------------------------------------------------------------
# pausekey keeps an action's results on screen until Enter, so the next screen doesn't wipe them (interactive only)

pausekey() {
  [ "$interactive" = "1" ] || return 0
  rm -f "$work/errshown" 2>/dev/null
  echo ""
  printf "  Press Enter to continue..."
  read -r _ || true
}

# ----------------------------------------------------------------------------------------------------------------------------
# blank prints an empty line before a prompt (to stderr when $1=err, for prompts inside $(...))

blank() {
  if [ "$1" = "err" ]; then echo "" >&2; else echo ""; fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# hl $1=text prints one line of explanation, indented (to stderr when $2=err, for prompts inside $(...))

hl() {
  if [ "$2" = "err" ]; then printf "  %s\n" "$1" >&2; else printf "  %s\n" "$1"; fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# heading $1=text prints a white heading line after a blank line

heading() {
  printf "\n  ${CWhite}%s${CClear}\n" "$1"
}

# ----------------------------------------------------------------------------------------------------------------------------
# askyn $1=question asks y/n; 0 for yes

askyn() {
  local a
  while true; do
    printf "%s [y/n]: " "$1"
    read -r a || return 1
    case "$a" in [Yy]|[Yy][Ee][Ss]) return 0 ;; [Nn]|[Nn][Oo]) return 1 ;; esac
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# normpath $1 prints a typed path in this shell's form: ~ expanded, C:\... converted by cygpath, else wslpath, else to C:/... when C:/ is a folder

normpath() {
  local p="$1" q
  case "$p" in "~") p="$HOME" ;; "~/"*) p="$HOME/${p#??}" ;; esac
  case "$p" in
    [A-Za-z]:*)
      if q="$(cygpath -u "$p" 2>/dev/null)" && [ -n "$q" ]; then p="$q"
      elif q="$(wslpath -u "$p" 2>/dev/null)" && [ -n "$q" ]; then p="$q"
      else
        q="$(printf '%s' "$p" | tr '\\' '/')"
        [ -d "${q%%/*}/" ] && p="$q"
      fi ;;
  esac
  printf '%s' "$p"
}

# ----------------------------------------------------------------------------------------------------------------------------
# winpathfail $1=typed C:\ path normpath couldn't convert says why, and how to type it in this shell

winpathfail() {
  say fail "This shell has no cygpath or wslpath to convert $1, and ${1%%:*}:/ isn't a folder it can see."
  say "" "Type the path in this shell's own form instead: /c/Users/... in Git Bash or MSYS2, /cygdrive/c/... in Cygwin, /mnt/c/... in WSL."
}

# ----------------------------------------------------------------------------------------------------------------------------
# cmdpath $1=command prints where it is: which, else the shell's command -v (MSYS2 and Cygwin install no which by default)

cmdpath() {
  which "$1" 2>/dev/null || command -v "$1" 2>/dev/null
}

# ----------------------------------------------------------------------------------------------------------------------------
# safetext $1 refuses characters that would break a quoted settings line (" $ ` \ = 1) and invisible control characters (2)

safetext() {
  case "$1" in
    *[[:cntrl:]]*) return 2 ;;
    *'"'*|*'$'*|*'`'*|*'\'*) return 1 ;;
  esac
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# safewhy $1=safetext code $2=what prints why a typed name was refused

safewhy() {
  if [ "$1" -eq 2 ]; then
    say fail "That $2 holds an invisible control character (often a Ctrl+V typed into the terminal); type it again." >&2
  else
    say fail "A $2 can't hold \" \$ \` or \\." >&2
  fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# keydirsafe $1=folder refuses a key folder inside a git work tree, so keys can never be committed

keydirsafe() {
  local d="$1" up
  while [ -n "$d" ] && [ "$d" != "/" ] && [ "$d" != "." ]; do
    if [ -e "$d/.git" ]; then
      printf "  ${CRed}The key folder %s is inside a git work tree (%s). Pick a folder outside it.${CClear}\n" "$1" "$d"
      return 1
    fi
    up="$(dirname "$d")"
    [ "$up" = "$d" ] && break
    d="$up"
  done
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# pubfingerprint $1=public key file prints the SHA-256 of its DER form, the fingerprint checking tools show

pubfingerprint() {
  ossl pkey -pubin -in "$1" -outform DER 2>/dev/null | ossl dgst -sha256 2>/dev/null | tr -d '\r' | sed 's/.*= *//'
}

# ----------------------------------------------------------------------------------------------------------------------------
# readsecret $1=variable $2=prompt reads a passphrase without echo; fails at the end of input (nobody there to type)

readsecret() {
  local v rc
  printf "%s" "$2"
  stty -echo 2>/dev/null
  IFS= read -r v
  rc=$?
  stty echo 2>/dev/null
  echo ""
  eval "$1=\$v"
  [ "$rc" -eq 0 ] || [ -n "$v" ]
}

# ----------------------------------------------------------------------------------------------------------------------------
# passreload reads the passphrase setting and the stored passphrases from sigmon.cfg again, in case another open SIGMON changed them

passreload() {
  local l
  storepass=0; storedpass=""
  [ -f "$cfgfile" ] || return 0
  while IFS= read -r l; do
    case "$l" in
      'storepass="1"') storepass=1 ;;
      'storedpass="'*'"') l="${l#*=?}"; storedpass="${l%?}" ;;
    esac
  done < "$cfgfile"
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# passfind $1=public key fingerprint sets pb to the base64 text stored for that key; fails when there is none

passfind() {
  pb=""
  [ -n "$1" ] || return 1
  case " $storedpass" in *" $1:"*) ;; *) return 1 ;; esac
  pb=" $storedpass"; pb="${pb#*" $1:"}"; pb="${pb%% *}"
  [ -n "$pb" ]
}

# ----------------------------------------------------------------------------------------------------------------------------
# passdrop $1=public key fingerprint takes that key's passphrase out of the list in memory (savecfg pass writes it)

passdrop() {
  local e out=""
  for e in $storedpass; do case "$e" in "$1:"*) ;; *) out="${out:+$out }$e" ;; esac; done
  storedpass="$out"
}

# ----------------------------------------------------------------------------------------------------------------------------
# passkeep $1=public key fingerprint $2=passphrase $3=key type, or its name, stores a passphrase that opened its key, when storing is on, and reads it back

passkeep() {
  local b
  passreload
  [ "$storepass" = "1" ] && [ -n "$1" ] && [ -n "$2" ] || return 0
  mnames "$3"
  b="$(printf '%s' "$2" | ossl base64 -A 2>/dev/null | tr -d '\r\n')"
  case "$b" in *[!A-Za-z0-9+/=]*) b="" ;; esac
  if [ -n "$b" ] && [ "$(printf '%s\n' "$b" | ossl base64 -d -A 2>/dev/null)" = "$2" ]; then
    passdrop "$1"
    storedpass="$storedpass $1:$b"; storedpass="${storedpass# }"
    savecfg pass
    passreload
    if passfind "$1" && [ "$pb" = "$b" ]; then
      say warn "Your $ms passphrase is now stored in sigmon.cfg as base64 text: not secure."
      return 0
    fi
  fi
  say warn "Your $ms passphrase could not be stored in sigmon.cfg; SIGMON asks for it again next time."
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# passforget $1=public key fingerprint erases the passphrase stored for a key that no longer signs

passforget() {
  passreload
  passfind "$1" || return 0
  passdrop "$1"
  savecfg pass
  passreload
  if passfind "$1"; then say warn "Its stored passphrase could not be erased from $cfgfile; take it out by hand."
  else say info "Its stored passphrase was erased from $cfgfile. You need it if you ever bring that key back."; fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# passnames sets pn to the names of the keys that have a stored passphrase, and pc to how many are stored

passnames() {
  local m e n=0
  pn=""; pc=0
  for e in $storedpass; do pc=$((pc + 1)); done
  [ "$pc" -gt 0 ] || return 0
  for m in $methodlist; do
    mkeypaths "$m"; mnames "$m"
    if [ -f "$mp" ]; then mkeyinfo "$m"; passfind "$mfp" && { n=$((n + 1)); pn="${pn:+$pn, }$ms"; }; fi
    if [ -f "$mnp" ]; then passfind "$(pubfingerprint "$mnp")" && { n=$((n + 1)); pn="${pn:+$pn, }$ms (new key)"; }; fi
  done
  [ "$n" -lt "$pc" ] && pn="${pn:+$pn, }$((pc - n)) for keys outside this key set"
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# unattended $@=key types succeeds for -sign and -signfile when each of those keys (and the project's old ones) has a stored passphrase: such a run asks nothing

unattended() {
  local m
  [ "$cliuse" = "1" ] || return 1
  passreload
  [ "$storepass" = "1" ] || return 1
  for m in "$@"; do
    [ -n "$m" ] || continue
    mkeyinfo "$m"; passfind "$mfp" || return 1
  done
  for m in $p_oldsigs; do oldrec "$m"; passfind "$or_fp" || return 1; done
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# signpassreset forgets the passphrases typed (or read from sigmon.cfg) in this run, so the next signing gets each key's own again

signpassreset() {
  local m
  for m in $methodlist; do unset "signpass_$m"; done
  for m in $oldpassvars; do unset "$m"; done
  oldpassvars=""
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# unlockkey $1=method gets that private key's passphrase once per run, the stored one or else typed, and checks it opens the key

unlockkey() {
  local have
  eval "have=\${signpass_$1:-}"
  [ -n "$have" ] && return 0
  mkeyinfo "$1"; mnames "$1"
  unlockfile "signpass_$1" "$mk" "$mfp" "$ms"
}

# ----------------------------------------------------------------------------------------------------------------------------
# unlockfile $1=variable $2=private key file $3=its public key's fingerprint $4=its name gets its passphrase, the stored one or else typed, into the variable

unlockfile() {
  local tries=0 p
  passreload
  if [ "$storepass" = "1" ] && passfind "$3"; then
    p="$(printf '%s\n' "$pb" | ossl base64 -d -A 2>/dev/null)"
    if [ -n "$p" ] && printf '%s\n' "$p" | ossl pkey -in "$2" -passin stdin -noout >/dev/null 2>&1; then
      eval "$1=\$p"
      say ok "$4 key: opened with the passphrase stored in sigmon.cfg (not secure; Tools, Settings, 5 turns storing off)"
      return 0
    fi
    say warn "The passphrase stored for your $4 key does not open it. Type the right one; it replaces the stored one."
  fi
  if [ "$storepass" = "1" ]; then
    hl "Your $4 private key is encrypted. Type its passphrase to sign. Storing passphrases is on (Tools, Settings, 5), so once it"
    hl "opens the key it is saved in $cfgfile as base64 text, which is not secure."
  else
    hl "Your $4 private key is encrypted. Type its passphrase to sign (it is never shown or stored)."
  fi
  blank
  while [ "$tries" -lt 3 ]; do
    readsecret p "  Passphrase for $2: " || { say fail "No passphrase was typed, and none that opens your $4 key is stored (Tools, Settings, 5)."; return 1; }
    if printf '%s\n' "$p" | ossl pkey -in "$2" -passin stdin -noout >/dev/null 2>&1; then
      eval "$1=\$p"
      passkeep "$3" "$p" "$4"
      return 0
    fi
    say fail "That passphrase does not open the key."
    tries=$((tries + 1))
  done
  return 1
}

# ----------------------------------------------------------------------------------------------------------------------------
# filetype $1=name prints hash (.sh, # block), html (.asp/.htm/.html, block inside <!-- -->) or none (any other file)

filetype() {
  ftype "$1"
  echo "$ft"
}

# ----------------------------------------------------------------------------------------------------------------------------
# ftype $1=name sets ft the way filetype prints it, without starting a subshell (the release flow calls it often)

ftype() {
  case "$1" in
    *.[Ss][Hh]) ft=hash ;;
    *.[Aa][Ss][Pp]|*.[Hh][Tt][Mm]|*.[Hh][Tt][Mm][Ll]) ft=html ;;
    *) ft=none ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# verawk: awk functions that read a script's version line; verof(line) gives the rank of its name (1 is best, 0 is none) and sets verval

verawk='
  function veradd(n, r) { if (n in verrank) return; verrank[n] = r; verre = verre (verre == "" ? "" : "|") n }
  function verinit(names,   i, n, a) {
    n = split(names, a, " "); for (i = 1; i <= n; i++) veradd(a[i], i)
    veradd("version", n + 1); veradd("Version", n + 1); veradd("toolversion", n + 2)
    verpre = "^(readonly|export|declare|typeset)[ \t]+(-[A-Za-z]+[ \t]+)*"
    verre = "^((readonly|export|declare|typeset)[ \t]+(-[A-Za-z]+[ \t]+)*)?(" verre ")="
  }
  function verof(l,   e, v) {
    if (l !~ verre) return 0
    sub(verpre, "", l); sub(/\r$/, "", l)
    e = index(l, "="); v = substr(l, e + 1)
    sub("^[\"" q "]", "", v); sub("[\"" q " \t;#].*", "", v)
    if (v == "" || v ~ /[$`]/) return 0
    if (v ~ /^[vV][0-9]/) v = substr(v, 2)
    gsub(/[|]/, "/", v)
    verval = v
    return verrank[substr(l, 1, e - 1)]
  }
'

# ----------------------------------------------------------------------------------------------------------------------------
# fileversion $1=file prints its version: from your version names, else version=/Version=, else toolversion= in a script; a vN.N in a comment on a page's first lines

fileversion() {
  if { ftype "$1"; [ "$ft" = "html" ]; }; then
    head -n 5 "$1" | sed -n 's/^<!--.*[[:space:]]v\([0-9][0-9.]*\)[^0-9.].*-->.*$/\1/p' | head -n 1
  else
    awk -v q="'" -v names="$vernames" "$verawk"'
      BEGIN { verinit(names) }
      (r = verof($0)) && (!best || r < best) { best = r; v = verval; if (r == 1) exit }
      END { if (best) print v }' "$1" 2>/dev/null
  fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# vernote $1=file $2=label says so when a script has no version SIGMON can read; it never stops or asks anything

vernote() {
  { ftype "$1"; [ "$ft" = "hash" ]; } || return 0
  [ -z "$(fileversion "$1")" ] || return 0
  say note "$2: no version found, so its signature will carry only the date. If it has one, add the name of the"
  say info "variable that holds it in Tools, Settings (6)."
}

# ----------------------------------------------------------------------------------------------------------------------------
# vercmp $1 $2 compares dotted versions: prints -1, 0 or 1

vercmp() {
  awk -v a="$1" -v b="$2" 'BEGIN { na = split(a, x, "."); nb = split(b, y, "."); n = (na > nb) ? na : nb
    for (i = 1; i <= n; i++) { if ((x[i] + 0) < (y[i] + 0)) { print -1; exit } if ((x[i] + 0) > (y[i] + 0)) { print 1; exit } } print 0 }'
}

# ----------------------------------------------------------------------------------------------------------------------------
# syntaxcmd $1=file prints the syntax check for a .sh script (bash -n for a bash shebang, else dash -n or sh -n), nothing for a page

syntaxcmd() {
  local l
  { ftype "$1"; [ "$ft" = "hash" ]; } || return 0
  l="$(head -n 1 "$1" 2>/dev/null)"
  case "$l" in
    '#!'*bash*) echo "bash -n"; return 0 ;;
  esac
  if cmdpath dash >/dev/null; then echo "dash -n"; else echo "sh -n"; fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# signedline $1=file prints the date and version on its Signed line

signedline() {
  sed -n 's/^#Signed: \(.*\)$/\1/p; s/^<!-- Signed: \(.*\) -->$/\1/p' "$1" 2>/dev/null | tail -n 1
}

# ----------------------------------------------------------------------------------------------------------------------------
# embeddedkeys $1=file prints the public keys in its signed part (as tools that check a script read them), one PEM after another

embeddedkeys() {
  local n
  n="$(grep -n "^$sigbegin\$" "$1" 2>/dev/null | head -n 1 | cut -d: -f1)"
  if [ -n "$n" ]; then head -n "$((n - 1))" "$1"; else cat "$1"; fi |
    awk '/^-----BEGIN PUBLIC KEY-----$/ { p = 1 } p { print } /^-----END PUBLIC KEY-----$/ { p = 0 }'
}

# ----------------------------------------------------------------------------------------------------------------------------
# splitkeys $1=folder splits PEM blocks from stdin into k1, k2, ... there and prints how many

splitkeys() {
  awk -v d="$1" '/^-----BEGIN PUBLIC KEY-----$/ { c++ } c { print > (d "/k" c) } END { print c + 0 }'
}

# ----------------------------------------------------------------------------------------------------------------------------
# haskey $1=file $2=public key file succeeds when the file's embedded keys hold that key

haskey() {
  local want got
  [ -f "$2" ] || return 1
  want="$(tr -d '\r' < "$2")"
  got="$(embeddedkeys "$1")"
  [ -n "$want" ] || return 1
  case "$got" in *"$want"*) return 0 ;; esac
  return 1
}

# ----------------------------------------------------------------------------------------------------------------------------
# sigparts $1=file [$2=hash|html, else from the name] finds its signature parts: sp_std (main block's first line, 0 for none), sp_pq (post-quantum section's first line, 0 for none), sp_pqb/sp_pqe (its marker lines), sp_tag; 0 ok, 1 malformed (sp_bad: the marker line), 3 no signature

sigparts() {
  local r h=0 t="$2"
  [ -n "$t" ] || { ftype "$1"; t="$ft"; }
  [ "$t" = "html" ] && h=1
  r="$(awk -v html="$h" -v sb="$sigbegin" -v se="$sigend" '
    { l[NR] = $0; sub(/\r$/, "", l[NR]); if (!n && l[NR] == sb) n = NR }
    END {
      std = 0
      if (n) {
        std = n
        if (html) { if (n < 2 || l[n - 1] != "<!--" || l[NR] != "-->") { print 1, n; exit } std = n - 1; last = NR - 1 } else last = NR
        if (last <= n || l[last] != se) { print 1, n; exit }
        for (i = n; i <= last; i++) if (l[i] !~ /^#/) { print 1, n; exit }
        e = std - 1
      } else e = NR
      pq = 0; pqb = 0; tag = "-"
      if (html) { if (e >= 1 && l[e] == "-->") e--; else e = 0 }
      if (e >= 1 && l[e] ~ /^#-----END [A-Za-z0-9-]+ SIGNATURE-----$/) {
        tag = l[e]; sub(/^#-----END /, "", tag); sub(/ SIGNATURE-----$/, "", tag)
        for (i = e - 1; i >= 1; i--) { if (l[i] == "#-----BEGIN " tag " SIGNATURE-----") break; if (l[i] !~ /^#/) { print 1, e; exit } }
        if (i < 1) { print 1, e; exit }
        pqb = i; pq = i
        if (html) { if (i < 2 || l[i - 1] != "<!--") { print 1, i; exit } pq = i - 1 }
      } else e = 0
      if (!n && !pq) { print 3; exit }
      print 0, std, pq, pqb, e, tag
    }' "$1" 2>/dev/null)"
  set -- $r
  sp_bad=""
  if [ "${1:-1}" != "0" ]; then sp_bad="$2"; set -- "${1:-1}"; fi
  sp_std="${2:-0}"; sp_pq="${3:-0}"; sp_pqb="${4:-0}"; sp_pqe="${5:-0}"; sp_tag="${6:--}"
  [ "$sp_tag" = "-" ] && sp_tag=""
  return "${1:-1}"
}

# ----------------------------------------------------------------------------------------------------------------------------
# stripsig $1=file $2=output writes the content without its signature (the main block, any post-quantum section), Signed and Signature lines; 1 when the signature is malformed

stripsig() {
  local end
  sigparts "$1"
  case "$?" in
    3) cp "$1" "$2"; return 0 ;;
    0) end=$((sp_std - 1)); [ "$sp_pq" -gt 0 ] && end=$((sp_pq - 1)) ;;
    *) return 1 ;;
  esac
  head -n "$end" "$1" | awk '{ l[NR] = $0 } END { n = NR; if (l[n] ~ /^(#Signed: |<!-- Signed: )/) { n--; if (l[n] ~ /^(#Signature: |<!-- Signature: )sigmon\//) n-- } for (i = 1; i <= n; i++) print l[i] }' > "$2"
}

# ----------------------------------------------------------------------------------------------------------------------------
# droppedline $1=source $2=lines kept prints the first line number past those that isn't part of an old signature (nothing when none)

droppedline() {
  awk -v k="$2" 'NR > k { sub(/\r$/, ""); if ($0 !~ /^#/ && $0 != "<!--" && $0 != "-->" && $0 !~ /^<!-- (Signed|Signature): .* -->$/) { print NR; exit } }' "$1"
}

# ----------------------------------------------------------------------------------------------------------------------------
# malg $1=ECDSA/RSA key type prints its algorithm name for the Signature line

malg() {
  case "$1" in
    ecdsa) echo "ecdsa-p256-sha256" ;;
    ecdsa384) echo "ecdsa-p384-sha384" ;;
    ecdsa521) echo "ecdsa-p521-sha512" ;;
    rsapss) echo "rsa-pss-sha256-salt32" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# sighdr $1=file prints the words of its signed Signature line (format, project, file, version, algorithms, key fingerprints)

sighdr() {
  sed -n 's/^#Signature: \(sigmon\/[0-9][0-9]* .*\)$/\1/p; s/^<!-- Signature: \(sigmon\/[0-9][0-9]* .*\) -->$/\1/p' "$1" 2>/dev/null | tail -n 1
}

# ----------------------------------------------------------------------------------------------------------------------------
# splitsigned $1=file $2=hash|html $3=folder writes body and sig there (for a main block), and pqbody and pqsig for a post-quantum section: 0 ok, 1 malformed, 3 none

splitsigned() {
  local f="$1" t="$2" d="$3" rc
  rm -f "$d/body" "$d/sig" "$d/pqbody" "$d/pqsig"
  sigparts "$f" "$t"
  rc=$?
  [ "$rc" -eq 0 ] || return "$rc"
  if [ "$sp_std" -eq 0 ]; then
    head -n "$((sp_pq - 1))" "$f" > "$d/pqbody"
    sed -n "$((sp_pqb + 1)),$((sp_pqe - 1))p" "$f" | sed 's/^#//' | ossl base64 -d > "$d/pqsig" 2>/dev/null
    [ -s "$d/pqsig" ] || return 1
    return 0
  fi
  head -n "$((sp_std - 1))" "$f" > "$d/body"
  tail -n "+$sp_std" "$f" > "$d/block"
  cat "$d/body" "$d/block" | cmp -s - "$f" || return 1
  if [ "$t" = "html" ]; then
    [ "$(tail -n 1 "$d/block")" = "-->" ] || return 1
    sed '1d;$d' "$d/block" > "$d/inner"
  else
    cp "$d/block" "$d/inner"
  fi
  grep -qv '^#' "$d/inner" && return 1
  [ "$(tail -n 1 "$d/inner")" = "$sigend" ] || return 1
  sed '1d;$d;s/^#//' "$d/inner" | ossl base64 -d > "$d/sig" 2>/dev/null
  [ -s "$d/sig" ] || return 1
  if [ "$sp_pq" -gt 0 ]; then
    head -n "$((sp_pq - 1))" "$f" > "$d/pqbody"
    sed -n "$((sp_pqb + 1)),$((sp_pqe - 1))p" "$f" | sed 's/^#//' | ossl base64 -d > "$d/pqsig" 2>/dev/null
    [ -s "$d/pqsig" ] || return 1
  fi
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# verifyfile $1=file $2=hash|html $3=PEM key file: 0 ok, 1 bad, 3 no block; sets vcl/vpq (0 good, 1 bad, 2 not checked), vfp/vmethod, vpqfp/vpqmethod, vpqsec (1: the file has a post-quantum section)

verifyfile() {
  local f="$1" t="$2" keys="$3" d rc i cnt m
  vfp=""; vmethod=""; vpqfp=""; vpqmethod=""; vcl=2; vpq=2; vpqsec=0
  mkwork
  d="$work/v.$$"
  rm -rf "$d"; mkdir -p "$d"
  splitsigned "$f" "$t" "$d"
  rc=$?
  if [ "$rc" -ne 0 ]; then rm -rf "$d"; return "$rc"; fi
  [ -s "$d/pqsig" ] && vpqsec=1
  cnt="$(tr -d '\r' < "$keys" | splitkeys "$d")"
  i=1
  while [ "$i" -le "$cnt" ]; do
    m="$(mofkey "$d/k$i")"
    if [ -z "$m" ]; then :
    elif mispq "$m"; then
      if [ "$vpqsec" = "1" ] && [ "$vpq" != "0" ]; then
        vpq=1
        if [ "$(mpqtag "$m")" = "$sp_tag" ] && ossl pkeyutl -verify -pubin -inkey "$d/k$i" -rawin -in "$d/pqbody" -sigfile "$d/pqsig" >/dev/null 2>&1; then
          vpq=0; vpqfp="$(pubfingerprint "$d/k$i")"; vpqmethod="$m"
        fi
      fi
    elif [ -s "$d/sig" ] && [ "$vcl" != "0" ]; then
      vcl=1
      if ossl dgst -"$(mdigest "$m")" -verify "$d/k$i" $(mverifyargs "$m") -signature "$d/sig" "$d/body" >/dev/null 2>&1; then
        vcl=0; vfp="$(pubfingerprint "$d/k$i")"; vmethod="$m"
      fi
    fi
    i=$((i + 1))
  done
  rm -rf "$d"
  if [ "$vcl" = "1" ] || [ "$vpq" = "1" ]; then return 1; fi
  if [ "$vcl" = "2" ] && [ "$vpq" = "2" ]; then return 1; fi
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# tampercopy $1=file $2=output $3=hash|html changes one character in the middle of the signed content, to prove a tampered copy fails

tampercopy() {
  local f="$1" out="$2" n mid
  sigparts "$f" "$3"
  n="$sp_std"; [ "$sp_pq" -gt 0 ] && n="$sp_pq"
  mid=$((n / 2))
  [ "$mid" -lt 1 ] && mid=1
  awk -v m="$mid" 'NR >= m && !done && length($0) > 0 { c = substr($0, 1, 1); $0 = ((c == "X") ? "Y" : "X") substr($0, 2); done = 1 } { print }' "$f" > "$out"
}

# ----------------------------------------------------------------------------------------------------------------------------
# methodkeys $1=method $2=output appends that method's current and next public keys (those that exist) to a PEM file

methodkeys() {
  mkeypaths "$1"
  [ -f "$mp" ] && tr -d '\r' < "$mp" >> "$2"
  [ -f "$mnp" ] && tr -d '\r' < "$mnp" >> "$2"
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# everykey $1=output writes every public key on this PC (each method, current and next) into one PEM file

everykey() {
  local m
  : > "$1"
  for m in $methodlist; do methodkeys "$m" "$1"; done
}

# ----------------------------------------------------------------------------------------------------------------------------
# keypairsin $1=folder prints the key names there: <name>.key or <name>-rsa.key with its .pub (not -next), one per name

keypairsin() {
  local k b m s out=""
  for k in "$1"/*.key; do
    [ -f "$k" ] && [ -f "${k%.key}.pub" ] || continue
    b="$(basename "${k%.key}")"
    case "$b" in *-next) continue ;; esac
    for m in $methodlist; do
      msuffixv "$m"; s="$msx"
      [ -n "$s" ] && case "$b" in *"$s") b="${b%"$s"}" ;; esac
    done
    case " $out " in *" $b "*) ;; *) out="${out:+$out }$b" ;; esac
  done
  [ -n "$out" ] && printf '%s\n' $out
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# genkeypair $1=method $2=key file $3=public key file generates a key pair, asking for a new passphrase twice

genkeypair() {
  local m="$1" k="$2" p="$3" p1 p2
  passreload
  if [ "$storepass" = "1" ]; then
    hl "The private key is stored encrypted with a passphrase you choose now. Storing passphrases is on (Tools, Settings, 5), so SIGMON"
    hl "also saves it in $cfgfile as base64 text, which is not secure. Keep it somewhere safe as well."
  else
    hl "The private key is stored encrypted with a passphrase you choose now. You type it each time you sign."
  fi
  hl "It can't be recovered: without it, or without the key file, you can never sign with this key again."
  blank
  while true; do
    readsecret p1 "  New passphrase (12+ characters recommended): " || { say fail "No passphrase was typed. No key was made."; return 1; }
    if [ "${#p1}" -lt 8 ]; then say fail "Use at least 8 characters."; continue; fi
    readsecret p2 "  Type it again: " || { say fail "No passphrase was typed. No key was made."; return 1; }
    [ "$p1" = "$p2" ] && break
    say fail "The two entries differ."
  done
  mkdir -p "$keydir" && chmod 700 "$keydir" 2>/dev/null
  [ "$m" = "rsapss" ] && hl "Making a 4096-bit RSA key takes a few seconds..."
  if ! printf '%s\n' "$p1" | ossl genpkey $(mgenargs "$m") -aes-256-cbc -pass stdin -out "$k.tmp" >/dev/null 2>&1; then
    rm -f "$k.tmp"; say fail "openssl could not create the key."; return 1
  fi
  tr -d '\r' < "$k.tmp" > "$k" && rm -f "$k.tmp"
  chmod 600 "$k" 2>/dev/null
  if ! printf '%s\n' "$p1" | ossl pkey -in "$k" -passin stdin -pubout 2>/dev/null | tr -d '\r' > "$p" || [ ! -s "$p" ]; then
    say fail "openssl could not write the public key."; return 1
  fi
  rewrapkey "$k" "$p1" "$p" || say warn "The private key could not be re-protected with $(commas "$keyiter") iterations; it keeps openssl's default (2,048)."
  passkeep "$(pubfingerprint "$p")" "$p1" "$m"
  keycachereset
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# commas $1=number prints it with thousands separators

commas() {
  echo "$1" | awk '{ s = $0; o = ""; while (length(s) > 3) { o = "," substr(s, length(s) - 2) o; s = substr(s, 1, length(s) - 3) } print s o }'
}

# ----------------------------------------------------------------------------------------------------------------------------
# keykdf $1=private key file sets kdf (pbkdf2, scrypt, other, or none for an unencrypted key) and kdfiter (PBKDF2 iterations)

keykdf() {
  local r
  kdf="none"; kdfiter=""
  head -n 1 "$1" 2>/dev/null | grep -q 'ENCRYPTED' || return 0
  r="$(ossl asn1parse -in "$1" 2>/dev/null | tr -d '\r' | awk '
    /OBJECT +:id-scrypt/ { print "scrypt"; exit }
    /OBJECT +:PBKDF2/ { p = 1; next }
    p && /INTEGER +:/ { h = toupper($NF); sub(/^:/, "", h); v = 0
      for (i = 1; i <= length(h); i++) v = v * 16 + index("0123456789ABCDEF", substr(h, i, 1)) - 1
      print "pbkdf2", v; exit }')"
  set -- $r
  kdf="${1:-other}"; kdfiter="$2"
}

# ----------------------------------------------------------------------------------------------------------------------------
# rewrapkey $1=private key file $2=passphrase $3=public key file [$4=the one it has now, if another] re-encrypts it with $keyiter PBKDF2 iterations, replacing it only once the new file opens and holds the same key

rewrapkey() {
  local k="$1" pw="$2" pub="$3" was="${4-$2}"
  rm -f "$k.rw" "$k.rw2" "$k.rwpub"
  if ! printf '%s\n%s\n' "$was" "$pw" | ossl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter "$keyiter" -in "$k" -passin stdin -passout stdin -out "$k.rw" >/dev/null 2>&1; then
    rm -f "$k.rw"; return 1
  fi
  tr -d '\r' < "$k.rw" > "$k.rw2"; rm -f "$k.rw"
  chmod 600 "$k.rw2" 2>/dev/null
  printf '%s\n' "$pw" | ossl pkey -in "$k.rw2" -passin stdin -pubout 2>/dev/null | tr -d '\r' > "$k.rwpub"
  keykdf "$k.rw2"
  if [ "$kdf" != "pbkdf2" ] || [ "$kdfiter" != "$keyiter" ] || [ ! -s "$k.rwpub" ] || [ "$(pubfingerprint "$k.rwpub")" != "$(pubfingerprint "$pub")" ]; then
    rm -f "$k.rw2" "$k.rwpub"; return 1
  fi
  rm -f "$k.rwpub"
  mv -f "$k.rw2" "$k"
}

# ----------------------------------------------------------------------------------------------------------------------------
# offerrewrap $@=key types just used offers, at a terminal and once per key per run, to re-protect an unlocked private key that uses fewer than $keyiter iterations

offerrewrap() {
  local m pw asked
  for m in "$@"; do
    [ -n "$m" ] || continue
    eval "pw=\${signpass_$m:-}; asked=\${rewrapasked_$m:-}"
    [ -n "$pw" ] && [ -z "$asked" ] || continue
    eval "rewrapasked_$m=1"
    mkeypaths "$m"; keykdf "$mk"
    [ "$kdf" = "pbkdf2" ] && [ "${kdfiter:-0}" -gt 0 ] && [ "$kdfiter" -lt "$keyiter" ] || continue
    if [ "$interactive" != "1" ] || unattended "$m"; then
      say info "Your $(mshort "$m") key file is protected with $(commas "$kdfiter") PBKDF2 iterations; signing from the menu offers to raise that to $(commas "$keyiter")."
      continue
    fi
    hl "Your $(mshort "$m") private key file is protected with $(commas "$kdfiter") PBKDF2 iterations, openssl's default. With $(commas "$keyiter"),"
    hl "someone who copies the file needs about $((keyiter / kdfiter)) times longer per passphrase guess. The passphrase and the key stay"
    hl "the same, so no project changes. Backups made before stay at $(commas "$kdfiter"): make a new backup (Keys, b) and destroy the old ones."
    if askyn "  Re-protect $mk now?"; then
      if rewrapkey "$mk" "$pw" "$mp"; then say ok "$mk: now protected with $(commas "$keyiter") iterations (same passphrase, same key)"
      else say fail "$mk could not be re-protected; it was left as it was."; fi
    else
      say info "Left as it was. SIGMON asks again the next time you sign with it."
    fi
    echo ""
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# askmethod $1=default $2=intro line $3=choices (default: the key types) prints the one picked by number (Enter = default)

askmethod() {
  local i m sel def=1 list="${3:-$methodlist}" have
  {
    [ -n "$2" ] && hl "$2"
    i=0
    for m in $list; do
      i=$((i + 1))
      [ "$m" = "$1" ] && def="$i"
      have=""
      if schhaskeys "$m"; then case "$m" in *+*) have=" (keys made)" ;; *) have=" (key made)" ;; esac; fi
      printf "    ${CGreen}(%d)${CClear} %-24s %s%s\n" "$i" "$(mshort "$m")" "$(mabout "$m")" "$have"
    done
    echo ""
    printf "  Signing method (1-%d) [%d]: " "$i" "$def"
  } >&2
  read -r sel
  [ -z "$sel" ] && sel="$def"
  case "$sel" in ''|*[!0-9]*) say fail "Pick a number." >&2; return 1 ;; esac
  m="$(echo $list | tr ' ' '\n' | sed -n "${sel}p")"
  [ -n "$m" ] || { say fail "No method number $sel." >&2; return 1; }
  echo "$m"
}

# ----------------------------------------------------------------------------------------------------------------------------
# mfamily $1=key type prints its family: ecdsa, rsa, mldsa or slhdsa

mfamily() {
  case "$1" in
    ecdsa*) echo ecdsa ;;
    rsapss) echo rsa ;;
    mldsa*) echo mldsa ;;
    slh*) echo slhdsa ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# levelrow $1=number $2=key type prints one row of the level table (security, sizes, lines added, whether you have the key)

levelrow() {
  local b l have=""
  msecbits "$2" > /dev/null; b="$msb"
  [ -n "$mcat" ] && b="$b bits (Cat $mcat)" || b="$b bits"
  l="$(msiglines "$2")"
  mhaskey "$2" && have="  (you have this key)"
  mnames "$2"
  printf "    ${CGreen}(%d)${CClear} %-20s %-18s %8s B %9s B %7s%s\n" "$1" "$ms" "$b" "$(mpubbytes "$2")" "$(msigbytes "$2")" "$l" "$have"
}

# ----------------------------------------------------------------------------------------------------------------------------
# picknum $1=prompt $2=count $3=default reads a number from 1 to count (Enter = default) into pn; 1 when it isn't one

picknum() {
  printf "  %s (1-%d) [%d]: " "$1" "$2" "$3" >&2
  read -r pn
  [ -z "$pn" ] && pn="$3"
  case "$pn" in ''|*[!0-9]*) say fail "Pick a number." >&2; return 1 ;; esac
  [ "$pn" -ge 1 ] && [ "$pn" -le "$2" ] || { say fail "No choice number $pn." >&2; return 1; }
}

# ----------------------------------------------------------------------------------------------------------------------------
# askkeytype $1=default key type $2=intro line $3=any|classic|pq (a trailing 0 offers None) prints the key type picked (- for None): family, then level

askkeytype() {
  local mode="${3:-any}" none=0 fams="" f i def=1 list m n lv hs
  case "$mode" in *0) none=1; mode="${mode%0}" ;; esac
  case "$mode" in classic) fams="ecdsa rsa" ;; pq) fams="mldsa slhdsa" ;; *) fams="ecdsa rsa mldsa slhdsa" ;; esac
  {
    [ -n "$2" ] && { hl "$2"; echo ""; }
    i=0
    for f in $fams; do
      i=$((i + 1))
      [ "$f" = "$(mfamily "$1")" ] && def="$i"
      case "$f" in
        ecdsa) printf "    ${CGreen}(%d)${CClear} %-9s %s\n" "$i" "ECDSA" "P-256, P-384 or P-521; small signatures, checked by every openssl" ;;
        rsa) printf "    ${CGreen}(%d)${CClear} %-9s %s\n" "$i" "RSA-PSS" "4096 bits; checked by every openssl" ;;
        mldsa) printf "    ${CGreen}(%d)${CClear} %-9s %s\n" "$i" "ML-DSA" "post-quantum (FIPS 204, lattice-based); OpenSSL 3.5 or later" ;;
        slhdsa) printf "    ${CGreen}(%d)${CClear} %-9s %s\n" "$i" "SLH-DSA" "post-quantum (FIPS 205, hash-based, SPHINCS+); large signatures; OpenSSL 3.5 or later" ;;
      esac
    done
    [ "$none" -eq 1 ] && printf "    ${CGreen}(%d)${CClear} %-9s %s\n" "$((i + 1))" "None" "$( [ "$mode" = pq ] && echo "no post-quantum signature" || echo "no ECDSA/RSA signature: post-quantum alone (OpenSSL 3.5+ only)")"
    echo ""
  } >&2
  n="$i"; [ "$none" -eq 1 ] && n=$((i + 1))
  [ "$1" = "-" ] && [ "$none" -eq 1 ] && def="$n"
  picknum "Key family" "$n" "$def" || return 1
  [ "$none" -eq 1 ] && [ "$pn" -eq "$n" ] && { echo "-"; return 0; }
  f="$(echo $fams | tr ' ' '\n' | sed -n "${pn}p")"
  case "$f" in
    rsa) echo rsapss; return 0 ;;
    ecdsa) list="ecdsa ecdsa384 ecdsa521" ;;
    mldsa) list="mldsa44 mldsa65 mldsa87" ;;
    slhdsa) list="slhsha2128s slhsha2128f slhsha2192s slhsha2192f slhsha2256s slhsha2256f" ;;
  esac
  lv="$1"; case "$lv" in slhshake*) lv="slhsha2${lv#slhshake}" ;; esac
  {
    echo ""
    printf "        %-20s %-18s %10s %11s %7s\n" "Type" "Security" "Public key" "Signature" "Lines"
    i=0; def=1
    for m in $list; do
      i=$((i + 1))
      [ "$m" = "$lv" ] && def="$i"
      levelrow "$i" "$m"
    done
    echo ""
    hl "Lines: about how many lines the signature adds to the end of each signed file."
    [ "$f" = "slhdsa" ] && hl "s = small signature, slower to sign; f = fast to sign, about twice the size. Checking takes about as long either way."
    echo ""
  } >&2
  picknum "Level" "$i" "$def" || return 1
  m="$(echo $list | tr ' ' '\n' | sed -n "${pn}p")"
  [ "$f" = "slhdsa" ] || { echo "$m"; return 0; }
  hs=1; case "$1" in slhshake*) hs=2 ;; esac
  {
    echo ""
    printf "    ${CGreen}(1)${CClear} %-9s %s\n" "SHA2" "built on SHA-256/SHA-512 (the more common choice)"
    printf "    ${CGreen}(2)${CClear} %-9s %s\n" "SHAKE" "built on SHAKE256 (SHA-3); the same sizes"
    echo ""
  } >&2
  picknum "Hash" 2 "$hs" || return 1
  [ "$pn" -eq 2 ] && m="slhshake${m#slhsha2}"
  echo "$m"
}

# ----------------------------------------------------------------------------------------------------------------------------
# askscheme $1=default $2=intro line prints the signing method picked: one of the common ones by number, or o to choose each key

askscheme() {
  local list="$schemelist" i m sel def=1 have c q
  svalid "$1" && case " $list " in *" $1 "*) ;; *) list="$list $1" ;; esac
  {
    [ -n "$2" ] && hl "$2"
    i=0
    for m in $list; do
      i=$((i + 1))
      [ "$m" = "$1" ] && def="$i"
      have=""
      if schhaskeys "$m"; then case "$m" in *+*) have=" (keys made)" ;; *) have=" (key made)" ;; esac; fi
      printf "    ${CGreen}(%d)${CClear} %-24s %s%s\n" "$i" "$(mshort "$m")" "$(mabout "$m")" "$have"
    done
    printf "    ${CGreen}(o)${CClear} %-24s %s\n" "Other" "choose the ECDSA/RSA key and the post-quantum key yourself (ML-DSA, SLH-DSA, P-521)"
    echo ""
    printf "  Signing method (1-%d, o=Other) [%d]: " "$i" "$def"
  } >&2
  read -r sel
  [ -z "$sel" ] && sel="$def"
  case "$sel" in
    [Oo]) echo "" >&2
          schparts "$1"
          c="$(askkeytype "${sc:--}" "Main signature: ECDSA or RSA, checked by every openssl. None signs with a post-quantum key alone." classic0)" || return 1
          echo "" >&2
          if [ "$c" = "-" ]; then
            q="$(askkeytype "$sq" "Post-quantum signature (required when there is no ECDSA/RSA signature):" pq)" || return 1
            c=""
          else
            q="$(askkeytype "${sq:--}" "Post-quantum signature, checked beside it where OpenSSL 3.5 or later is found:" pq0)" || return 1
            [ "$q" = "-" ] && q=""
          fi
          m="$(schjoin "$c" "$q")"
          [ -z "$c" ] && { echo "" >&2; say warn "Post-quantum alone: systems without OpenSSL 3.5 can't check these releases at all." >&2; }
          echo "$m"; return 0 ;;
    ''|*[!0-9]*) say fail "Pick a number, or o." >&2; return 1 ;;
  esac
  m="$(echo $list | tr ' ' '\n' | sed -n "${sel}p")"
  [ -n "$m" ] || { say fail "No method number $sel." >&2; return 1; }
  echo "$m"
}

# ===== Projects =====

# ----------------------------------------------------------------------------------------------------------------------------
# projlistset sets projlist to the project names, one per line, and projn to their number, starting no program

projlistset() {
  local f n
  projlist=""; projn=0
  for f in "$projdir"/*.cfg; do
    [ -f "$f" ] || continue
    n="${f##*/}"; projlist="$projlist${projlist:+$nl}${n%.cfg}"; projn=$((projn + 1))
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# findproject $1=name sets fp to the project's stored name: an exact match, else one without regard to case

findproject() {
  local n
  fp=""
  projlistset
  for n in $projlist; do [ "$n" = "$1" ] && { fp="$n"; return 0; }; done
  [ -n "$projlist" ] || return 1
  fp="$(printf '%s\n' "$projlist" | SIGMON_W="$1" awk 'tolower($0) == tolower(ENVIRON["SIGMON_W"]) { print; exit }')"
  [ -n "$fp" ]
}

# ----------------------------------------------------------------------------------------------------------------------------
# loadproject $1=name reads a project into p_name, p_sourcedir, p_files, p_releasedir, p_method, p_nextmethod, p_oldmethod, p_oldsince, p_keyblock, p_checkcmd, p_checkcode, p_aftersign and the p_import* values of a move to SIGMON

loadproject() {
  local n
  findproject "$1" || { say fail "No project named $1. Start one with New project (n) on the main menu."; return 1; }
  n="$fp"
  p_name=""; p_sourcedir=""; p_files=""; p_releasedir=""; p_keyblock=""; p_checkcmd=""; p_method=""; p_nextmethod=""; p_checkcode=""
  p_oldmethod=""; p_oldsince=""; p_aftersign=""; p_import=""; p_importway=""; p_oldsigs=""; p_importsince=""; p_importok=""; p_importkeep=""
  . "$projdir/$n.cfg"
  p_name="$n"
  [ -n "$p_method" ] || p_method="ecdsa"
}

# ----------------------------------------------------------------------------------------------------------------------------
# saveproject writes the p_* values to the project's file

saveproject() {
  mkdir -p "$projdir" || return 1
  {
    echo "p_sourcedir=\"$p_sourcedir\""
    echo "p_files=\"$p_files\""
    echo "p_releasedir=\"$p_releasedir\""
    echo "p_method=\"$p_method\""
    echo "p_nextmethod=\"$p_nextmethod\""
    echo "p_oldmethod=\"$p_oldmethod\""
    echo "p_oldsince=\"$p_oldsince\""
    echo "p_keyblock=\"$p_keyblock\""
    echo "p_checkcode=\"$p_checkcode\""
    if [ -n "$p_import" ]; then
      echo "p_import=\"$p_import\""
      echo "p_importway=\"$p_importway\""
      echo "p_oldsigs=\"$p_oldsigs\""
      echo "p_importsince=\"$p_importsince\""
      echo "p_importok=\"$p_importok\""
      echo "p_importkeep=\"$p_importkeep\""
    fi
    [ -n "$p_aftersign" ] && printf "p_aftersign='%s'\n" "$(printf '%s' "$p_aftersign" | sed "s/'/'\\\\''/g")"
    printf "p_checkcmd='%s'\n" "$(printf '%s' "$p_checkcmd" | sed "s/'/'\\\\''/g")"
  } > "$projdir/$p_name.cfg"
}

# ----------------------------------------------------------------------------------------------------------------------------
# projkeys $1=output writes the keys the loaded project's key block should hold: its method's (current and new), and the next method's during a switch

projkeys() {
  local m
  : > "$1"
  for m in $(projkeylist); do methodkeys "$m" "$1"; done
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# projkeylist prints the key types the loaded project's key block holds: ECDSA/RSA ones first (current, switch target, old key kept), then post-quantum

projkeylist() {
  local m out="" pq=""
  schparts "$p_method"; out="$sc"; pq="$sq"
  if [ -n "$p_nextmethod" ]; then
    schparts "$p_nextmethod"
    case " $out " in *" $sc "*) ;; *) out="$out $sc" ;; esac
    [ -n "$sq" ] && case " $pq " in *" $sq "*) ;; *) pq="${pq:+$pq }$sq" ;; esac
  fi
  [ -n "$p_oldmethod" ] && case " $out " in *" $p_oldmethod "*) ;; *) out="$out $p_oldmethod" ;; esac
  for m in $out $pq; do mvalid "$m" && printf '%s\n' "$m"; done
}

# ----------------------------------------------------------------------------------------------------------------------------
# projuses $1=key type succeeds when the loaded project's key block holds that type's key

projuses() {
  case " $(projkeylist | tr '\n' ' ') " in *" $1 "*) return 0 ;; esac
  return 1
}

# ----------------------------------------------------------------------------------------------------------------------------
# projsignkeys sets ps_c (the key type signing the main block) and ps_q (the post-quantum one, or empty) for the loaded project; a switch's bridge releases already carry the new post-quantum signature

projsignkeys() {
  schparts "$p_method"; ps_c="$sc"; ps_q="$sq"
  if [ -z "$ps_q" ] && [ -n "$p_nextmethod" ]; then schparts "$p_nextmethod"; ps_q="$sq"; fi
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# oldkeycount sets ok_n to the releases the loaded project has signed since its method switch, while the old key is kept

oldkeycount() {
  set -- $p_oldsince
  ok_n=$#
}

# ----------------------------------------------------------------------------------------------------------------------------
# oldkeynote records a release signed while the old key is kept (its version, else the date), so SIGMON knows when to ask to take it out

oldkeynote() {
  local f v=""
  [ -n "$p_oldmethod" ] || return 0
  for f in $p_files; do
    ftype "$f"; [ "$ft" = "hash" ] || continue
    v="$(fileversion "$p_sourcedir/$f")"; [ -n "$v" ] && break
  done
  [ -n "$v" ] || v="$(date +%Y-%m-%d)"
  case " $p_oldsince " in *" $v "*|*" v$v "*) return 0 ;; esac
  p_oldsince="${p_oldsince:+$p_oldsince }$v"
  saveproject
}

# ----------------------------------------------------------------------------------------------------------------------------
# checksupports $1=file $2=key type or signing method succeeds when that file's releasesigverify can verify every key it uses

checksupports() {
  local m h a found
  for m in $(schkeys "$2"); do
    h="$(mrouterhint "$m")"; found=1
    while [ -n "$h" ]; do
      a="${h%%|*}"
      grep -qF -- "$a" "$1" 2>/dev/null && { found=0; break; }
      case "$h" in *"|"*) h="${h#*|}" ;; *) h="" ;; esac
    done
    [ "$found" -eq 0 ] || return 1
  done
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# schsup $1=comma list of key types a check supports (projfacts' sup) $2=signing method succeeds when it covers every key of the method

schsup() {
  local m
  for m in $(schkeys "$2"); do case ",$1," in *",$m,"*) ;; *) return 1 ;; esac; done
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# scanawk is awk code shared by findkeyblocks and projfacts: it follows here-documents and functions to find key blocks by content

scanawk='
function scaninit() {
  hd1 = "<<-?[ \t]*" q "[A-Za-z_][A-Za-z0-9_]*" q "[ \t]*$"
  hd2 = "<<-?[ \t]*\"[A-Za-z_][A-Za-z0-9_]*\"[ \t]*$"
  hd3 = "<<-?[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*$"
  hd4 = "<<-?[ \t]*(" q "[A-Za-z_][A-Za-z0-9_]*" q "|\"[A-Za-z_][A-Za-z0-9_]*\"|[A-Z_][A-Z0-9_]*)[ \t]*[>|]"
}
function scanreset() { inhd = 0; blocks = ""; loose = 0; fn1 = 0; curfn = ""; rpk = 0; rso = 0; chk = 0; pend = 0; pendrec = "" }
function scanline(l, n,   t, s, nm, rec) {
  if (inhd) {
    t = l
    if (hdtab) sub(/^\t+/, "", t)
    if (t != hdname) {
      if (l == "-----BEGIN PUBLIC KEY-----") hdn++
      if (length(hdbody) < 20000) { hdbody = hdbody (hdlines ? "\n" : "") l; hdlines++ }
      return 1
    }
    inhd = 0
    if (hdn > 0 || hdfn == "releasepubkeys" || hdname ~ /KEYS$/) {
      rec = hdname ":" hdstart ":" n ":" hdn ":" ((k1 != "" && index(hdbody, k1) > 0) ? 1 : 0) ":" ((kx != "" && hdbody == kx) ? 1 : 0) ":" hdfn
      if (hdfn != "") { if (pend) blocks = blocks pendrec ":0;"; pendrec = rec; pend = 1 }
      else blocks = blocks rec ":0;"
    }
    return 1
  }
  if (l ~ /^[ \t]*#/) return 0
  if (l == "-----BEGIN PUBLIC KEY-----" && !loose) loose = n
  if (l ~ /^[A-Za-z_][A-Za-z0-9_]*[ \t]*\([ \t]*\)/ || l ~ /^function[ \t]+[A-Za-z_]/) {
    nm = l; sub(/^function[ \t]+/, "", nm); match(nm, /^[A-Za-z_][A-Za-z0-9_]*/); nm = substr(nm, 1, RLENGTH)
    curfn = nm
    if (!fn1) fn1 = n
    if (nm == "releasesigverify" && !chk) chk = n
    if (nm == "releasepubkeys" && !rpk) rpk = n
    if (nm == "relsigopenssl" && !rso) rso = n
  }
  if (l ~ /^}/) { if (pend) { blocks = blocks pendrec ":" n ";"; pend = 0 } curfn = "" }
  if (match(l, hd1) || match(l, hd2) || match(l, hd3) || match(l, hd4)) {
    s = substr(l, RSTART + 2)
    hdtab = (substr(s, 1, 1) == "-")
    match(s, /[A-Za-z_][A-Za-z0-9_]*/); hdname = substr(s, RSTART, RLENGTH)
    inhd = 1; hdstart = n; hdn = 0; hdbody = ""; hdlines = 0; hdfn = curfn
  }
  return 0
}
function scandone() { if (pend) { blocks = blocks pendrec ":0;"; pend = 0 } }
'

# ----------------------------------------------------------------------------------------------------------------------------
# findkeyblocks $1=file [$2=key text] prints B|name|start|end|keys|has that key|exact|function|function end per block, then F|loose key|first function|releasesigverify|releasepubkeys|relsigopenssl

findkeyblocks() {
  SIGMON_K1="$2" SIGMON_KX="" awk -v q="'" "$scanawk"'
    BEGIN { scaninit(); scanreset(); k1 = ENVIRON["SIGMON_K1"]; kx = ENVIRON["SIGMON_KX"] }
    { l = $0; sub(/\r$/, "", l); if (l == "#-----BEGIN SIGNATURE-----") exit; scanline(l, NR) }
    END {
      scandone(); n = split(blocks, b, ";")
      for (i = 1; i <= n; i++) if (b[i] != "") { gsub(/:/, "|", b[i]); print "B|" b[i] }
      print "F|" loose "|" fn1 "|" chk "|" rpk "|" rso
    }' "$1" 2>/dev/null
}

# ----------------------------------------------------------------------------------------------------------------------------
# projfacts reads the loaded project's files (s<i>) and their signed copies (r<i>) in one awk pass, setting pf_<label>_* for each

projfacts() {
  local i f lab map="" cr ver chk sup signed keys k1 k2 blocks loose fn1 rpk rso t1 t2 kx
  mkwork
  i=0
  set --
  for f in $p_files; do
    i=$((i + 1))
    for lab in "s$i" "r$i"; do
      eval "pf_${lab}_ok=0 pf_${lab}_cr=0 pf_${lab}_ver= pf_${lab}_chk=0 pf_${lab}_sup= pf_${lab}_signed= pf_${lab}_keys=0 pf_${lab}_k1=0 pf_${lab}_k2=0 pf_${lab}_blocks= pf_${lab}_loose=0 pf_${lab}_fn1=0 pf_${lab}_rpk=0 pf_${lab}_rso=0"
    done
    [ -f "$p_sourcedir/$f" ] && { map="$map s$i"; set -- "$@" "$p_sourcedir/$f"; }
    [ -n "$p_releasedir" ] && [ -f "$p_releasedir/$f" ] && { map="$map r$i"; set -- "$@" "$p_releasedir/$f"; }
  done
  projkeys "$work/pkx.pem"
  fs_kxn="$(grep -c '^-----BEGIN PUBLIC KEY-----$' "$work/pkx.pem")"
  [ "$#" -gt 0 ] || return 0
  schparts "$p_method"; mkeyinfo "${sc:-$sq}"; t1="$mpt"; t2=""
  [ -n "$p_nextmethod" ] && { schparts "$p_nextmethod"; mkeyinfo "${sc:-$sq}"; t2="$mpt"; }
  kx="$(cat "$work/pkx.pem")"
  SIGMON_K1="$t1" SIGMON_K2="$t2" SIGMON_KX="$kx" awk -v BINMODE=3 -v map="$map" -v hints="$methodhints" -v names="$vernames" -v q="'" "$scanawk$verawk"'
    function reset() { cr = 0; ver = ""; vr = 0; signed = ""; keys = ""; pk = 0; sig = 0; for (h in hm) seen[h] = 0; scanreset() }
    function emit(   s, h) {
      scandone()
      s = ""; for (h in hm) if (seen[h]) s = s (s == "" ? "" : ",") h
      gsub(/[|]/, "/", signed); gsub(/[|]/, "/", ver)
      printf "%s|%d|%s|%d|%s|%s|%d|%d|%d|%s|%d|%d|%d|%d\n", lab[fi], cr, ver, chk, s, signed, (keys != ""), (k1 != "" && index(keys, k1) > 0), (k2 != "" && index(keys, k2) > 0), blocks, loose, fn1, rpk, rso
    }
    BEGIN {
      split(map, lab, " "); fi = 0; k1 = ENVIRON["SIGMON_K1"]; k2 = ENVIRON["SIGMON_K2"]; kx = ENVIRON["SIGMON_KX"]; scaninit(); verinit(names)
      n = split(hints, hl, ";"); for (i = 1; i <= n; i++) if (hl[i] != "") { e = index(hl[i], "="); hm[substr(hl[i], 1, e - 1)] = substr(hl[i], e + 1) }
      for (h in hm) hn[h] = split(hm[h], ha, "|")
    }
    FNR == 1 { if (fi) emit(); fi++; reset(); html = (tolower(FILENAME) ~ /\.(asp|htm|html)$/) }
    {
      l = $0
      if (l ~ /\r$/) { cr = 1; sub(/\r$/, "", l) }
      if (!sig && l == "#-----BEGIN SIGNATURE-----") sig = 1
      if (html) {
        if (ver == "" && FNR <= 5 && l ~ /^<!--.*-->/) { s = l; while (match(s, /[ \t]v[0-9][0-9.]*/)) { ver = substr(s, RSTART + 2, RLENGTH - 2); s = substr(s, RSTART + RLENGTH) } }
      } else if (vr != 1 && (r = verof(l)) && (!vr || r < vr)) { vr = r; ver = verval }
      for (h in hm) if (!seen[h]) { split(hm[h], ha, "|"); for (j = 1; j <= hn[h]; j++) if (index(l, ha[j])) seen[h] = 1 }
      if (l ~ /^#Signed: /) signed = substr(l, 10)
      else if (l ~ /^<!-- Signed: .* -->$/) { s = l; sub(/^<!-- Signed: /, "", s); sub(/ -->$/, "", s); signed = s }
      if (!sig) { if (l == "-----BEGIN PUBLIC KEY-----") pk = 1; if (pk) keys = keys l "\n"; if (l == "-----END PUBLIC KEY-----") pk = 0 }
      if (!html && !sig) scanline(l, FNR)
    }
    END { if (fi) emit() }' "$@" > "$work/pf" 2>/dev/null
  while IFS='|' read -r lab cr ver chk sup signed keys k1 k2 blocks loose fn1 rpk rso; do
    [ -n "$lab" ] || continue
    eval "pf_${lab}_ok=1 pf_${lab}_cr=\$cr pf_${lab}_ver=\$ver pf_${lab}_chk=\$chk pf_${lab}_sup=\$sup pf_${lab}_signed=\$signed pf_${lab}_keys=\$keys pf_${lab}_k1=\$k1 pf_${lab}_k2=\$k2 pf_${lab}_blocks=\$blocks pf_${lab}_loose=\$loose pf_${lab}_fn1=\$fn1 pf_${lab}_rpk=\$rpk pf_${lab}_rso=\$rso"
  done < "$work/pf"
}

# ----------------------------------------------------------------------------------------------------------------------------
# pf $1=label $2=field sets pv to that fact from projfacts, without starting a subshell

pf() {
  eval "pv=\${pf_$1_$2:-}"
}

# ----------------------------------------------------------------------------------------------------------------------------
# kbset $1=block record (name:start:end:keys:has key:exact:function:function end) sets the kb_* values from it

kbset() {
  local IFS=:
  set -- $1
  kb_name="$1"; kb_start="$2"; kb_end="$3"; kb_n="$4"; kb_hk1="$5"; kb_exact="$6"; kb_fn="$7"; kb_fnend="${8:-0}"
}

# ----------------------------------------------------------------------------------------------------------------------------
# kbpick sets kb_* for the loaded project (after projfacts): the key block named p_keyblock, else the only one found; kb_count counts all, kb_dup=1 when two blocks of one file share that name

kbpick() {
  local i f b first="" firstf="" firsti=""
  kb_dup=0
  kb_name=""; kb_file=""; kb_fi=""; kb_start=0; kb_end=0; kb_n=0; kb_hk1=0; kb_exact=0; kb_fn=""; kb_fnend=0
  kb_count=0; kb_all=""; kb_adopted=0; kb_loose=0; kb_loosefile=""; kb_chk=0; kb_chkfile=""; kb_chkfi=""; kb_hashfile=""; kb_hashfi=""
  i=0
  for f in $p_files; do
    i=$((i + 1))
    ftype "$f"; [ "$ft" = "hash" ] || continue
    pf "s$i" ok; [ "$pv" = "1" ] || continue
    [ -z "$kb_hashfile" ] && { kb_hashfile="$f"; kb_hashfi="$i"; }
    pf "s$i" chk; [ "$kb_chk" = "0" ] && [ "$pv" != "0" ] && { kb_chk="$pv"; kb_chkfile="$f"; kb_chkfi="$i"; }
    pf "s$i" loose; [ "$kb_loose" = "0" ] && [ "$pv" != "0" ] && { kb_loose="$pv"; kb_loosefile="$f"; }
    pf "s$i" blocks
    for b in $(printf '%s' "$pv" | tr ';' ' '); do
      kb_count=$((kb_count + 1))
      kb_all="$kb_all $i:$b"
      [ -z "$first" ] && { first="$b"; firstf="$f"; firsti="$i"; }
      if [ "${b%%:*}" = "$p_keyblock" ]; then
        if [ -z "$kb_file" ]; then kbset "$b"; kb_file="$f"; kb_fi="$i"; elif [ "$kb_fi" = "$i" ]; then kb_dup=1; fi
      fi
    done
  done
  [ "$kb_dup" = "1" ] && { kb_file=""; kb_fi=""; kb_start=0; kb_end=0; kb_n=0; kb_hk1=0; kb_exact=0; kb_fn=""; kb_fnend=0; }
  if [ -z "$kb_file" ] && [ "$kb_count" -eq 1 ] && [ "$p_import" != "1" ]; then
    kbset "$first"; kb_file="$firstf"; kb_fi="$firsti"; kb_adopted=1
  fi
  [ -n "$kb_file" ] || kb_name=""
}

# ----------------------------------------------------------------------------------------------------------------------------
# ownblock succeeds when the key block kbpick set is the one a script's own signature check reads (not SIGMON's), so replacing its keys would break that check

ownblock() {
  [ "$kb_chk" = "0" ] && [ "$kb_n" != "0" ] && [ "$kb_hk1" != "1" ] || return 1
  case "$kb_fn" in releasepubkeys|sigmonkeys) return 1 ;; esac
  hasowncheck "$p_sourcedir/$kb_file"
}

# ----------------------------------------------------------------------------------------------------------------------------
# fsset $1=step $2=done|ready|block|fix|ask|warn|opt|skip|wait $3=text $4=what to do sets one step's state for flowshow

fsset() {
  eval "fs_tag$1=\$2 fs_text$1=\$3 fs_do$1=\$4"
  case "$2" in
    block) fs_block=$((fs_block + 1)); [ -z "$fs_stop" ] && fs_stop="$1"; [ -z "$fs_firstblock" ] && fs_firstblock="$1" ;;
    fix|ask) [ -z "$fs_stop" ] && fs_stop="$1" ;;
    warn) fs_warn=$((fs_warn + 1)) ;;
  esac
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# fsname $1=step sets fsn to the step's name

fsname() {
  case "$1" in
    1) fsn="Signing key" ;; 2) fsn="Project" ;; 3) fsn="Files" ;; 4) fsn="Release folder" ;;
    5) fsn="Key block" ;; 6) fsn="Update check" ;; *) fsn="Sign" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# flowstate works out the seven steps of the loaded project (fs_tag<n>, fs_text<n>, fs_do<n>); fs_stop is the first step to act on, fs_block counts the steps that block signing

flowstate() {
  local i f t=0 bad="" files="" last="" pms pns v sup m miss="" wrong="" kl="" nk=""
  fs_block=0; fs_warn=0; fs_stop=""; fs_firstblock=""; fs_relkeys=0
  mnames "$p_method"; pms="$ms"; svalid "$p_method" || pms="new"
  mnames "$p_nextmethod"; pns="$ms"
  if ! svalid "$p_method"; then fsset 1 block "not chosen yet" "pick a signing method; SIGMON makes its key if you have none"
  else
    for m in $(schkeys "$p_method"); do
      mkeyinfo "$m"; mnames "$m"
      if [ ! -f "$mk" ] || [ ! -f "$mp" ]; then miss="${miss:+$miss and }$ms"
      elif [ "$mtype" != "$m" ]; then wrong="${mp##*/} is not a $ms key"
      else kl="$kl$nl$ms key $mfps..."; [ -f "$mnk" ] && nk=1; fi
    done
    case "$p_method" in *+*) kl="$pms$kl" ;; *) kl="$pms, key $mfps..." ;; esac
    if [ -n "$miss" ]; then fsset 1 block "no $miss key yet" "SIGMON makes it in this step"
    elif [ -n "$wrong" ]; then fsset 1 block "$wrong" "check the key set under Tools, Settings"
    else
      v="$kl"
      [ -n "$p_nextmethod" ] && v="$v${nl}switching to $pns (step 1 shows where the switch is)"
      [ -n "$nk" ] && v="$v${nl}a new key is waiting (Keys, k on the main menu, then c)"
      if [ -n "$p_oldmethod" ]; then
        oldkeycount; mnames "$p_oldmethod"
        if [ "$ok_n" -ge "$oldkeyreleases" ]; then
          fsset 1 warn "$v$nl$ms old key still in the key block after $ok_n releases" "take it out now: step 1 (1 at the prompt below)"
        else
          fsset 1 done "$v$nl$ms old key kept in the key block ($ok_n of $oldkeyreleases releases since the switch)"
        fi
      else fsset 1 done "$v"; fi
    fi
  fi
  if [ -z "$p_name" ]; then fsset 2 block "not set up yet" "name the project and pick its source folder"
  elif [ -z "$p_sourcedir" ] || [ ! -d "$p_sourcedir" ]; then fsset 2 block "source folder ${p_sourcedir:-not set} not found" "pick the folder holding your working copies"
  else fsset 2 done "$p_name, source $p_sourcedir"; fi
  if [ "$fs_tag2" != "done" ]; then
    for i in 3 4 5 6 7; do fsset "$i" wait "after step 2"; done
    return 0
  fi
  projfacts
  i=0
  for f in $p_files; do
    i=$((i + 1))
    ftype "$f"
    pf "s$i" ok
    if [ "$pv" != "1" ]; then bad="$bad; $f is not in the source folder"
    elif [ "$ft" = "none" ]; then bad="$bad; $f is not a .sh script or web page"
    elif pf "s$i" cr; [ "$pv" = "1" ]; then bad="$bad; $f has Windows (CRLF) line endings: convert it to LF"
    else pf "s$i" ver; files="${files:+$files, }$f${pv:+ v$pv}"; fi
    [ "$ft" = "hash" ] && t=1
    pf "r$i" signed; [ -n "$pv" ] && [ -z "$last" ] && last="$pv"
    pf "r$i" keys; [ "$pv" = "1" ] && [ "$ft" = "hash" ] && { pf "r$i" signed; [ "$p_import" != "1" ] || [ -n "$pv" ]; } && fs_relkeys=1
  done
  if [ -z "$p_files" ]; then fsset 3 block "none picked" "pick the script, and its web page if it has one"
  elif [ -n "$bad" ]; then fsset 3 block "${bad#; }" "fix the file, or change the list"
  else fsset 3 done "$files${p_checkcmd:+; check command set}${p_aftersign:+; after-signing command set}"; fi
  if [ -z "$p_releasedir" ] || [ "$p_releasedir" = "$p_sourcedir" ]; then fsset 4 block "${p_releasedir:-not set}" "pick a folder other than the source folder"
  elif [ -n "$last" ]; then fsset 4 done "$p_releasedir, last signed $last"
  else fsset 4 done "$p_releasedir, nothing signed yet"; fi
  kbpick
  if [ -z "$p_files" ] || [ -n "$bad" ]; then
    fsset 5 wait "after step 3"; fsset 6 wait "after step 3"
    if [ "$fs_block" -gt 0 ]; then fsset 7 wait "after the steps marked to do"; else fsset 7 wait "after step 3"; fi
    return 0
  fi
  if [ "$t" -eq 0 ]; then fsset 5 skip "not used: the project has no shell script"
  elif [ -n "$kb_name" ]; then
    if [ "$kb_adopted" = "1" ] && [ "$p_keyblock" != "$kb_name" ]; then
      p_keyblock="$kb_name"
      [ -f "$projdir/$p_name.cfg" ] && saveproject
    fi
    v="$kb_name in $kb_file, line $kb_start"
    if [ "$kb_exact" = "1" ]; then
      if [ "$fs_kxn" -gt 1 ]; then fsset 5 done "$v, holds your $fs_kxn keys"; else fsset 5 done "$v, holds your key"; fi
    elif [ "$kb_hk1" = "1" ] && [ "$kb_n" -lt "$fs_kxn" ]; then fsset 5 fix "$v lacks your new key" "write your keys into it"
    elif [ "$kb_hk1" = "1" ]; then fsset 5 fix "$v also holds a key that isn't yours (or an old one of yours)" "write your keys into it"
    elif [ "$kb_n" = "0" ]; then fsset 5 block "$v is empty" "write your public key into it"
    else fsset 5 block "$v holds another key, not your $pms key" "write your public key into it"; fi
  elif [ "$p_import" = "1" ] && [ "$p_keyblock" != "-" ]; then fsset 5 fix "SIGMON's key block isn't in $kb_hashfile yet" "let SIGMON add it; your old keys stay in the script"
  elif [ "$kb_count" -gt 1 ]; then fsset 5 block "$kb_count key blocks found: pick the one SIGMON keeps current" "pick it in step 5"
  elif [ "$p_keyblock" = "-" ]; then fsset 5 warn "none, by your choice: nothing can check the signature" "step 5 adds one"
  elif [ "$kb_loose" != "0" ]; then fsset 5 fix "a public key at line $kb_loose of $kb_loosefile isn't inside a key block" "let SIGMON add a key block, or put the key in one"
  else fsset 5 fix "no key block in $kb_hashfile yet" "let SIGMON add one, or sign without one"; fi
  if [ "$t" -eq 0 ]; then fsset 6 skip "not used: the project has no shell script"
  elif [ "$kb_chk" != "0" ]; then
    pf "s$kb_chkfi" sup; sup=",$pv,"
    v="releasesigverify in $kb_chkfile, line $kb_chk"
    if ! schsup "$sup" "$p_method"; then fsset 6 warn "$v can't check $pms signatures" "step 6 replaces it with SIGMON's version"
    elif [ -z "$p_nextmethod" ]; then fsset 6 done "$v checks $pms"
    elif schsup "$sup" "$p_nextmethod"; then fsset 6 done "$v checks $pms and $pns"
    else fsset 6 warn "$v can't check $pns signatures yet" "step 6 replaces it with SIGMON's version"; fi
  elif [ "$kb_fn" = "sigmonkeys" ] && grep -q '^selfcheckcode() {$' "$p_sourcedir/$kb_file" 2> /dev/null; then
    fsset 6 done "built in: SIGMON checks each update of itself with the key in $kb_name"
  elif [ -z "$kb_name" ]; then
    if [ "$p_keyblock" = "-" ]; then fsset 6 skip "not used without a key block"; else fsset 6 wait "after step 5: it reads the key block"; fi
  elif [ "$p_checkcode" = "skip" ]; then fsset 6 opt "none, by your choice: updates are installed without a check" "step 6 adds it"
  else fsset 6 ask "none yet (optional)" "add it, or say your script doesn't need it"; fi
  fs_relwarn=""
  if [ -n "$kb_fi" ] && [ "$p_import" != "1" ]; then
    pf "r$kb_fi" keys
    if [ "$pv" = "1" ]; then pf "r$kb_fi" k1; [ "$pv" = "1" ] || fs_relwarn="users of the last release hold another key and will refuse this one"; fi
  fi
  if [ "$fs_block" -gt 0 ]; then fsset 7 wait "after the steps marked to do"
  elif [ "$p_import$p_importway" = "1own" ]; then fsset 7 warn "not by SIGMON yet: your own tool signs until the handover is finished" "finish the handover (its step 7)"
  elif [ -n "$fs_relwarn" ]; then fsset 7 warn "ready, but $fs_relwarn" "see Keys (k), Change a key, or the method switch in step 1"
  else fsset 7 ready "ready${last:+; last signed $last}"; fi
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# flowshow $1=status (adds what to do under open steps) $2=step being worked on prints the seven steps with their state

flowshow() {
  local i tag text d c w mark ln
  for i in 1 2 3 4 5 6 7; do
    eval "tag=\$fs_tag$i text=\$fs_text$i d=\$fs_do$i"
    case "$tag" in
      done) c="$CGreen"; w="done" ;;
      ready) c="$CGreen"; w="ready" ;;
      block|fix|ask) c="$CYellow"; w="to do" ;;
      warn) c="$CYellow"; w="warning" ;;
      opt) c="$CDkGray"; w="skipped" ;;
      skip) c="$CDkGray"; w="not used" ;;
      *) c="$CDkGray"; w="waiting" ;;
    esac
    fsname "$i"
    if [ "$i" = "$2" ]; then mark="${CYellow}>${CClear}"; else mark=" "; fi
    ln="${text%%"$nl"*}"
    printf "  %b %s  %-15s ${c}%-9s${CClear} %s\n" "$mark" "$i" "$fsn" "$w" "$ln"
    while [ "$ln" != "$text" ]; do
      text="${text#*"$nl"}"; ln="${text%%"$nl"*}"
      printf "%33s%s\n" "" "$ln"
    done
    if [ "$1" = "status" ] && [ -n "$d" ]; then
      case "$tag" in block|fix|ask|warn) printf "                                 ${CDkGray}-> %s${CClear}\n" "$d" ;; esac
    fi
  done
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# projectcounts sets cl_block, cl_stop and cl_warn for the loaded project, worked out once per screen (stcreset starts a new screen)

projectcounts() {
  local v
  case "$stcache$nl" in
    *"$nl$p_name|"*)
      v="${stcache#*"$nl$p_name|"}"; v="${v%%"$nl"*}"
      cl_block="${v%%|*}"; v="${v#*|}"; cl_stop="${v%%|*}"; cl_warn="${v#*|}"; return 0 ;;
  esac
  flowstate
  cl_block="$fs_block"; cl_stop="$fs_stop"; cl_warn="$fs_warn"
  stcache="$stcache$nl$p_name|$cl_block|$cl_stop|$cl_warn"
}

# ----------------------------------------------------------------------------------------------------------------------------
# stcreset forgets the project states worked out for the last screen

stcreset() {
  stcache=""
}

# ----------------------------------------------------------------------------------------------------------------------------
# projectstate prints a short status for the loaded project from projectcounts: ready, ready with warnings, or the step to do

projectstate() {
  if [ "$p_import" = "1" ]; then printf "${CYellow}moving to SIGMON${CClear}"
  elif [ "$cl_block" -gt 0 ]; then printf "${CYellow}step %s to do before signing${CClear}" "$cl_stop"
  elif [ -n "$cl_stop" ]; then printf "${CYellow}step %s to do${CClear}" "$cl_stop"
  elif [ "$cl_warn" -gt 0 ]; then printf "${CYellow}ready, %s warning(s)${CClear}" "$cl_warn"
  else printf "${CGreen}ready${CClear}"; fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# keydesc $1=signing method sets kd to its keys with their fingerprints (ECDSA P-256 9165994b... + ML-DSA-87 18a1b9ba...)

keydesc() {
  local k
  kd=""
  for k in $(schkeys "$1"); do
    mkeyinfo "$k"; mnames "$k"
    if [ -n "$mfp" ]; then kd="${kd:+$kd + }$ms $mfps..."; else kd="${kd:+$kd + }$ms (no key yet)"; fi
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# bridgeout succeeds when a release copy of the loaded project's script already carries every key of its switch target

bridgeout() {
  local f k ok
  for f in $p_files; do
    ftype "$f"; [ "$ft" = "hash" ] || continue
    [ -f "$p_releasedir/$f" ] || continue
    ok=1
    for k in $(schkeys "$p_nextmethod"); do mkeypaths "$k"; haskey "$p_releasedir/$f" "$mp" || { ok=0; break; }; done
    [ "$ok" -eq 1 ] && return 0
  done
  return 1
}

# ----------------------------------------------------------------------------------------------------------------------------
# projectblock $1=number (or empty) prints the loaded project's list entry: name, state, the keys it signs with and why, folders, files

projectblock() {
  local f fl="" rel sl="" from to
  for f in $p_files; do fl="${fl:+$fl, }$f"; done
  for f in $p_files; do
    rel="$p_releasedir/$f"
    [ -n "$p_releasedir" ] && [ -f "$rel" ] && sl="$(signedline "$rel")" && [ -n "$sl" ] && break
  done
  projectcounts
  if [ -n "$1" ]; then printf "    ${CGreen}(%s)${CClear} %-14s" "$1" "$p_name"; else printf "    %-18s" "$p_name"; fi
  if [ -n "$p_nextmethod" ]; then
    mnames "$p_method"; from="$ms"; mnames "$p_nextmethod"; to="$ms"
    printf " ${CYellow}%-52s${CClear} %b\n" "BRIDGE: switching $from -> $to" "$(projectstate)"
    if bridgeout; then printf "        ${CDkGray}switch      ${CClear} a bridge release is out; each signing asks whether that release is the switch (y), or another bridge\n"
    else printf "        ${CDkGray}switch      ${CClear} next: sign the first bridge release; it still signs the old way and carries the new keys\n"; fi
    projsignkeys; keydesc "$(schjoin "$ps_c" "$ps_q")"
    printf "        ${CDkGray}signs now   ${CClear} %s   (bridge releases)\n" "$kd"
    keydesc "$p_nextmethod"
    printf "        ${CDkGray}switching to${CClear} %s   (after the switch)\n" "$kd"
  elif ! svalid "$p_method"; then
    printf " %-52s %b\n" "signing method not chosen yet" "$(projectstate)"
  else
    mnames "$p_method"
    printf " %-52s %b\n" "$ms" "$(projectstate)"
    keydesc "$p_method"
    if [ "$p_import$p_importway" = "1own" ]; then printf "        ${CDkGray}will sign   ${CClear} %s   (after the handover)\n" "$kd"
    else printf "        ${CDkGray}signs with  ${CClear} %s\n" "$kd"; fi
  fi
  if [ -n "$p_oldmethod" ]; then
    oldkeycount; keydesc "$p_oldmethod"
    printf "        ${CDkGray}old key     ${CClear} %s, kept in the key block (%s of %s releases since the switch)\n" "$kd" "$ok_n" "$oldkeyreleases"
  fi
  if [ "$p_import$p_importway" = "1own" ]; then
    importcount
    printf "        ${CDkGray}moving      ${CClear} handover: %s of %s releases published, still signed with your own tool\n" "$im_n" "$oldkeyreleases"
  elif [ "$p_import" = "1" ]; then
    importcount; oldsigdesc
    printf "        ${CDkGray}moving      ${CClear} %s of %s releases signed both ways; old signatures: %s\n" "$im_n" "$oldkeyreleases" "${osd:-made by your after-signing command}"
  fi
  printf "        ${CDkGray}source      ${CClear} %s\n" "${p_sourcedir:-not set}"
  printf "        ${CDkGray}files       ${CClear} %s\n" "${fl:-none}"
  printf "        ${CDkGray}release     ${CClear} %s%s\n" "${p_releasedir:-not set}" "${sl:+   last signed $sl}"
}

# ----------------------------------------------------------------------------------------------------------------------------
# listprojects $1=numbered (1) prints every project's entry

listprojects() {
  local n i=0
  projlistset
  for n in $projlist; do
    i=$((i + 1))
    loadproject "$n" >/dev/null || continue
    if [ "$1" = "1" ]; then projectblock "$i"; else projectblock ""; fi
  done
  [ "$i" -eq 0 ] && echo "    (no projects yet)"
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# pickproject $1=question asks for a project by number and loads it

pickproject() {
  local names cnt sel
  projlistset; names="$projlist"; cnt="$projn"
  if [ -z "$names" ]; then say fail "No projects yet. Start one with New project (n) on the main menu."; return 1; fi
  echo ""
  stcreset
  listprojects 1
  blank
  printf "  %s (1-%d, Enter=cancel): " "${1:-Project}" "$cnt"
  read -r sel
  case "$sel" in ''|*[!0-9]*) return 1 ;; esac
  [ "$sel" -ge 1 ] && [ "$sel" -le "$cnt" ] || return 1
  loadproject "$(echo "$names" | sed -n "${sel}p")"
}

# ----------------------------------------------------------------------------------------------------------------------------
# checkname $1=project name: letters, digits, dot, dash and underscore only

checkname() {
  case "$1" in ''|*[!A-Za-z0-9._-]*) return 1 ;; esac
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# askfolder $1=prompt $2=default $3=must exist (1) prints the folder typed, as an absolute path

askfolder() {
  local v
  echo "" >&2
  printf "  %s%s: " "$1" "${2:+ [$2]}" >&2
  read -r v
  [ -z "$v" ] && v="$2"
  [ -n "$v" ] || return 1
  v="$(normpath "$v")"
  case "$v" in [A-Za-z]:*'\'*) winpathfail "$v" >&2; return 1 ;; esac
  safetext "$v" || { safewhy "$?" "folder name"; return 1; }
  case "$v" in /*|[A-Za-z]:/*) ;; *) say fail "Type a full path (starting with / , ~ or a drive letter such as C:\\), not $v." >&2; return 1 ;; esac
  if [ "$3" = "1" ]; then
    [ -d "$v" ] || { say fail "$v is not a folder." >&2; return 1; }
  else
    mkdir -p "$v" 2>/dev/null || { say fail "Can't create $v." >&2; return 1; }
  fi
  (cd "$v" && pwd)
}

# ----------------------------------------------------------------------------------------------------------------------------
# candidates $1=folder prints the files there SIGMON could sign: .sh scripts and web pages

candidates() {
  local f b
  for f in "$1"/*; do
    [ -f "$f" ] || continue
    b="$(basename "$f")"
    case "$b" in *' '*) continue ;; esac
    ftype "$b"; [ "$ft" = "none" ] || echo "$b"
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# askfiles $1=source folder $2=current list (Enter keeps it) prints the files picked by number or typed by name, space separated

askfiles() {
  local src="$1" list i n sel out="" w
  list="$(candidates "$src")"
  if [ -n "$list" ]; then
    hl "Files in $src that SIGMON can sign:" err
    i=0
    for n in $list; do i=$((i + 1)); printf "    ${CGreen}(%d)${CClear} %s\n" "$i" "$n" >&2; done
  fi
  echo "" >&2
  if [ -n "$2" ]; then printf "  Files to sign (numbers or names, space separated) [%s]: " "$2" >&2
  else printf "  Files to sign (numbers or names, space separated): " >&2; fi
  read -r sel
  [ -z "$sel" ] && sel="$2"
  for w in $sel; do
    case "$w" in
      *[!0-9]*) n="$w" ;;
      *) n="$(echo "$list" | sed -n "${w}p")"; [ -n "$n" ] || { say fail "No file number $w." >&2; return 1; } ;;
    esac
    safetext "$n" || { safewhy "$?" "file name"; return 1; }
    [ -f "$src/$n" ] || { say fail "$n is not in $src." >&2; return 1; }
    { ftype "$n"; [ "$ft" = "none" ]; } && { say fail "$n: $typesonly." >&2; return 1; }
    case " $out " in *" $n "*) ;; *) out="${out:+$out }$n" ;; esac
  done
  [ -n "$out" ] || return 1
  echo "$out"
}

# ===== Keys and code in your files =====

# ----------------------------------------------------------------------------------------------------------------------------
# backupsrc $1=file copies it to ~/.sigmon/backups before SIGMON changes it, setting bkmsg to say where

backupsrc() {
  local d="$sigmonhome/backups" b
  mkdir -p "$d" || { say fail "Can't create $d for a backup; nothing was changed."; return 1; }
  b="$d/$(basename "$1").$(date +%Y%m%d-%H%M%S)"
  [ -e "$b" ] && b="$b-$$"
  cp "$1" "$b" || { say fail "Couldn't back up $1; nothing was changed."; return 1; }
  bkmsg="the file as it was is in $b"
}

# ----------------------------------------------------------------------------------------------------------------------------
# crlfrefuse $1=file refuses a file with Windows (CRLF) line endings, which SIGMON never edits

crlfrefuse() {
  [ "$(tr -dc '\r' < "$1" | wc -c)" -eq 0 ] && return 1
  say fail "$(basename "$1") has Windows (CRLF) line endings; convert it to LF first (for example: dos2unix $(basename "$1")). Left as it was."
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# keywho $1=fingerprint sets who to whose key it is: one of yours (current, new, retired, or old: from before a move to SIGMON) or not one of yours

keywho() {
  local m f
  who="not one of your keys"
  for m in $methodlist; do
    mkeypaths "$m"
    [ -f "$mp" ] && [ "$(pubfingerprint "$mp")" = "$1" ] && { who="your $(mshort "$m") key"; return 0; }
    [ -f "$mnp" ] && [ "$(pubfingerprint "$mnp")" = "$1" ] && { who="your new $(mshort "$m") key"; return 0; }
  done
  for f in "$keydir"/retired/*.pub; do
    [ -f "$f" ] && [ "$(pubfingerprint "$f")" = "$1" ] && { who="your retired key ($(basename "$f"))"; return 0; }
  done
  for f in "$keydir"/old/*.pub; do
    [ -f "$f" ] && [ "$(pubfingerprint "$f")" = "$1" ] && { who="your old key, from before the move to SIGMON"; return 0; }
  done
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# listkeys $1=PEM file prints each key in it, numbered, with its fingerprint and whose it is; sets lk_foreign to how many aren't yours

listkeys() {
  local d c i fp
  mkwork
  d="$work/lk.$$"; rm -rf "$d"; mkdir -p "$d"
  c="$(tr -d '\r' < "$1" | splitkeys "$d")"
  lk_foreign=0
  [ "$c" -gt 0 ] || { printf "        (no key)\n"; rm -rf "$d"; return 0; }
  i=1
  while [ "$i" -le "$c" ]; do
    fp="$(pubfingerprint "$d/k$i")"
    keywho "$fp"
    case "$who" in "not one of your keys"|"your old key,"*) lk_foreign=$((lk_foreign + 1)) ;; esac
    printf "        %d. %.16s...  %s\n" "$i" "${fp:-unreadable}" "$who"
    i=$((i + 1))
  done
  rm -rf "$d"
}

# ----------------------------------------------------------------------------------------------------------------------------
# writekeys $1=file $2=block start line $3=block end line $4=PEM file $5=block name rewrites the lines between them with those keys

writekeys() {
  local s="$1" a="$2" b="$3" kf="$4" kb="$5" chk n
  crlfrefuse "$s" && return 1
  if [ "$(sed -n "${b}p" "$s" | tr -d '\t')" != "$kb" ]; then
    say fail "$(basename "$s") changed since SIGMON read it ($kb no longer ends at line $b); run this again."
    return 1
  fi
  mkwork
  { head -n "$a" "$s"; tr -d '\r' < "$kf"; tail -n "+$b" "$s"; } > "$work/put.new"
  if cmp -s "$work/put.new" "$s"; then
    say ok "$(basename "$s"): its $kb block already holds the right key(s)."
    return 0
  fi
  chk="$(syntaxcmd "$s")"
  if [ -n "$chk" ] && ! $chk "$work/put.new" >/dev/null 2>&1; then
    say fail "$(basename "$s"): the edited copy failed $chk; left as it was."
    return 1
  fi
  backupsrc "$s" || return 1
  cat "$work/put.new" > "$s"
  n="$(grep -c '' "$kf")"
  say ok "$(basename "$s"): $(grep -c '^-----BEGIN PUBLIC KEY-----$' "$kf") public key(s) written into $kb, lines $((a + 1))-$((a + n))."
  say info "($bkmsg)"
}

# ----------------------------------------------------------------------------------------------------------------------------
# putkeysproject writes the loaded project's keys into its key block, found by content; 0 written or nothing to write

putkeysproject() {
  local was
  needcfg || return 1
  projfacts
  kbpick
  if [ -z "$kb_name" ]; then
    if [ "$kb_count" -gt 1 ]; then
      say fail "$p_name's files hold $kb_count key blocks. Open $p_name from the menu: step 5 asks which one to keep current."
      return 1
    fi
    say info "$p_name has no key block; nothing to write. Open $p_name from the menu: step 5 adds one."
    return 0
  fi
  if [ "$kb_adopted" = "1" ] && [ "$p_keyblock" != "$kb_name" ]; then
    was="$p_keyblock"; p_keyblock="$kb_name"; saveproject
    [ -n "$was" ] && [ "$was" != "-" ] && say info "$was isn't in $kb_file; using $kb_name, the key block SIGMON found there."
  fi
  [ -s "$work/pkx.pem" ] || { say fail "No $(mshort "$p_method") key yet. Open $p_name from the menu: step 1 makes it."; return 1; }
  if ownblock; then
    say fail "$kb_name in $kb_file (line $kb_start) holds the key(s) your script's own signature check uses, so SIGMON doesn't replace them here."
    say info "Open $p_name from the menu: step 5 can add a key block of SIGMON's own beside it, or move the script to SIGMON step by step."
    return 1
  fi
  [ "$kb_hk1" = "1" ] || [ "$kb_n" = "0" ] || say warn "$kb_name held a key that isn't your current $(mshort "$p_method") key; it is replaced."
  writekeys "$p_sourcedir/$kb_file" "$kb_start" "$kb_end" "$work/pkx.pem" "$kb_name"
}

# ----------------------------------------------------------------------------------------------------------------------------
# putkeysall $1=key type (empty = all) writes the keys into the key block of every project using that key

putkeysall() {
  local n
  projlistset
  for n in $projlist; do
    loadproject "$n" >/dev/null || continue
    [ -z "$1" ] || projuses "$1" || continue
    printf "  ${CWhite}%s${CClear}\n" "$p_name"
    putkeysproject
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# codeline $1=file prints the line where SIGMON's code goes: above the first function and its comment lines, else after the header

codeline() {
  local fn1
  fn1="$(findkeyblocks "$1" | sed -n 's/^F|[^|]*|\([0-9]*\)|.*/\1/p')"
  awk -v F="${fn1:-0}" '
    { l[NR] = $0; sub(/\r$/, "", l[NR]) }
    END {
      if (F > 0) {
        i = F - 1
        while (i >= 1 && l[i] ~ /^[ \t]*$/) i--
        if (i >= 1 && l[i] ~ /^#/ && l[i] !~ /^#!/) {
          j = i
          while (j >= 1 && l[j] ~ /^#/ && l[j] !~ /^#!/) j--
          if (j >= 1 && l[j] !~ /^#!/) { print j + 1; exit }
        }
        print i + 1
        exit
      }
      i = 1
      if (l[1] ~ /^#!/) i = 2
      while (i <= NR && l[i] ~ /^#/) i++
      while (i <= NR && l[i] ~ /^[ \t]*$/) i++
      print i
    }' "$1"
}

# ----------------------------------------------------------------------------------------------------------------------------
# showspot $1=file $2=line $3=lines of code shows the lines around the spot where SIGMON's code would go

showspot() {
  local a=$(($2 - 3)) b=$(($2 + 2))
  [ "$a" -lt 1 ] && a=1
  awk -v a="$a" -v b="$b" -v L="$2" -v n="$3" -v g="$CDkGray" -v w="$CGreen" -v c="$CClear" '
    NR == L { printf "      %s>>>>> SIGMON adds its code here (%d lines) <<<<<%s\n", w, n, c }
    NR >= a && NR <= b { printf "    %s%6d%s  %s\n", g, NR, c, substr($0, 1, 110) }
    END { if (L > NR) printf "      %s>>>>> SIGMON adds its code here, at the end (%d lines) <<<<<%s\n", w, n, c }' "$1"
}

# ----------------------------------------------------------------------------------------------------------------------------
# insertcode $1=file $2=line $3=code file puts the code before that line (a blank line around it), after a syntax check and a backup

insertcode() {
  local s="$1" L="$2" cf="$3" chk add=0 n first
  crlfrefuse "$s" && return 1
  mkwork
  [ "$L" -gt 1 ] && [ -n "$(sed -n "$((L - 1))p" "$s" | tr -d ' \t')" ] && add=1
  awk -v L="$L" -v cf="$cf" -v add="$add" '
    function code(   c) { if (add) print ""; while ((getline c < cf) > 0) print c; close(cf); done = 1 }
    NR == L { code(); if ($0 !~ /^[ \t]*$/) print "" }
    { print }
    END { if (!done) code() }' "$s" > "$work/ins.new"
  chk="$(syntaxcmd "$s")"
  if [ -n "$chk" ] && ! $chk "$work/ins.new" >/dev/null 2>&1; then
    say fail "$(basename "$s") with the code added fails $chk; left as it was."
    return 1
  fi
  backupsrc "$s" || return 1
  cat "$work/ins.new" > "$s"
  n="$(grep -c '' "$cf")"; first=$((L + add))
  say ok "$(basename "$s"): SIGMON's code added at lines $first-$((first + n - 1)) ($n lines)."
  say info "($bkmsg)"
}

# ----------------------------------------------------------------------------------------------------------------------------
# replacelines $1=file $2=first line $3=last line $4=code file replaces those lines with the code, after a syntax check and a backup

replacelines() {
  local s="$1" a="$2" b="$3" cf="$4" chk n
  crlfrefuse "$s" && return 1
  mkwork
  { head -n "$((a - 1))" "$s"; cat "$cf"; tail -n "+$((b + 1))" "$s"; } > "$work/rep.new"
  chk="$(syntaxcmd "$s")"
  if [ -n "$chk" ] && ! $chk "$work/rep.new" >/dev/null 2>&1; then
    say fail "$(basename "$s") with the code replaced fails $chk; left as it was."
    return 1
  fi
  backupsrc "$s" || return 1
  cat "$work/rep.new" > "$s"
  n="$(grep -c '' "$cf")"
  say ok "$(basename "$s"): lines $a-$b replaced with SIGMON's version, now lines $a-$((a + n - 1))."
  say info "($bkmsg)"
}

# ===== The release flow: seven steps from key to signed files =====

# ----------------------------------------------------------------------------------------------------------------------------
# stephead $1=number $2=title prints one step's heading

stephead() {
  if [ "$im_ctx" = "1" ]; then printf "\n  ${CWhite}%s${CClear}\n" "$2"; return 0; fi
  printf "\n  ${CWhite}Step %s of 7 - %s${CClear}\n" "$1" "$2"
}

# ----------------------------------------------------------------------------------------------------------------------------
# releasedwithkeys succeeds when a signed copy in the release folder holds a key users rely on (flowstate run)

releasedwithkeys() {
  [ "$fs_relkeys" = "1" ]
}

# ----------------------------------------------------------------------------------------------------------------------------
# fstep1 picks the signing method and makes its key when missing; a released project changing method goes to the switch

fstep1() {
  local m def k made=0
  stephead 1 "Signing key"
  if [ -n "$p_nextmethod" ] || [ -n "$p_oldmethod" ]; then vmethodswitch; return $?; fi
  hl "SIGMON signs with your private key, which only you hold: it stays on this PC, encrypted with a passphrase. Copies of"
  hl "your script check each signature with the matching public key, which SIGMON writes into the script in step $([ "$im_ctx" = "1" ] && echo 4 || echo 5)."
  hl "One key per type serves all of your projects. A post-quantum key (ML-DSA or SLH-DSA) adds a second signature: copies of"
  hl "your script on a system with OpenSSL 3.5 or later check both, older ones check the ECDSA/RSA one. Every openssl checks"
  hl "ECDSA and RSA. Other (o) offers every type: ECDSA P-521, ML-DSA-44/65/87, the twelve SLH-DSA sets, and post-quantum alone."
  def="$p_method"
  svalid "$def" || def=""
  if [ -z "$def" ] && [ "$im_ctx" = "1" ]; then
    case "$p_oldsigs" in *ML-DSA*|*SLH-DSA*)
      hl "Your releases carry a post-quantum signature now; a method with one (such as P-384 + ML-DSA-87) keeps that."
      def="$(schemeswithkeys | tr ' ' '
' | grep '+' | head -n 1)"; [ -n "$def" ] || def="ecdsa384+mldsa87" ;;
    esac
  fi
  [ -n "$def" ] || def="$(schemeswithkeys | cut -d' ' -f1)"
  [ -n "$def" ] || def="ecdsa"
  m="$(askscheme "$def" "")" || return 1
  if svalid "$p_method" && [ "$m" != "$p_method" ] && [ -f "$projdir/$p_name.cfg" ]; then
    if releasedwithkeys; then vmethodswitch "$m"; return $?; fi
    say info "No release of $p_name holds a key yet, so it switches to $(mshort "$m") at once."
  fi
  p_method="$m"
  for k in $(schkeys "$m"); do
    mkeyinfo "$k"; mnames "$k"
    if ! mhaskey "$k"; then
      echo ""
      hl "You have no $ms key yet, so SIGMON makes one now."
      genkeypair "$k" "$mk" "$mp" || return 1
      mkeyinfo "$k"
      echo ""
      say ok "Private key: $mk (encrypted)"
      say ok "Public key:  $mp"
      say info "Fingerprint: $mfp"
      made=1
    else
      echo ""
      say ok "Signing with your $ms key, ${mk##*/} (fingerprint $mfps...)."
    fi
  done
  if [ "$made" -eq 1 ]; then
    hl "Back the key up now (Keys, k on the main menu, then Back up keys) and keep the passphrase safe. Without both you"
    hl "can't sign with this key again, and copies of your script would refuse releases signed with any other key."
  fi
  [ -f "$projdir/$p_name.cfg" ] && { saveproject || return 1; }
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# fstep2 asks for the project's name and source folder, and saves the project

fstep2() {
  local n v old
  stephead 2 "Project"
  hl "A project is one script, plus its web page if it has one, that you sign and publish together. Its name is only for"
  hl "SIGMON's menus and the command line (sh signing/sigmon.sh -sign NAME): letters, digits, dot, dash and underscore."
  blank
  if [ -n "$p_name" ]; then printf "  Project name [%s]: " "$p_name"; else printf "  Project name (Enter to stop): "; fi
  read -r n || return 2
  if [ -z "$n" ]; then [ -n "$p_name" ] || return 2; n="$p_name"; fi
  checkname "$n" || { say fail "Use letters, digits, dot, dash and underscore only."; return 1; }
  if findproject "$n" && [ "$fp" != "$p_name" ]; then say fail "A project named $fp already exists."; return 1; fi
  echo ""
  hl "The source folder holds your working copies: the files you edit. Signing never changes them (signed copies go to the"
  hl "release folder). SIGMON writes into them only in steps 5 and 6, when you say yes, and tells you the exact lines."
  v="$(askfolder "Source folder" "$p_sourcedir" 1)" || return 1
  old="$p_name"; p_name="$n"; p_sourcedir="$v"
  saveproject || { say fail "Could not write $projdir/$p_name.cfg"; return 1; }
  [ -n "$old" ] && [ "$old" != "$p_name" ] && rm -f "$projdir/$old.cfg"
  echo ""
  say ok "Project $p_name saved."
}

# ----------------------------------------------------------------------------------------------------------------------------
# fstep3 asks for the files to sign and the optional check command

fstep3() {
  local v f
  stephead 3 "Files to sign"
  hl "Pick the files you publish: usually the script, plus its web page if it has one. Files signed before are fine: SIGMON"
  hl "replaces the old signature when it signs. It signs .sh scripts and their web pages (.asp, .htm, .html)."
  [ "$fs_tag3" = "block" ] && [ -n "$p_files" ] && { echo ""; say fail "$fs_text3"; }
  v="$(askfiles "$p_sourcedir" "$p_files")" || return 1
  p_files="$v"
  echo ""
  for f in $p_files; do vernote "$p_sourcedir/$f" "$f"; done
  hl "Optional: a command SIGMON runs in the source folder before every signing, to catch mistakes (for example, a script"
  hl "that checks the version numbers agree). If it fails, nothing is signed and its message is shown."
  blank
  if [ -n "$p_checkcmd" ]; then printf "  Check command [%s] (Enter keeps it, - removes it): " "$p_checkcmd"; else printf "  Check command (Enter for none): "; fi
  read -r v || v=""
  if [ "$v" = "-" ]; then p_checkcmd=""; elif [ -n "$v" ]; then p_checkcmd="$v"; fi
  saveproject || return 1
  importoffer && return 2
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# fstep4 $1=revisit asks for the release folder, and on a later visit for the after-signing command

fstep4() {
  local v def
  stephead 4 "Release folder"
  hl "Where SIGMON writes the signed copies, replacing the last ones each time. These are the files you publish. It must"
  hl "differ from the source folder, so your working copies stay unsigned."
  def="$p_releasedir"; [ -n "$def" ] || def="$p_sourcedir/release"
  v="$(askfolder "Release folder" "$def" 0)" || return 1
  [ "$v" = "$p_sourcedir" ] && { say fail "The release folder must differ from the source folder, so working copies stay unsigned."; return 1; }
  p_releasedir="$v"
  saveproject || return 1
  if [ "$1" = "revisit" ] || [ -n "$p_aftersign" ]; then askaftersign
  else echo ""; say info "(To make something else from each signed copy, such as a checksum file, come back to step 4 later and set a command.)"; fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# kbnewname $1=file prints a name for a new key block (<PROJECT>KEYS) that the file doesn't use yet

kbnewname() {
  local n
  n="$(printf '%s' "$p_name" | tr 'a-z' 'A-Z' | tr -cd 'A-Z0-9_')KEYS"
  [ "$n" = "KEYS" ] && n="RELEASEKEYS"
  grep -q -e "<<-\{0,1\}[ \t]*['\"]\{0,1\}$n['\"]\{0,1\}[ \t]*\$" -e "^[ \t]*$n\$" "$1" 2>/dev/null && n="${n}_2"
  echo "$n"
}

# ----------------------------------------------------------------------------------------------------------------------------
# fstep5 finds the script's key block by what it holds and writes your key into it, or adds one where there is none

fstep5() {
  local sel i b f used="" rc
  stephead 5 "Key block"
  hl "The key block is the part of your script that holds your public key as text: the lines between one ending in <<'NAME'"
  hl "and one holding only NAME. Copies of your script check updates with it, and other tools read it to confirm a copy is"
  hl "yours. SIGMON finds it by what it holds, whatever its name, and keeps the key in it current."
  if [ "$fs_tag5" = "skip" ]; then echo ""; say info "$p_name has no shell script, so it needs no key block."; return 0; fi
  if [ -z "$kb_name" ] && [ "$kb_count" -gt 1 ] && [ "$p_import" != "1" ]; then
    echo ""
    hl "Your files hold $kb_count key blocks. Pick the one SIGMON keeps current, or let SIGMON add one of its own:"
    i=0
    for b in $kb_all; do
      i=$((i + 1))
      f="$(echo $p_files | tr ' ' '\n' | sed -n "${b%%:*}p")"
      kbset "${b#*:}"
      printf "    ${CGreen}(%d)${CClear} %s in %s, line %s (%s key(s))%s\n" "$i" "$kb_name" "$f" "$kb_start" "$kb_n" "${kb_fn:+, in $kb_fn()}"
      if [ "$kb_n" != "0" ]; then
        sed -n "$((kb_start + 1)),$((kb_end - 1))p" "$p_sourcedir/$f" > "$work/kbnow.pem"
        listkeys "$work/kbnow.pem"
      fi
      kb_file="$f"
      ownblock && { used=1; printf "        ${CYellow}used by your script's own signature check: leave it as it is${CClear}\n"; }
    done
    kb_name=""; kb_file=""
    if [ -n "$used" ]; then
      echo ""
      hl "This script checks signatures with code of its own. With other keys in a block that check uses, copies made from this"
      hl "script would refuse every update signed the way you sign now."
      echo ""
      printf "    ${CGreen}(i)${CClear} Move the script to SIGMON step by step, so that every copy out there keeps updating (recommended)\n"
    fi
    printf "    ${CGreen}(n)${CClear} Add SIGMON's own key block, and leave all of these as they are\n"
    blank
    printf "  Key block (1-%d, %sn): " "$i" "${used:+i, }"
    read -r sel || return 2
    case "$sel" in
      [Nn]) kb_beside=1; insertkeyblock; rc=$?; kb_beside=0; return "$rc" ;;
      [Ii]) importbegin && return 2; return 1 ;;
      ''|*[!0-9]*) say fail "Pick one by its number, or n."; return 1 ;;
    esac
    b="$(echo $kb_all | tr ' ' '\n' | sed -n "${sel}p")"
    [ -n "$b" ] || { say fail "There is no key block number $sel."; return 1; }
    kbset "${b#*:}"
    if [ "$(printf '%s\n' $kb_all | awk -F: -v f="${b%%:*}" -v n="$kb_name" '$1 == f && $2 == n { c++ } END { print c + 0 }')" -gt 1 ]; then
      say fail "Two blocks there are named $kb_name, so SIGMON can't keep one of them apart from the other. Use n: SIGMON adds its own."
      kb_name=""; return 1
    fi
    p_keyblock="$kb_name"; saveproject
    flowstate
    [ -n "$kb_name" ] || { say fail "Couldn't read that key block again."; return 1; }
  fi
  if [ -n "$kb_name" ]; then
    echo ""
    say info "Found $kb_name in $kb_file, line $kb_start${kb_fn:+, inside $kb_fn()}."
    if [ "$kb_exact" = "1" ]; then say ok "It holds your public key(s), exactly as it should."; return 0; fi
    hl "It holds now:"
    sed -n "$((kb_start + 1)),$((kb_end - 1))p" "$p_sourcedir/$kb_file" > "$work/kbnow.pem"
    listkeys "$work/kbnow.pem"
    hl "SIGMON writes:"
    listkeys "$work/pkx.pem"
    listkeys "$work/kbnow.pem" > /dev/null
    if ownblock; then
      say warn "This script checks signatures with code of its own, and $kb_name holds the key(s) it uses. With yours in their place,"
      say info "copies made from this script would refuse every update signed the way you sign now, and the copies your users have"
      say info "refuse one signed only by SIGMON."
      echo ""
      printf "    ${CGreen}(i)${CClear} Move the script to SIGMON step by step, so that every copy out there keeps updating (recommended)\n"
      printf "    ${CGreen}(a)${CClear} Add SIGMON's own key block, and leave this one as it is\n"
      printf "    ${CGreen}(y)${CClear} Write your public key(s) into $kb_name anyway\n"
      printf "    ${CGreen}(n)${CClear} Leave it for now\n"
      blank
      printf "  Choose (i, a, y, n): "
      read -r sel || return 2
      case "$sel" in
        [Ii]) importbegin && return 2; return 1 ;;
        [Aa]) kb_beside=1; insertkeyblock; rc=$?; kb_beside=0; return "$rc" ;;
        [Yy]) writekeys "$p_sourcedir/$kb_file" "$kb_start" "$kb_end" "$work/pkx.pem" "$kb_name"; return $? ;;
        *) say info "Left as it was."; return 1 ;;
      esac
    fi
    if [ "$lk_foreign" -gt 0 ]; then
      say warn "This takes out $lk_foreign key(s) that aren't yours here. Copies of your script that hold only such a key will refuse"
      say info "releases signed with yours, so their users would have to reinstall it by hand once. If your users run a release"
      say info "carrying that key and you still have its private key, answer n and use Import (i on the main menu): it takes in the"
      say info "key you sign with now, so nobody has to reinstall."
    fi
    blank
    askyn "  Write your public key(s) into $kb_name now?" || { say info "Left as it was."; return 1; }
    writekeys "$p_sourcedir/$kb_file" "$kb_start" "$kb_end" "$work/pkx.pem" "$kb_name"
    return $?
  fi
  insertkeyblock
}

# ----------------------------------------------------------------------------------------------------------------------------
# insertkeyblock offers to add a key block (the releasepubkeys function) to the project's script, above its first function

insertkeyblock() {
  local f="$p_sourcedir/$kb_hashfile" L name a
  echo ""
  if [ "$kb_loose" != "0" ] && [ "$p_import" != "1" ] && [ "$kb_beside" != "1" ]; then
    say warn "$kb_loosefile holds a public key at line $kb_loose, but not between a <<'NAME' line and a NAME line, so SIGMON"
    say info "can't keep it current. Move it into such a block yourself, or let SIGMON add its own block now and delete the"
    say info "old key lines by hand afterwards."
  fi
  if pf "s$kb_hashfi" rpk; [ "$pv" != "0" ]; then
    say fail "$kb_hashfile already has a releasepubkeys function (line $pv), but its key isn't between <<'NAME' and NAME lines."
    say info "Rewrite it in that form (SIGMON.md, The key block, shows how), or delete it and run this step again."
    return 1
  fi
  name="$(kbnewname "$f")"
  L="$(codeline "$f")"
  codepart key "$name" > "$work/kbcode.sh"
  if [ "$p_import" = "1" ] || [ "$kb_beside" = "1" ]; then
    hl "Your old keys and the code that uses them stay as they are. SIGMON adds a key block of its own beside them, the only one"
    hl "it ever writes to: a small function, releasepubkeys, holding your public key(s) in a"
  else hl "$kb_hashfile has no key block yet. SIGMON can add one: a small function, releasepubkeys, holding your public key in a"; fi
  hl "block named $name. It goes at line $L, before the first function, so it is defined before any of your code runs:"
  echo ""
  showspot "$f" "$L" "$(grep -c '' "$work/kbcode.sh")"
  blank
  printf "  (y) Add it   (n) Not now: sign without a key block (nothing can check the signature)   (e) Stop: "
  read -r a || return 2
  case "$a" in
    [Yy]) echo ""
          insertcode "$f" "$L" "$work/kbcode.sh" || return 1
          p_keyblock="$name"; saveproject
          if [ "$kb_beside" = "1" ] && [ -z "$p_import" ]; then
            echo ""
            say note "The copies your users have now check updates with your script's own code, so they refuse a release signed only by SIGMON."
            say info "Import (i on the main menu) keeps them updating: SIGMON then signs a few releases both ways."
          fi ;;
    [Nn]) p_keyblock="-"; saveproject
          say info "No key block for $p_name. Step 5 adds one later if you change your mind." ;;
    *) return 2 ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# fstep6 offers the optional update check (releasesigverify): added after the key block's function, or an old one replaced

fstep6() {
  local f L a
  stephead 6 "Update check (optional)"
  hl "If your script downloads its own updates, it can check each download's signature before installing it, and refuse a"
  hl "copy that was altered or signed by someone else. SIGMON can add that check: the function releasesigverify, which uses"
  hl "the openssl already on your users' systems. Skip it if your script doesn't update itself, or if you write your own."
  echo ""
  case "$fs_tag6" in skip|wait) say info "Not used: $fs_text6."; return 0 ;; esac
  if [ "$kb_chk" = "0" ] && [ "$fs_tag6" = "done" ]; then say ok "$fs_text6: nothing to add."; return 0; fi
  if [ "$kb_chk" != "0" ]; then
    if [ "$fs_tag6" = "done" ]; then say ok "$fs_text6."; callexample; return 0; fi
    say warn "$fs_text6."
    replacecheck
    return $?
  fi
  if [ -z "$kb_fn" ]; then
    say fail "$kb_name isn't inside a function, so the check can't read it. Put it inside one (as releasepubkeys() in SIGMON.md"
    say info "shows), or let this step go."
    p_checkcode="skip"; saveproject
    return 0
  fi
  f="$p_sourcedir/$kb_file"
  if pf "s$kb_fi" rso; [ "$pv" != "0" ]; then
    say fail "$kb_file already has a relsigopenssl function (line $pv) but no releasesigverify. Delete it and run this step again,"
    say info "or let this step go."
    return 1
  fi
  L=$((kb_fnend + 1))
  [ "$kb_fnend" = "0" ] && L="$(codeline "$f")"
  codepart check "$kb_fn" > "$work/chkcode.sh"
  hl "SIGMON adds it to $kb_file at line $L, right after $kb_fn(), the function holding your key:"
  echo ""
  showspot "$f" "$L" "$(grep -c '' "$work/chkcode.sh")"
  blank
  printf "  (y) Add it   (n) No: my script doesn't need it, or I'll write my own   (e) Stop: "
  read -r a || return 2
  case "$a" in
    [Yy]) echo ""
          insertcode "$f" "$L" "$work/chkcode.sh" || return 1
          p_checkcode=""; saveproject
          [ "$im_ctx" = "1" ] || callexample ;;
    [Nn]) p_checkcode="skip"; saveproject
          say info "No update check added. Step 6 adds it later if you change your mind." ;;
    *) return 2 ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# replacecheck offers to replace a releasesigverify that can't check the project's method(s) with SIGMON's version

replacecheck() {
  local f="$p_sourcedir/$kb_chkfile" e a kfn
  if pf "s$kb_chkfi" rso; [ "$pv" = "0" ]; then
    hl "Replace it with SIGMON's version by hand: sh signing/sigmon.sh -snippet $p_name prints it (from the line"
    hl "relsigopensslpaths= down)."
    return 0
  fi
  e="$(awk -v s="$kb_chk" 'NR > s && /^}/ { print NR; exit }' "$f")"
  [ -n "$e" ] || { say fail "Can't find the end of releasesigverify (a line holding only }) after line $kb_chk."; return 1; }
  kfn="${kb_fn:-releasepubkeys}"
  hl "SIGMON can replace it (lines $kb_chk-$e of $kb_chkfile) with its own version, which checks ECDSA (P-256, P-384, P-521),"
  hl "RSA-PSS, ML-DSA and SLH-DSA alike, and is called the same way."
  blank
  printf "  (y) Replace it   (n) Leave it: "
  read -r a || return 2
  case "$a" in
    [Yy]) codepart verify "$kfn" | sed -n '/^releasesigverify()/,$p' > "$work/vercode.sh"
          echo ""
          replacelines "$f" "$kb_chk" "$e" "$work/vercode.sh" ;;
    *) say info "Left as it was."; return 0 ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# callexample shows how a script calls releasesigverify on a downloaded update

callexample() {
  local sn="" f
  for f in $p_files; do case "$f" in *.[Ss][Hh]) sn="$f"; break ;; esac; done
  sn="${sn:-myscript.sh}"
  echo ""
  hl "Your script calls it on a downloaded update before installing it, for example:"
  echo ""
  hl "       releasesigverify \"\$newcopy\" sh \"\" $sn"
  hl "       case \$? in"
  printf "           %-58s # %s\n" '0) mv -f "$newcopy" "$script" ;;' "genuine, signed as $sn: install it"
  printf "           %-58s # %s\n" '*) rm -f "$newcopy"; echo "Update refused: $relsigerr" ;;' "anything else: don't install it"
  hl "       esac"
  echo ""
  hl "Install only on 0. Whoever can replace your download can leave the signature out (3, unsigned), or add a fake"
  hl "post-quantum section that older openssl can't read (2, can't check here); a router without openssl then updates by hand."
  hl "The name refuses a file you signed for another script with the same key. To refuse an older release too, compare the"
  hl "new copy's version line with your own. For a web page use asp and the page's name. Codes: 0 genuine, 1 altered or"
  hl "signed as another file, 2 can't check here, 3 unsigned, 4 no key; \$relsigerr says why for anything but 0."
  if [ -n "$kb_chkfile" ] && [ -f "$p_sourcedir/$kb_chkfile" ] && ! sed -n '/^releasesigverify()/,/^}/p' "$p_sourcedir/$kb_chkfile" | grep -q 'relsigfile='; then
    echo ""
    say warn "The check in $kb_chkfile is from an earlier SIGMON and ignores the name. sh signing/sigmon.sh -snippet $p_name prints"
    say info "the current one (from the line relsigopensslpaths= down) to put in its place."
  fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# fstep7 signs every file of the project into the release folder

fstep7() {
  stephead 7 "Sign"
  hl "SIGMON runs its checks, asks for your passphrase, signs each file, checks each signed copy the way your users' copies"
  hl "will, and writes them to the release folder. Your working copies are not changed."
  sp_flow=1
  signproject $p_files
  sp_flow=0
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# flowstep $1=step $2=revisit runs one step: 0 done, 1 failed, 2 stopped

flowstep() {
  case "$1" in
    1) fstep1 "$2" ;; 2) fstep2 "$2" ;; 3) fstep3 "$2" ;; 4) fstep4 "$2" ;;
    5) fstep5 "$2" ;; 6) fstep6 "$2" ;; 7) fstep7 ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# flowagain asks whether to run a step again; 0 for yes

flowagain() {
  local a
  blank
  printf "  Enter = try step %s again, e = stop here: " "$1"
  read -r a || return 1
  case "$a" in [Ee]) return 1 ;; esac
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# flowtitle prints the flow's title lines

flowtitle() {
  echo ""
  if [ -n "$p_name" ] && [ -f "$projdir/$p_name.cfg" ]; then
    printf "${InvGreen} ${CClear} ${CWhite}SIGMON v%s - Release %s${CClear}\n" "$toolversion" "$p_name"
  else
    printf "${InvGreen} ${CClear} ${CWhite}SIGMON v%s - New project${CClear}\n" "$toolversion"
  fi
  printf "${CDkGray}%s${CClear}\n" "---------------------------------------------------------------------------------------------------------"
}

# ----------------------------------------------------------------------------------------------------------------------------
# vflow runs the release flow for the loaded project (none loaded: a new one): each step that needs doing, in order, then signing

vflow() {
  local sel last="" rc v
  while true; do
    flowstate
    cls
    flowtitle
    flowshow "" "$fs_stop"
    if [ -n "$fs_stop" ]; then
      if [ "$fs_stop" = "$last" ]; then
        eval "v=\$fs_text$fs_stop"
        echo ""
        say warn "Step $fs_stop still needs doing: $v."
        flowagain "$fs_stop" || return 0
      fi
      last="$fs_stop"
      flowstep "$fs_stop"
      rc=$?
      [ "$im_go" = "1" ] && { pausekey; vimport; return 0; }
      [ "$rc" -eq 2 ] && return 0
      if [ "$rc" -ne 0 ]; then flowagain "$fs_stop" || return 0; last=""; continue; fi
      pausekey
      continue
    fi
    echo ""
    if [ "$fs_tag7" = "warn" ]; then printf "  ${CYellow}Every step is done, but read the warning on step 7 before signing.${CClear}\n"
    elif [ "$fs_tag1" = "warn" ]; then printf "  ${CYellow}Every step is done. Step 1 has a warning: type 1 to see it.${CClear}\n"
    else printf "  ${CGreen}Every step is done: ready to sign.${CClear}\n"; fi
    blank
    printf "  Enter = sign now, 1-6 = change a step, e = back to the menu: "
    read -r sel || return 0
    case "$sel" in
      "") echo ""; flowstep 7; pausekey; return 0 ;;
      [1-6]) last=""; flowstep "$sel" revisit; rc=$?
             [ "$im_go" = "1" ] && { pausekey; vimport; return 0; }
             [ "$rc" -eq 2 ] && continue
             pausekey ;;
      [Ee]) return 0 ;;
      *) say fail "Press Enter to sign, type a step number (1-6) to change it, or e to go back." ;;
    esac
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# msrow $1=step $2=done|todo|wait|na $3=title $4=detail prints one row of the method switch

msrow() {
  local c w
  case "$2" in
    done) c="$CGreen"; w="done" ;; todo) c="$CYellow"; w="to do" ;; na) c="$CDkGray"; w="not used" ;; *) c="$CDkGray"; w="waiting" ;;
  esac
  printf "    %s  %-58s ${c}%-9s${CClear} %s\n" "$1" "$3" "$w" "$4"
}

# ----------------------------------------------------------------------------------------------------------------------------
# vmethodswitch $1=new method (when starting) moves the loaded project to another signing method step by step: the keys, a bridge release, the switch, then the old key taken out

vmethodswitch() {
  local m from sel s1 s2 s3 s4 s5 s6 s7 nx rel src fms tms oms k stage oldc newc d4 d6
  if [ -z "$p_nextmethod" ] && [ -z "$1" ] && [ -n "$p_oldmethod" ]; then
    stage=old; m="$p_method"; from="$p_oldmethod"
  else
    stage=switch; m="${p_nextmethod:-$1}"; from="$p_method"
  fi
  [ -n "$m" ] || return 1
  mnames "$from"; fms="$ms"
  mnames "$m"; tms="$ms"
  while true; do
    flowstate
    src="$p_sourcedir/$kb_file"; rel="$p_releasedir/$kb_file"
    schparts "$from"; oldc="$sc"
    schparts "$m"; newc="$sc"
    oms=""; [ "$stage" = old ] && oms="$fms"
    [ "$stage" = switch ] && [ -n "$oldc" ] && [ "$oldc" != "$newc" ] && { mnames "$oldc"; oms="$ms"; }
    s1=done; s2=done; s3=done; s4=done; s5=done; s6=wait; s7=wait; d4=""; d6=""
    if [ "$stage" = switch ]; then
      schhaskeys "$m" || s1=todo
      s2=todo; s4=wait; s5=wait
      [ "$s1" = done ] || s2=wait
      if [ -n "$p_nextmethod" ] && [ -n "$kb_file" ]; then
        s2=done
        for k in $(schkeys "$m"); do mkeypaths "$k"; haskey "$src" "$mp" || s2=todo; done
      fi
      if [ "$s2" = done ]; then
        s4=done
        for k in $(schkeys "$m"); do mkeypaths "$k"; [ -f "$rel" ] && haskey "$rel" "$mp" || s4=todo; done
        [ "$s4" = done ] && d4="the release folder's $kb_file holds the new key(s)"
      fi
    else
      oldkeycount
      d6="$ok_n of $oldkeyreleases signed"
      if [ "$ok_n" -ge "$oldkeyreleases" ]; then s6=done; s7=todo; else s6=todo; fi
    fi
    if [ "$kb_chk" = "0" ]; then s3=na
    elif checksupports "$p_sourcedir/$kb_chkfile" "$m"; then s3=done
    elif [ "$stage" = switch ]; then s3=todo
    else s3=todo; fi
    [ -z "$oms" ] && s7=na
    cls
    if [ "$stage" = switch ]; then heading "Switch $p_name from $fms to $tms"; else heading "$p_name switched from $fms to $tms"; fi
    hl "Copies of your script accept only signatures made with a key they already hold. So the $tms key(s) first travel to"
    hl "your users inside a bridge release, still signed with $fms, and only then can releases be signed the new way."
    [ "$stage" = switch ] && hl "Sign as many bridge releases as you need: once one is out, each signing asks whether that release is the switch."
    [ -n "$oms" ] && hl "The old $oms key stays in the key block for $oldkeyreleases releases after the switch, then SIGMON asks you to take it out."
    echo ""
    msrow 1 "$s1" "Make your $tms key(s)" ""
    msrow 2 "$s2" "Write them into ${kb_name:-the key block}, beside your $fms key" ""
    msrow 3 "$s3" "Make the update check able to verify $tms" "$( [ "$s3" = na ] && echo "the script has no releasesigverify")"
    msrow 4 "$s4" "Sign and publish a bridge release, still with $fms" "$d4"
    msrow 5 "$s5" "Switch $p_name to $tms" ""
    msrow 6 "$s6" "Sign and publish releases with $tms" "$d6"
    msrow 7 "$s7" "Take the old ${oms:-$fms} key out of the key block" "$( [ "$s7" = na ] && echo "no old key to take out")"
    echo ""
    if [ "$stage" = old ]; then
      if [ "$s6" != done ]; then nx="sign and publish releases with $tms (6); after $oldkeyreleases SIGMON asks you to take the old key out"
      else nx="take the old $fms key out of the key block (7), then sign and publish a release"; fi
    elif [ -z "$p_nextmethod" ]; then nx="start the switch: steps 1 and 2 (s)"
    elif [ "$s2" != done ]; then nx="write the $tms key(s) into the key block (2)"
    elif [ "$s3" = todo ]; then nx="replace the update check (3), in this same release"
    elif [ "$s4" != done ]; then nx="sign and publish the bridge release with $fms (4)"
    else nx="sign more bridge releases as needed (4); to switch, answer y when signing asks, or use (5)"; fi
    printf "  ${CYellow}Next:${CClear} %s.\n" "$nx"
    echo ""
    if [ "$stage" = old ]; then
      printf "  ${CGreen}(6)${CClear} Sign a release now   ${CGreen}(7)${CClear} Take the old key out now   ${CGreen}(e)${CClear} Back\n"
    elif [ -z "$p_nextmethod" ]; then
      printf "  ${CGreen}(s)${CClear} Start the switch   ${CGreen}(e)${CClear} Back, keep %s\n" "$fms"
    else
      printf "  ${CGreen}(2)${CClear} Write the keys in   ${CGreen}(3)${CClear} Replace the update check   ${CGreen}(4)${CClear} Sign the bridge release now\n"
      printf "  ${CGreen}(5)${CClear} Switch now          ${CGreen}(c)${CClear} Cancel the switch          ${CGreen}(e)${CClear} Back\n"
    fi
    blank
    printf "  Select: "
    read -r sel || return 2
    echo ""
    case "$stage:$sel" in
      switch:[Ss])
            [ -z "$p_nextmethod" ] || continue
            for k in $(schkeys "$m"); do
              mhaskey "$k" && continue
              mnames "$k"
              hl "You have no $ms key yet, so SIGMON makes one now."
              genkeypair "$k" "$mk" "$mp" || { pausekey; continue 2; }
              say ok "$ms key made. Fingerprint: $(pubfingerprint "$mp")"
              echo ""
            done
            p_nextmethod="$m"; saveproject
            putkeysproject
            pausekey ;;
      switch:2) [ -n "$p_nextmethod" ] && putkeysproject; pausekey ;;
      switch:3|old:3)
         [ -n "$p_nextmethod" ] || [ "$stage" = old ] || continue
         if [ "$s3" = todo ]; then replacecheck; else say info "Nothing to do for step 3."; fi
         pausekey ;;
      switch:4)
         [ -n "$p_nextmethod" ] || continue
         [ "$s2" = done ] || { say fail "Do step 2 first: the bridge release must carry the $tms key(s)."; pausekey; continue; }
         fstep7; pausekey ;;
      old:6) fstep7; pausekey ;;
      switch:5)
         [ -n "$p_nextmethod" ] || continue
         if [ "$s4" != done ]; then
           say warn "The last signed copy of ${kb_file:-the script} doesn't hold the $tms key(s) yet: users on it would refuse releases"
           say info "signed the new way. Do step 4 first, unless nobody uses an earlier release."
         fi
         [ "$s3" = todo ] && say warn "The update check in $kb_chkfile can't verify $tms signatures yet (step 3)."
         askyn "  Switch $p_name to $tms now?" || continue
         switchnow
         say ok "$p_name now signs with $(mlabel "$p_method")."
         if [ -n "$p_oldmethod" ]; then
           hl "Next: sign and publish the next release (step 6). The old $(mshort "$p_oldmethod") key stays in the key block for now, so"
           hl "copies keep accepting it if you need to go back; after $oldkeyreleases releases SIGMON asks you to take it out (step 1)."
         else
           hl "Next: sign and publish the next release (step 6)."
         fi
         pausekey
         return 0 ;;
      old:7)
         if [ "$s6" != done ]; then
           say warn "Only $ok_n of $oldkeyreleases releases were signed since the switch. Once the old key is out, copies that install"
           say info "your next release accept only $tms signatures, so there is no going back to the old key for them."
         fi
         askyn "  Take the old $fms key out of $p_name's key block now?" || continue
         p_oldmethod=""; p_oldsince=""; saveproject
         putkeysproject
         hl "Next: sign and publish a release. Copies that install it refuse anything signed with the old $fms key."
         pausekey
         return 0 ;;
      switch:[Cc])
            [ -n "$p_nextmethod" ] || continue
            askyn "  Cancel the switch to $tms?" || continue
            p_nextmethod=""; saveproject
            say ok "Switch cancelled; $p_name keeps $(mlabel "$p_method")."
            putkeysproject
            pausekey
            return 0 ;;
      *:[Ee]) return 0 ;;
      *) say fail "Choose one of the letters or numbers shown." ;;
    esac
  done
}

# ===== Moving a script that is already signed to SIGMON =====

# ----------------------------------------------------------------------------------------------------------------------------
# ktype $1=public key file sets kt to its type in words, for any key openssl reads, and ktm to SIGMON's name for it (empty for a type it can't sign with)

ktype() {
  local l
  ktm="$(mofkey "$1")"
  if [ -n "$ktm" ]; then mnames "$ktm"; kt="$ms"; return 0; fi
  l="$(ossl pkey -pubin -in "$1" -text -noout 2>/dev/null | head -n 1 | tr -d '\r')"
  case "$l" in
    ED25519*) kt="Ed25519" ;;
    ED448*) kt="Ed448" ;;
    '') kt="unreadable key"; return 1 ;;
    *) kt="another type" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# anykeys $1=file prints every public key in it, also one that starts or ends inside quotes

anykeys() {
  awk '{ sub(/\r$/, "") }
    $0 == "-----BEGIN PUBLIC KEY-----" { p = 1; print; next }
    !p && (i = index($0, "-----BEGIN PUBLIC KEY-----")) { p = 1; print "-----BEGIN PUBLIC KEY-----"; next }
    p { sub(/^[ \t]+/, ""); if (j = index($0, "-----END PUBLIC KEY-----")) { print substr($0, 1, j + 23); p = 0 } else print }' "$1" 2>/dev/null
}

# ----------------------------------------------------------------------------------------------------------------------------
# hasowncheck $1=file succeeds when the script checks signatures with code of its own (not SIGMON's releasesigverify)

hasowncheck() {
  awk '/^releasesigverify\(\)|^relsigopenssl\(\)/ { s = 1 } s { if (/^}/) s = 0; next } /^[ \t]*#/ { next }
    /(pkeyutl|dgst|rsautl|cms|smime|pkcs7)[ \t].*-verify/ || /(minisign|signify|usign)[ \t].*-V/ || /gpgv?[ \t].*--verify/ { f = 1; exit }
    END { exit !f }' "$1" 2>/dev/null
}

# ----------------------------------------------------------------------------------------------------------------------------
# oldcontent $1=file $2=what was signed $3=output writes it: file (the file), line or text (its SHA-256 as text, with or without a line break), digest (its bytes)

oldcontent() {
  local h
  case "$2" in
    file) cat "$1" > "$3"; return $? ;;
    digest) ossl dgst -sha256 -binary -out "$3" "$1" >/dev/null 2>&1; return $? ;;
  esac
  h="$(ossl dgst -sha256 "$1" 2>/dev/null | tr -d '\r' | sed 's/.*= *//')"
  [ "${#h}" -eq 64 ] || return 1
  case "$2" in line) printf '%s\n' "$h" > "$3" ;; text) printf '%s' "$h" > "$3" ;; *) return 1 ;; esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# sigdecode $1=signature file $2=output decodes it and sets senc: raw, or b<line width>[n] for base64 (width 0 = one line, n = a line break at the end)

sigdecode() {
  local w=0
  senc="raw"
  if [ "$(tr -d 'A-Za-z0-9+/=\r\n' < "$1" | wc -c)" -eq 0 ]; then
    tr -d '\r\n' < "$1" | ossl base64 -d -A > "$2" 2>/dev/null
    if [ -s "$2" ]; then
      [ "$(grep -c '' "$1")" -gt 1 ] && w="$(head -n 1 "$1" | tr -d '\r\n' | wc -c | tr -d ' ')"
      senc="b$w"
      [ "$(tail -c 1 "$1" | tr -d '\r\n' | wc -c)" -eq 0 ] && senc="${senc}n"
      return 0
    fi
  fi
  cat "$1" > "$2"
}

# ----------------------------------------------------------------------------------------------------------------------------
# sigtry $1=public key $2=signed content $3=signature succeeds when they match, setting smode to how: raw, sha256/384/512, or pss256/384/512

sigtry() {
  local t h
  t="$(ossl pkey -pubin -in "$1" -text -noout 2>/dev/null | tr -d '\r')"
  case "$t" in
    '') return 1 ;;
    ED25519*|ED448*|ML-DSA*|SLH-DSA*)
      ossl pkeyutl -verify -pubin -inkey "$1" -rawin -in "$2" -sigfile "$3" >/dev/null 2>&1 || return 1
      smode="raw"; return 0 ;;
  esac
  for h in 256 384 512; do
    ossl dgst -"sha$h" -verify "$1" -signature "$3" "$2" >/dev/null 2>&1 && { smode="sha$h"; return 0; }
    case "$t" in *Modulus*)
      ossl dgst -"sha$h" -verify "$1" -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest -signature "$3" "$2" >/dev/null 2>&1 && { smode="pss$h"; return 0; } ;;
    esac
  done
  return 1
}

# ----------------------------------------------------------------------------------------------------------------------------
# learnsigs $1=file name $2=folder of a published copy works out how each signature file beside it was made; adds to ls_recs (file|suffix|fingerprint|how|encoding|what|type), ls_unk and ls_n

learnsigs() {
  local f="$2/$1" s sfx d i c cnt fp hit k
  [ -f "$f" ] || return 1
  mkwork
  d="$work/ls.$$"; rm -rf "$d"; mkdir -p "$d"
  { for k in $p_files; do [ -f "$2/$k" ] && anykeys "$2/$k"; done; for k in "$keydir"/old/*.pub "$2"/*.pub; do [ -f "$k" ] && tr -d '\r' < "$k"; done; } > "$d/all"
  cnt="$(splitkeys "$d" < "$d/all")"
  for c in file line text digest; do oldcontent "$f" "$c" "$d/c.$c"; done
  for s in "$f".*; do
    [ -f "$s" ] || continue
    sfx="${s#"$f"}"
    case "$sfx" in *[!A-Za-z0-9._-]*|*.bak|*.orig|*.old|*.tmp|*.new|*.txt|*.md5|*.sha1|*.sha256|*.sha512|*.pub|*.pem|*.key|*.sh) continue ;; esac
    i="$(wc -c < "$s")"; [ "$i" -gt 0 ] && [ "$i" -le 80000 ] || continue
    ls_n=$((ls_n + 1)); hit=""
    sigdecode "$s" "$d/sig"
    for c in file line text digest; do
      i=1
      while [ "$i" -le "$cnt" ]; do
        if sigtry "$d/k$i" "$d/c.$c" "$d/sig"; then
          ktype "$d/k$i"; fp="$(pubfingerprint "$d/k$i")"
          hit="$1|$sfx|$fp|$smode|$senc|$c|$(printf '%s' "$kt" | tr ' ' '_')"
          cp "$d/k$i" "$work/oldpub.$(printf '%.16s' "$fp")"
          break 2
        fi
        i=$((i + 1))
      done
    done
    if [ -n "$hit" ]; then ls_recs="${ls_recs:+$ls_recs }$hit"; else ls_unk="${ls_unk:+$ls_unk }$1$sfx"; fi
  done
  rm -rf "$d"
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# oldrec $1=record splits it into or_file, or_sfx, or_fp, or_mode, or_enc, or_what and or_type, and sets or_key and or_pub to SIGMON's copy of the old key

oldrec() {
  local IFS='|'
  set -- $1
  or_file="$1"; or_sfx="$2"; or_fp="$3"; or_mode="$4"; or_enc="$5"; or_what="$6"; or_type="$7"
  IFS=' '
  or_key="$keydir/old/$or_type-$(printf '%.16s' "$or_fp").key"; or_pub="${or_key%.key}.pub"
  or_type="$(printf '%s' "$or_type" | tr '_' ' ')"
}

# ----------------------------------------------------------------------------------------------------------------------------
# oldsigdesc sets osd to the loaded project's old signatures in words: each kind once (.sig (Ed25519), .sig2 (SLH-DSA-SHA2-128s))

oldsigdesc() {
  local r
  osd=""
  for r in $p_oldsigs; do
    oldrec "$r"
    case ", $osd, " in *", $or_sfx ($or_type), "*) ;; *) osd="${osd:+$osd, }$or_sfx ($or_type)" ;; esac
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# oldkeysmissing sets okm to the old keys (their records, one per key) the loaded project needs and SIGMON has no copy of

oldkeysmissing() {
  local r seen=" "
  okm=""
  for r in $p_oldsigs; do
    oldrec "$r"
    case "$seen" in *" $or_fp "*) continue ;; esac
    seen="$seen$or_fp "
    [ -f "$or_key" ] && [ -f "$or_pub" ] || okm="${okm:+$okm }$r"
  done
  [ -z "$okm" ]
}

# ----------------------------------------------------------------------------------------------------------------------------
# storeoldkey $1=private key file $2=its passphrase (or the new one, for a key with none) $3=public key file [$4=the one it has now, if another] puts an encrypted copy into the key folder's old folder

storeoldkey() {
  local t="$work/okcopy"
  rm -f "$t"; (umask 077; cat "$1" > "$t")
  if ! rewrapkey "$t" "$2" "$3" "${4-$2}"; then rm -f "$t"; say fail "The encrypted copy of ${1##*/} could not be made."; return 1; fi
  mkdir -p "$keydir/old" && chmod 700 "$keydir/old" 2>/dev/null
  if ! cp "$t" "$or_key" || ! cmp -s "$t" "$or_key" || ! cp "$3" "$or_pub"; then
    rm -f "$t" "$or_key" "$or_pub"; say fail "Could not write $or_key."; return 1
  fi
  rm -f "$t"; chmod 600 "$or_key" 2>/dev/null
  passkeep "$or_fp" "$2" "$or_type"
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# importoldkeys asks where the old private keys are, finds the ones the releases are signed with whatever their names, and keeps encrypted copies

importoldkeys() {
  local v list f p pw="" newpw="" q fp r n=0 tries none
  oldkeysmissing && { say ok "SIGMON has a copy of every old key it needs."; return 0; }
  if [ "$im_own" = "1" ]; then hl "SIGMON needs the private key(s) you sign with today, to sign with from now on:"; else
    hl "Copies your users have now accept an update only with the old signatures, so SIGMON has to make those for a few more"
    hl "releases. For that it needs the private key(s) you sign with today:"
  fi
  echo ""
  for r in $okm; do oldrec "$r"; printf "    %-20s %.16s...  makes %s\n" "$or_type" "$or_fp" "$or_file$or_sfx"; done | { if [ "$im_own" = "1" ]; then sed 's/  makes /  signs /'; else cat; fi; }
  echo ""
  hl "Type the folder they are in, or one key file. Their names don't matter: SIGMON finds the right ones by the public key"
  hl "inside. It only reads your files, and keeps an encrypted copy of each key in its own key folder."
  blank
  printf "  Folder or file with your old private keys (Enter to stop): "
  read -r v || return 2
  v="${v#\"}"; v="${v%\"}"
  [ -n "$v" ] || return 2
  v="$(normpath "$v")"
  case "$v" in [A-Za-z]:*'\'*) winpathfail "$v"; return 1 ;; esac
  [ -e "$v" ] || { say fail "$v not found."; return 1; }
  mkwork
  if [ -d "$v" ]; then grep -l -e '-----BEGIN [A-Z ]*PRIVATE KEY-----' "$v"/* 2>/dev/null > "$work/okl"; else printf '%s\n' "$v" > "$work/okl"; fi
  [ -s "$work/okl" ] || { say fail "No private key files (PEM text) in $v."; return 1; }
  echo ""
  exec 3< "$work/okl"
  while IFS= read -r f <&3; do
    p="$work/okpub"; rm -f "$p"; none="has no passphrase"
    if grep -q 'BEGIN OPENSSH PRIVATE KEY' "$f"; then say info "${f##*/}: an SSH key file, which openssl can't read; skipped."; continue; fi
    if grep -q 'ENCRYPTED' "$f"; then
      q=""
      if [ -f "${f%.key}.pub" ] && [ "$f" != "${f%.key}" ]; then
        fp="$(pubfingerprint "${f%.key}.pub")"
        [ -n "$fp" ] && case " $okm" in *"|$fp|"*) ;; *) continue ;; esac
      fi
      [ -n "$pw" ] && printf '%s\n' "$pw" | ossl pkey -in "$f" -passin stdin -noout >/dev/null 2>&1 && q="$pw"
      tries=0
      [ -z "$q" ] && printf '\n' | ossl pkey -in "$f" -passin stdin -noout >/dev/null 2>&1 && none="opens with a blank passphrase"
      while [ -z "$q" ] && [ "$none" = "has no passphrase" ] && [ "$tries" -lt 3 ]; do
        readsecret q "  Passphrase for ${f##*/} (Enter skips this file): " || q=""
        [ -n "$q" ] || break
        printf '%s\n' "$q" | ossl pkey -in "$f" -passin stdin -noout >/dev/null 2>&1 || { say fail "That passphrase does not open it."; q=""; tries=$((tries + 1)); }
      done
      [ -n "$q" ] || [ "$none" != "has no passphrase" ] || { say info "${f##*/}: skipped."; continue; }
      [ -n "$q" ] && pw="$q"
      printf '%s\n' "$q" | ossl pkey -in "$f" -passin stdin -pubout 2>/dev/null | tr -d '\r' > "$p"
    else
      q=""
      ossl pkey -in "$f" -pubout </dev/null 2>/dev/null | tr -d '\r' > "$p"
    fi
    [ -s "$p" ] || { say info "${f##*/}: openssl can't read it; skipped."; continue; }
    fp="$(pubfingerprint "$p")"; ktype "$p"
    case " $okm" in *"|$fp|"*) ;; *)
      case " $p_oldsigs" in *"|$fp|"*) say info "${f##*/}: $kt, one of your release keys; SIGMON has its copy already."; continue ;; esac
      say info "${f##*/}: $kt, not a key your last release was signed with; left out."; continue ;; esac
    for r in $okm; do oldrec "$r"; [ "$or_fp" = "$fp" ] && break; done
    if [ -z "$q" ]; then
      if [ -z "$newpw" ]; then
        hl "${f##*/} $none: anyone who gets the file can sign as you. Choose one for SIGMON's copy of it."
        hl "Your own file is not changed, and goes on working without one."
        while true; do
          readsecret newpw "  New passphrase (12+ characters recommended): " || { exec 3<&-; return 2; }
          [ "${#newpw}" -lt 8 ] && { say fail "Use at least 8 characters."; continue; }
          readsecret q "  Type it again: " || { exec 3<&-; return 2; }
          [ "$q" = "$newpw" ] && break
          say fail "The two entries differ."
        done
      fi
      q="$newpw"
    fi
    if [ "$none" = "has no passphrase" ]; then storeoldkey "$f" "$q" "$p"; else storeoldkey "$f" "$q" "$p" ""; fi || { exec 3<&-; return 1; }
    n=$((n + 1))
    say ok "${f##*/}: your $or_type key; SIGMON has an encrypted copy now."
  done
  exec 3<&-
  if oldkeysmissing; then
    [ -n "$newpw" ] && say info "SIGMON's copy of every old key without a passphrase has the one you just chose. Your own files are unchanged."
    return 0
  fi
  for r in $okm; do oldrec "$r"; say fail "No file there holds the private key of $or_type $(printf '%.16s' "$or_fp")..., which makes $or_file$or_sfx."; done
  hl "If a key is lost for good, no copy out there can accept another update by itself: sign with SIGMON as an ordinary project"
  hl "(cancel the move), and ask your users to install that release by hand once."
  return 1
}

# ----------------------------------------------------------------------------------------------------------------------------
# unlockolds asks for the passphrases of the loaded project's old keys, first trying the ones already typed in this run

unlockolds() {
  local r m v seen=" "
  for r in $p_oldsigs; do
    oldrec "$r"
    case "$seen" in *" $or_fp "*) continue ;; esac
    seen="$seen$or_fp "
    v="oldpass_$(printf '%.16s' "$or_fp")"
    eval "m=\${$v:-}"
    [ -n "$m" ] && continue
    for m in $methodlist $oldpassvars; do
      case "$m" in oldpass_*) ;; *) m="signpass_$m" ;; esac
      eval "m=\${$m:-}"
      if [ -n "$m" ] && printf '%s\n' "$m" | ossl pkey -in "$or_key" -passin stdin -noout >/dev/null 2>&1; then eval "$v=\$m"; break; fi
    done
    eval "m=\${$v:-}"
    [ -n "$m" ] && { oldpassvars="$oldpassvars $v"; continue; }
    echo ""
    unlockfile "$v" "$or_key" "$or_fp" "old $or_type" || return 1
    oldpassvars="$oldpassvars $v"
  done
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# makeoldsigs $1=signed file in the release folder $2=its name makes the old signature files for it, and checks each with the old public key

makeoldsigs() {
  local r p d b w
  mkwork
  d="$work/os.$$"; rm -rf "$d"; mkdir -p "$d"
  for r in $p_oldsigs; do
    oldrec "$r"
    [ "$or_file" = "$2" ] || continue
    eval "p=\${oldpass_$(printf '%.16s' "$or_fp"):-}"
    oldcontent "$1" "$or_what" "$d/c"
    case "$or_mode" in
      raw) printf '%s\n' "$p" | ossl pkeyutl -sign -inkey "$or_key" -passin stdin -rawin -in "$d/c" -out "$d/s" >/dev/null 2>&1 ;;
      sha*) printf '%s\n' "$p" | ossl dgst -"$or_mode" -sign "$or_key" -passin stdin -out "$d/s" "$d/c" >/dev/null 2>&1 ;;
      pss*) printf '%s\n' "$p" | ossl dgst -"sha${or_mode#pss}" -sign "$or_key" -passin stdin -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest -out "$d/s" "$d/c" >/dev/null 2>&1 ;;
    esac
    if [ "$or_enc" = "raw" ]; then cat "$d/s" > "$d/e" 2>/dev/null
    else
      w="${or_enc#b}"; w="${w%n}"
      b="$(ossl base64 -A -in "$d/s" 2>/dev/null | tr -d '\r\n')"
      [ "$w" = "0" ] || b="$(printf '%s\n' "$b" | awk -v w="$w" '{ while (length($0) > w) { print substr($0, 1, w); $0 = substr($0, w + 1) } print }')"
      case "$or_enc" in *n) printf '%s\n' "$b" > "$d/e" ;; *) printf '%s' "$b" > "$d/e" ;; esac
    fi
    if ! sigdecode "$d/e" "$d/s2" || [ "$senc" != "$or_enc" ] || ! sigtry "$or_pub" "$d/c" "$d/s2" || [ "$smode" != "$or_mode" ]; then
      say fail "$2$or_sfx: the old $or_type signature could not be made. Copies of your last release would refuse this file."
      rm -rf "$d"; return 1
    fi
    if ! cp "$d/e" "$1$or_sfx" || ! cmp -s "$d/e" "$1$or_sfx"; then say fail "$2$or_sfx: could not be written beside the signed copy."; rm -rf "$d"; return 1; fi
    say ok "$2$or_sfx: old $or_type signature made, and checked the way copies of your last release check it"
  done
  rm -rf "$d"
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# runaftersign $1=file name runs the project's after-signing command in the release folder; it must succeed and leave the signed file as it is

runaftersign() {
  local c rc
  [ -n "$p_aftersign" ] || return 0
  c="$(cksum < "$p_releasedir/$1")"
  say info "Running your after-signing command on $1:"
  (cd "$p_releasedir" && sh -c "$p_aftersign" sigmon "$1")
  rc=$?
  if [ "$rc" -ne 0 ]; then say fail "$1: your after-signing command failed (exit $rc)."; return 1; fi
  if [ "$(cksum < "$p_releasedir/$1")" != "$c" ]; then say fail "$1: your after-signing command changed the signed file, so SIGMON's signature no longer matches it."; return 1; fi
  say ok "$1: after-signing command finished"
}

# ----------------------------------------------------------------------------------------------------------------------------
# askaftersign asks for the project's after-signing command

askaftersign() {
  local v
  echo ""
  hl "Optional: a command SIGMON runs on each file right after signing it, such as a script of your own that makes another"
  hl "signature or a checksum file. It runs in the release folder, and \"\$1\" is the file's name. For example:"
  printf "      %s\n" 'sh /c/Users/you/make-old-signatures.sh "$1"'
  hl "If it fails or changes the signed file, SIGMON says so and the release doesn't pass."
  blank
  if [ -n "$p_aftersign" ]; then printf "  After-signing command [%s] (Enter keeps it, - removes it): " "$p_aftersign"; else printf "  After-signing command (Enter for none): "; fi
  read -r v || v=""
  if [ "$v" = "-" ]; then p_aftersign=""; elif [ -n "$v" ]; then p_aftersign="$v"; fi
  saveproject
}

# ----------------------------------------------------------------------------------------------------------------------------
# upawk is awk code for updatecode: it finds how a script checks its old signatures (V functions that check, C calls of releasesigverify, F check functions SIGMON can switch, A their arguments, D and E lines that need a signature file, B T M what to change by hand, W variables the old check sets, R other uses)

eithermark="# SIGMON: either signature will do until the handover is finished"
upawk='
  function hasref(s,   i, p, r, c) {
    for (i = 1; i <= ns; i++) {
      r = s
      while ((p = index(r, sf[i])) > 0) { c = substr(r, p + length(sf[i]), 1); if (c !~ /[A-Za-z0-9_.]/) return 1; r = substr(r, p + 1) }
    }
    r = s
    while (match(r, /[$][{]?[A-Za-z_][A-Za-z0-9_]*/)) { c = substr(r, RSTART + 1, RLENGTH - 1); sub(/^[{]/, "", c); if (((cf SUBSEP c) in sv) || (("" SUBSEP c) in sv)) return 1; r = substr(r, RSTART + RLENGTH) }
    return 0
  }
  function callat(s, f,   p, off, a, b) {
    off = 0
    while ((p = index(substr(s, off + 1), f)) > 0) {
      p += off; a = (p > 1) ? substr(s, p - 1, 1) : " "; b = substr(s, p + length(f), 1)
      if (a !~ /[A-Za-z0-9_$.\/"-]/ && (b == "" || b ~ /[ \t;&|)]/)) {
        pre = substr(s, 1, p - 1); sub(/[ \t]+$/, "", pre)
        if (pre == "" || pre ~ /[;&|(){!]$/ || pre ~ /(^|[ \t;])(if|elif|while|until|then|else|do)$/) return p
      }
      off = p
    }
    return 0
  }
  function words(s, p,   i, c, qq, w, n, pe) {
    n = 0; w = ""; qq = ""; wbad = 0; split("", wd); wend = p - 1; pe = p - 1
    for (i = p; i <= length(s); i++) {
      c = substr(s, i, 1)
      if (qq == q) { w = w c; wend = i; if (c == q) qq = ""; continue }
      if (qq != "") {
        w = w c; wend = i
        if (c == "\\") { i++; w = w substr(s, i, 1); wend = i } else if (c == qq) qq = ""
        else if (c == "`" || (c == "$" && substr(s, i + 1, 1) == "(")) wbad = 1
        continue
      }
      if (c == "\\") { if (i == length(s)) wbad = 1; w = w c substr(s, i + 1, 1); i++; wend = i; continue }
      if (c == q || c == "\"") { qq = c; w = w c; wend = i; continue }
      if (c ~ /[;&|)<>]/ || (c == "#" && w == "")) { if (c ~ /[<>]/ && w ~ /^[0-9]$/) { w = ""; wend = pe } break }
      if (c == "`" || (c == "$" && substr(s, i + 1, 1) == "(")) wbad = 1
      if (c == " " || c == "\t") { if (w != "") { wd[++n] = w; w = ""; pe = wend } continue }
      w = w c; wend = i
    }
    if (w != "") wd[++n] = w
    if (qq != "") wbad = 1
    return n
  }
  function tainted(s, cf,   c) {
    if (way != "own") return s ~ /[$][{]?[0-9@*]/
    if (s ~ /[$][{]?[1-9@*]/) return 1
    c = s; gsub(/"/, "", c); if ((cf SUBSEP c) in tp) return 1
    while (match(s, /[$][{]?[A-Za-z_][A-Za-z0-9_]*/)) { c = substr(s, RSTART + 1, RLENGTH - 1); sub(/^[{]/, "", c); if ((cf SUBSEP c) in tv) return 1; s = substr(s, RSTART + RLENGTH) }
    return 0
  }
  function dlcmd(s,   t, w) {
    if (s ~ /(^|[;&|(!])[ \t]*((if|then|else|do)[ \t]+)?(![ \t]*)?"?[$][{]?[A-Za-z_]*([Cc][Uu][Rr][Ll]|[Ww][Gg][Ee][Tt])/) return 1
    t = s
    while (match(t, /[A-Za-z0-9_]*(curl|wget|etch|ownload)[A-Za-z0-9_]*/)) { w = substr(t, RSTART, RLENGTH); t = substr(t, RSTART + RLENGTH); if (callat(s, w)) return 1 }
    return 0
  }
  function oldcall(s,   f) { if (callat(s, "releasesigverify")) return 1; for (f in V) if (callat(s, f)) return 1; for (f in conv) if (callat(s, f)) return 1; return 0 }
  function out(i, s) { printf "%s\n", s > (d "/n" i); close(d "/n" i) }
  function cond(i, s,   a, j, c, qq, dep, st, n, k, t, ors, pv, neg) {
    match(s, /^[ \t]*(if|elif|while|until)[ \t]+/); a = RLENGTH + 1
    qq = ""; dep = 0; st = a; n = 0; ors = 0
    for (j = a; j <= length(s) + 1; j++) {
      c = substr(s, j, 1); pv = (j > 1) ? substr(s, j - 1, 1) : " "
      if (c != "" && qq != "") { if (c == "\\" && qq != q) j++; else if (c == qq) qq = ""; continue }
      if (c == q || c == "\"") { qq = c; continue }
      if (c == "(" || (c == "{" && pv ~ /[ \t]/)) dep++
      if (c == ")" || (c == "}" && pv ~ /[ \t;]/)) dep--
      if (dep > 0 && c != "") continue
      if (c == "" || c == ";") { n++; sa[n] = st; se[n] = j - 1; break }
      if (c == "&" && substr(s, j + 1, 1) == "&") { n++; sa[n] = st; se[n] = j - 1; j++; st = j + 1 }
      if (c == "|" && substr(s, j + 1, 1) == "|") { ors = 1; j++ }
    }
    for (k = 1; k <= n; k++) {
      while (substr(s, sa[k], 1) ~ /[ \t]/) sa[k]++
      while (se[k] > sa[k] && substr(s, se[k], 1) ~ /[ \t]/) se[k]--
      t = substr(s, sa[k], se[k] - sa[k] + 1)
      if (!hasref(t) || t ~ /[|][|][ \t]*(true|:)/ || oldcall(t) || (t ~ /^!?[ \t]*(\[|test[ \t])/ && t !~ /[ \t]-[sferL][ \t]/)) continue
      if (!ors && (n > 1 || (t !~ /^!?[ \t]*(\[|test[ \t])/ && t ~ /curl|wget|http|etch|ownload|[Gg]et|GET/))) {
        neg = ""; if (match(t, /^![ \t]*/)) { neg = "! "; t = substr(t, RLENGTH + 1) }
        out(i, substr(s, 1, sa[k] - 1) neg "{ " t " || true; }" substr(s, se[k] + 1)); return "D"
      }
      if (n > 1 || t !~ /^(\[|test[ \t])/ || t ~ /![ \t]*-[a-z]/) return "B"
    }
    return "R"
  }
  /^#-----BEGIN [A-Za-z0-9 -]*SIGNATURE-----/ { over = 1 }
  !over { L = NR; l[NR] = $0; sub(/\r$/, "", l[NR]) }
  END {
    ns = split(sfx, sf, " "); own["releasepubkeys"]; own["releasesigverify"]; own["relsigopenssl"]
    cur = ""; po = ""; grp = 0
    for (i = 1; i <= L; i++) {
      t = l[i]; cm[i] = (t ~ /^[ \t]*(#|$)/)
      if (match(t, /^[A-Za-z_][A-Za-z0-9_]*[ \t]*\([ \t]*\)/) || match(t, /^function[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
        nm = substr(t, 1, RLENGTH); sub(/^function[ \t]+/, "", nm); sub(/[ \t]*\(.*/, "", nm)
        if (!(nm in fs)) { if (cur != "") po = cur; fs[nm] = i; cur = nm; fn[i] = nm; if (t ~ /[{].*[}][ \t]*(#.*)?$/) { fe[nm] = i; cur = "" } continue }
      }
      fn[i] = cur
      if (cur == "" && t ~ /^[{]/ && t !~ /[}][ \t]*$/) grp++
      if (t ~ /^}/) {
        if (cur != "") { fe[cur] = i; cur = "" }
        else if (grp > 0) grp--
        else if (po != "") { fe[po] = i; for (j = fs[po]; j <= i; j++) if (fn[j] == "") fn[j] = po; po = "" }
      }
    }
    for (k = 1; k <= 2; k++) for (i = 1; i <= L; i++) {
      cf = fn[i]; if (cm[i] || cf == "" || (cf in own)) continue
      if (k == 1 && !(cf in dl) && dlcmd(l[i])) dl[cf]
      if (way != "own") continue
      r = l[i]
      while (match(r, /[A-Za-z_][A-Za-z0-9_]*=/)) {
        nm = substr(r, RSTART, RLENGTH - 1); r = substr(r, RSTART + RLENGTH); v = r
        if (v !~ /^"?([$][(]|`)/) { if (substr(v, 1, 1) == "\"") { v = substr(v, 2); sub(/".*/, "", v) } else sub(/[ \t;].*/, "", v) }
        if (tainted(v, cf)) tv[cf, nm]
      }
      n = split(l[i], w, /[ \t;&|()]+/); g = 0
      for (j = 1; j <= n; j++) if (tainted(w[j], cf)) { g = 1; break }
      if (g) for (j = 1; j <= n; j++) {
        c = ""
        if (w[j] ~ /^[0-9]*>>?$/ || w[j] ~ /^-(o|out)$/) c = w[j + 1]
        else if (w[j] ~ /^[0-9]*>>?[^&>]/) { c = w[j]; sub(/^[0-9]*>>?/, "", c) }
        else if (w[j] ~ /^(cp|mv)$/) { c = w[n]; if (c == "") c = w[n - 1] }
        gsub(/"/, "", c)
        if (c == "" || c ~ /^\/dev\//) continue
        tp[cf, c]
        if (c ~ /^[$][{]?[A-Za-z_][A-Za-z0-9_]*[}]?$/) { gsub(/[${}]/, "", c); tv[cf, c] }
      }
    }
    for (i = 1; i <= L; i++) if (!cm[i] && !(fn[i] in own) && callat(l[i], "releasesigverify")) { print "C|" i; if (fn[i] != "") conv[fn[i]] }
    for (i = 1; i <= L; i++) {
      if (cm[i] || (fn[i] in own)) continue
      t = l[i]; cf = fn[i]
      if (t ~ /(pkeyutl|dgst|rsautl|cms|smime|pkcs7)[ \t].*-verify/ || t ~ /(minisign|signify|usign)[ \t].*-V/ || t ~ /gpgv?[ \t].*--verify/) {
        if (fn[i] == "") { print "M|" i "|"; continue }
        if (fn[i] in conv) continue
        if (!(fn[i] in V)) { V[fn[i]] = 1; todo[++nt] = fn[i] }
        dir[fn[i]] = i
      }
      r = t
      while (match(r, /[A-Za-z_][A-Za-z0-9_]*=/)) {
        nm = substr(r, RSTART, RLENGTH - 1); r = substr(r, RSTART + RLENGTH); v = r
        if (substr(v, 1, 1) == "\"") { v = substr(v, 2); sub(/".*/, "", v) } else sub(/[ \t;].*/, "", v)
        for (k = 1; k <= ns; k++) if (length(v) >= length(sf[k]) && substr(v, length(v) - length(sf[k]) + 1) == sf[k]) sv[cf, nm]
        for (k = 1; k <= ns; k++) if (index(v, sf[k] "}") == length(v) - length(sf[k]) && length(v) > length(sf[k])) sv[cf, nm]
      }
    }
    for (x = 1; x <= nt; x++) {
      f = todo[x]
      for (i = 1; i <= L; i++) {
        if (cm[i] || fn[i] == f || (fn[i] in own) || !index(l[i], f)) continue
        p = callat(l[i], f); if (!p) continue
        used[f] = 1; cf = fn[i]; n = words(l[i], p + length(f)); pos = 0; sg = 0; ca = 0
        for (j = 1; j <= n; j++) {
          if (tainted(wd[j], cf)) pos = 1
          if (hasref(wd[j])) sg = 1
          else if (way == "own" && (wd[j] ~ /^"?[$][{]?0[}"]*$/ || ((cf in dl) && wd[j] ~ /^"?[$][{]?[1-9]/))) { ca++; ci = j }
          else if (match(wd[j], /^"?[$][{]?[A-Za-z_][A-Za-z0-9_]*/)) {
            nm = substr(wd[j], 1, RLENGTH); gsub(/["${]/, "", nm)
            if (tolower(nm) !~ /sig|ssl|key|pem|pub|cert|dir|work|hash|bin$/) { ca++; ci = j }
          } else if (wd[j] ~ /^"?[~.]?\/[^ ]+$/ && tolower(wd[j]) !~ /openssl|\.(pub|pem|key|sha256|md5)"?$|\/$/) { ca++; ci = j }
        }
        if (way == "own" && (cf in dl)) pos = 0
        if (pos && cf != "" && !(cf in V) && !(cf in conv)) { V[cf] = 1; todo[++nt] = cf }
        if (way == "own" && !pos && !n) nv[f]
        if ((sg || (way == "own" && n)) && !pos) {
          if (!(f in ag)) { ag[f] = (ca == 1 && !wbad) ? ci : 0; an[f] = n; for (j = 1; j <= n; j++) aw[f, j] = wd[j] }
          else if (ca != 1 || ag[f] != ci) ag[f] = 0
          if (wbad || pre ~ /[$][(]$/) tx[f] = i
        }
      }
    }
    for (x = 1; x <= nt; x++) {
      f = todo[x]; print "V|" f "|" fs[f] "|" (f in fe ? fe[f] : fs[f])
      if ((f in ag) && !(f in tx) && (f in dl)) { nf++; print "T|" f "|" fs[f] "|dl" }
      else if ((f in ag) && !(f in tx)) {
        b = fs[f]; while (b < fe[f] && (cm[b] || l[b] !~ /[{]/)) b++
        if (l[b] ~ /[{][ \t]*(#.*)?$/ || (b == fe[f] && l[b] ~ /[{][ \t]/)) { nf++; print "F|" f "|" ag[f] "|" b; if (!ag[f]) for (j = 1; j <= an[f]; j++) print "A|" f "|" j "|" aw[f, j] }
        else tx[f] = fs[f]
      }
      if (f in tx) { nf++; print "T|" f "|" tx[f] }
    }
    for (x = 1; x <= nt; x++) {
      f = todo[x]; split("", loc)
      for (i = fs[f]; i <= fe[f]; i++) {
        if (cm[i]) continue
        t = l[i]; sub(/^[ \t]+/, "", t)
        if (t ~ /^local[ \t]/) { gsub(/"[^"]*"/, "", t); n = split(t, w, /[ \t;]+/); for (j = 2; j <= n; j++) { sub(/=.*/, "", w[j]); loc[w[j]] } }
        else if (match(t, /^[A-Za-z_][A-Za-z0-9_]*=/)) { nm = substr(t, 1, RLENGTH - 1); v = substr(t, RLENGTH + 1); sub(/[ \t;].*/, "", v); if (!(nm in loc)) { if (!(nm in gv)) gl[++ng] = nm; gv[nm] = gv[nm] " " v } }
      }
    }
    for (x = 1; x <= ng; x++) {
      nm = gl[x]; u = ""
      for (i = 1; i <= L; i++) if (!cm[i] && !(fn[i] in V) && !(fn[i] in own) && l[i] ~ ("[$][{]?" nm "([^A-Za-z0-9_]|$)")) u = u " " i
      if (u != "") print "W|" nm "|" (gv[nm] ~ /^( [01])+$/ ? "flag" : "text") "|" substr(u, 2)
    }
    for (more = 1; more;) {
      more = 0
      for (x = 1; x <= nt; x++) {
        f = todo[x]; if (f in live) continue
        for (i = 1; i <= L; i++) if (!cm[i] && fn[i] != f && !(fn[i] in conv) && (!(fn[i] in V) || (fn[i] in live)) && index(l[i], f) && callat(l[i], f)) { live[f]; more = 1; break }
      }
    }
    if (way == "own") for (x = 1; x <= nt; x++) { f = todo[x]; if ((f in dir) && ((f in nv) || !(f in used)) && !(f in ag)) print "M|" dir[f] "|" f }
    else if (!nf) for (x = 1; x <= nt; x++) { f = todo[x]; if ((f in dir) && ((f in live) || !used[f])) print "M|" dir[f] "|" f }
    for (f in ag) up[f]
    for (f in conv) up[f]
    for (x = 1; x <= nt; x++) for (y = 1; y <= nt; y++) if (!(todo[y] in up)) for (i = fs[todo[y]]; i <= fe[todo[y]]; i++) if (!cm[i]) for (f in up) if (index(l[i], f) && callat(l[i], f)) { up[todo[y]]; break }
    for (i = 1; i <= L; i++) if (!cm[i] && !(fn[i] in rel)) for (f in up) if (index(l[i], f) && callat(l[i], f)) { rel[fn[i]]; anyrel = 1; break }
    for (i = 1; i <= L; i++) if (!cm[i] && (fn[i] in conv) && !(fn[i] in dead) && (index(l[i], "# SIGMON: the signature inside the file decides now") || l[i] ~ /^[ \t]*([A-Za-z_][^ \t]*\(\)[ \t]*[{][ \t]*)?releasesigverify[ \t].*;[ \t]*return([ \t]|;|$)/)) dead[fn[i]] = i
    for (i = 1; i <= L; i++) {
      cf = fn[i]
      if (cm[i] || (cf in own) || (cf in V) || ((cf in conv) && (way == "own" || ((cf in dead) && i >= dead[cf]))) || !hasref(l[i])) continue
      t = l[i]; r = "R"
      if (anyrel && !(cf in rel) && !(cf in conv) && t !~ /curl|wget|http|etch|ownload/) continue
      if (t ~ /^[ \t]*(if|elif|while|until)[ \t]/) r = cond(i, t)
      else if (t ~ /[|][|]/ && t !~ /[|][|][ \t]*(true|:)([ \t;]|$)/ && !oldcall(t)) {
        r = "B"; p = index(t, "||"); h = substr(t, 1, p - 1)
        if (hasref(h) && h !~ /&&|;/ && (substr(t, p) ~ /^[|][|][ \t]*(return|exit|continue|break)([ \t]+[0-9]+)?[ \t]*;?[ \t]*$/ || substr(t, p) ~ /^[|][|][ \t]*[{][ \t].*(return|exit|continue|break)([ \t]+[0-9]+)?;?[ \t]*[}][ \t]*;?[ \t]*$/)) { r = "E"; out(i, h "|| true") }
      }
      print r "|" i "|" cf
    }
  }
'

# ----------------------------------------------------------------------------------------------------------------------------
# updatecode reads how the project's script checks its updates (upawk): uc_state is done, todo or none, uc_n the changes SIGMON can offer, uc_hand the lines to change by hand

updatecode() {
  local f="$p_sourcedir/$kb_hashfile" sfx="" r
  for r in $p_oldsigs; do oldrec "$r"; [ "$or_file" = "$kb_hashfile" ] && sfx="$sfx $or_sfx"; done
  [ -n "$1" ] && f="$1"
  mkwork
  uc_d="$work/uc"; rm -rf "$uc_d"; mkdir -p "$uc_d"
  uc_state="none"; uc_n=0; uc_hand=0; uc_refs=""; uc_calls=0; uc_checks=""
  [ -f "$f" ] || return 0
  awk -v q="'" -v d="$uc_d" -v way="$p_importway" -v sfx="${sfx:-.sig .sig2 .asc .sign .minisig}" "$upawk" "$f" > "$uc_d/all" 2>/dev/null
  : > "$uc_d/out"
  while IFS='|' read -r k n x y; do
    case "$k" in
      D|E|B) r="$(sed -n "${n}p" "$f" | cksum | cut -d' ' -f1)"; case " $p_importkeep " in *" $r "*) continue ;; esac ;;
      R) uc_refs="${uc_refs:+$uc_refs, }$n"; continue ;;
      T) case " $p_importkeep " in *" $n "*) continue ;; esac ;;
      M|F) case " $p_importkeep " in *" $x "*|*" $n "*) continue ;; esac ;;
    esac
    printf '%s|%s|%s|%s\n' "$k" "$n" "$x" "$y" >> "$uc_d/out"
    case "$k" in
      F|D|E) uc_n=$((uc_n + 1)) ;;
      B|T|M) uc_hand=$((uc_hand + 1)) ;;
      C) uc_calls=$((uc_calls + 1)) ;;
      V) uc_checks="${uc_checks:+$uc_checks, }$n()" ;;
    esac
  done < "$uc_d/all"
  if [ $((uc_n + uc_hand)) -gt 0 ]; then uc_state="todo"
  elif [ "$uc_calls" -gt 0 ]; then uc_state="done"
  elif [ -n "$uc_checks" ]; then uc_state="todo"; fi
  [ "$uc_state" != "done" ] && [ "$p_importok" = "1" ] && uc_state="done"
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# changeline $1=script $2=line $3=file with the text to put there [$4=add: after that line, else instead of it] changes one line, after a syntax check and one backup a run

changeline() {
  local s="$1" chk
  crlfrefuse "$s" && return 1
  awk -v L="$2" -v nf="$3" -v add="$4" '
    function put(   c) { while ((getline c < nf) > 0) print c; close(nf) }
    NR == L { if (add != "") print; put(); next } { print }' "$s" > "$work/chg.new"
  chk="$(syntaxcmd "$s")"
  if [ -n "$chk" ] && ! $chk "$work/chg.new" >/dev/null 2>&1; then say fail "With that change the script fails $chk; left as it was."; return 1; fi
  [ -n "$uc_backup" ] || { backupsrc "$s" || return 1; uc_backup="$bkmsg"; say info "($bkmsg)"; }
  cat "$work/chg.new" > "$s"
}

# ----------------------------------------------------------------------------------------------------------------------------
# decideline reads the line SIGMON added for a handover and prints it so that SIGMON's signature alone decides

decideline() {
  awk '{
    s = $0; i = index(s, "# SIGMON: either"); if (i) s = substr(s, 1, i - 1) "# SIGMON: the signature inside the file decides now"
    a = "[ $? -eq 0 ] && "; p = index(s, a); j = ""
    if (p) { h = substr(s, 1, p - 1); t = substr(s, p + length(a)) }
    else { p = index(s, "releasesigverify \"$"); q = index(substr(s, p), " && "); if (!p || !q) { print; next } h = substr(s, 1, p + q - 2); t = substr(s, p + q + 3); j = "; " }
    if (substr(t, 1, 2) == "{ ") { e = index(t, "return 0; }"); print h j "set -- $?; " substr(t, 3, e - 3) "return \"$1\"" substr(t, e + 11) }
    else print h j "return $?" substr(t, 9)
  }'
}

# ----------------------------------------------------------------------------------------------------------------------------
# shimcode $1=argument number of the file $2=output writes the line (or, with a web page, the few lines) that makes an old check function use SIGMON's signature

shimcode() {
  local f page="" pages=0 set="" k n x y c="  # SIGMON: the signature inside the file decides now, not the separate signature files" e=""
  [ "$p_importway" = "own" ] && { c=""; e="  $eithermark"; }
  for f in $p_files; do ftype "$f"; [ "$ft" = "html" ] && { page="$f"; pages=$((pages + 1)); }; done
  while IFS='|' read -r k n x y; do
    [ "$k" = "W" ] || continue
    case "$x:$n" in
      flag:*[Pp][Qq]*|flag:*[Qq][Uu][Aa][Nn][Tt]*) set="$set $n=\"\${relsigpq:-0}\";" ;;
      text:*[Ee][Rr][Rr]*|text:*[Rr][Ee][Aa][Ss][Oo][Nn]*) set="$set $n=\"\$relsigerr\";" ;;
    esac
  done < "$uc_d/out"
  {
    if [ "$pages" -eq 0 ]; then
      if [ -n "$e" ]; then
        if [ -n "$set" ]; then printf '    releasesigverify "$%s" sh "" %s && {%s return 0; }%s\n' "$1" "$kb_hashfile" "$set" "$e"
        else printf '    releasesigverify "$%s" sh "" %s && return 0%s\n' "$1" "$kb_hashfile" "$e"; fi
      elif [ -n "$set" ]; then printf '    releasesigverify "$%s" sh "" %s; set -- $?;%s return "$1"%s\n' "$1" "$kb_hashfile" "$set" "$c"
      else printf '    releasesigverify "$%s" sh "" %s; return $?%s\n' "$1" "$kb_hashfile" "$c"; fi
    else
      printf '    case "$%s" in%s\n' "$1" "$c"
      for f in $p_files; do
        ftype "$f"
        [ "$ft" = "html" ] && printf '      *%s*) releasesigverify "$%s" asp "" %s ;;\n' "$f" "$1" "$f"
      done
      printf '      *%s*) releasesigverify "$%s" sh "" %s ;;\n' "$kb_hashfile" "$1" "$kb_hashfile"
      [ "$pages" -eq 1 ] && page=" \"\" $page" || page=""
      printf '      *) if head -n 1 "$%s" | grep -q "^#!"; then releasesigverify "$%s" sh "" %s; else releasesigverify "$%s" asp%s; fi ;;\n' "$1" "$1" "$kb_hashfile" "$1" "$page"
      if [ -n "$e" ]; then
        if [ -n "$set" ]; then printf '    esac;\n    [ $? -eq 0 ] && {%s return 0; }%s\n' "$set" "$e"; else printf '    esac;\n    [ $? -eq 0 ] && return 0%s\n' "$e"; fi
      else printf '    esac;\n    set -- $?;%s return "$1"\n' "$set"; fi
    fi
  } > "$2"
}

# ----------------------------------------------------------------------------------------------------------------------------
# connectcode offers each change that makes the script's updates use SIGMON's signature: a line in its own check function, and lines that need a signature file

connectcode() {
  local f="$p_sourcedir/$kb_hashfile" item k n x y a i sig c v last=""
  uc_backup=""
  updatecode
  if [ "$uc_state" != "done" ] && [ -n "$p_importkeep" ]; then p_importkeep=""; updatecode; fi
  if [ "$p_importway" = "own" ]; then v="$kb_hashfile accepts an update with SIGMON's signature too, beside your own"; else v="$kb_hashfile checks its updates with SIGMON's signature, and needs no separate signature files"; fi
  if [ "$uc_state" = "done" ]; then say ok "$v."; return 0; fi
  if [ "$p_importway" = "own" ]; then okmsg="$v"; else okmsg="$kb_hashfile now checks${v#"$kb_hashfile checks"}"; fi
  if [ "$uc_n" -gt 0 ] && [ "$p_importway" = "own" ]; then
    hl "Your script checks its updates with code of its own. That code stays as it is: SIGMON adds one line at its start, so that a"
    hl "file with SIGMON's signature is accepted too. Any other file goes on to your own check, as now."
  elif [ "$uc_n" -gt 0 ]; then
    hl "Your script already checks its updates, with code of its own. SIGMON doesn't replace that code: it changes the few lines"
    hl "that decide, so the same code uses the signature inside the file from now on. The separate signature files may still be"
    hl "downloaded, but nothing depends on them any more."
  fi
  while true; do
    updatecode
    [ -n "$last" ] && grep -q "^F|$last|" "$uc_d/out" && { say fail "The line didn't take in $last(). Add the check to it by hand."; return 1; }
    last=""
    item="$(grep '^[FDE]|' "$uc_d/out" | head -n 1)"
    [ -n "$item" ] || break
    IFS='|' read -r k n x y <<EOF
$item
EOF
    echo ""
    if [ "$k" = "F" ]; then
      a="$x"
      printf "  ${CWhite}%s${CClear}\n" "$n(), line $y: the function that checks a file"
      if [ "$a" = "0" ]; then
        hl "SIGMON can't tell which of its arguments is the file to check:"
        grep "^A|$n|" "$uc_d/out" | while IFS='|' read -r i sig c v; do printf "    ${CGreen}(%s)${CClear} %s\n" "$c" "$v"; done
        blank
        printf "  Which one is the file (Enter: none of them, leave this function): "
        read -r a || return 2
        case "$a" in ''|*[!0-9]*|0) p_importkeep="${p_importkeep:+$p_importkeep }$n"; saveproject; continue ;; esac
      fi
      shimcode "$a" "$uc_d/new"
      if [ "$p_importway" = "own" ]; then hl "SIGMON adds this at its start. Everything that calls it stays as it is, and so does your own check below it:"
      else hl "SIGMON adds this at its start. Everything that calls it stays as it is, and your old code below it is no longer used:"; fi
      echo ""
      sed -n "${y}p" "$f" | cut -c1-120 | sed 's/^/        /'
      if grep -q '[{][[:space:]]*\(#.*\)\{0,1\}$' <<EOF
$(sed -n "${y}p" "$f")
EOF
      then c="add"; else
        c=""
        sed -n "${y}p" "$f" | awk -v nf="$uc_d/new" -v e="$([ "$p_importway" = "own" ] && printf '  %s' "$eithermark")" '{ c = ""; while ((getline l < nf) > 0) { sub(/^[ \t]+/, "", l); sub(/  # SIGMON:.*/, "", l); c = c (c == "" ? "" : " ") l } i = index($0, "{"); print substr($0, 1, i) " " c ";" substr($0, i + 1) e }' > "$uc_d/new1"
        mv -f "$uc_d/new1" "$uc_d/new"
      fi
      sed 's/^    //' "$uc_d/new" | cut -c1-124 | while IFS= read -r v; do printf "    ${CGreen}+   %s${CClear}\n" "$v"; done
      last="$n"
    else
      y="$n"; c=""
      cp "$uc_d/n$n" "$uc_d/new"
      printf "  ${CWhite}%s${CClear}\n" "Line $n${x:+, in $x()}: an update stops when a separate signature file can't be downloaded"
      hl "Once you no longer publish those files, every update would fail here. SIGMON lets it go on without them:"
      echo ""
      printf "    ${CRed}-   %s${CClear}\n" "$(sed -n "${n}p" "$f" | sed 's/^[[:space:]]*//' | cut -c1-124)"
      printf "    ${CGreen}+   %s${CClear}\n" "$(sed 's/^[[:space:]]*//' "$uc_d/new" | cut -c1-124)"
    fi
    blank
    printf "  (y) Make this change   (k) Keep it as it is: it has nothing to do with checking updates   (e) Stop here: "
    read -r a || return 2
    case "$a" in
      [Yy]) changeline "$f" "$y" "$uc_d/new" "$c" || return 1
            if [ "$c" = "add" ]; then say ok "Line added after line $y."; else say ok "Line $y changed."; fi ;;
      [Kk]) if [ "$k" = "F" ]; then v="$n"; else v="$(sed -n "${n}p" "$f" | cksum | cut -d' ' -f1)"; fi
            p_importkeep="${p_importkeep:+$p_importkeep }$v"; saveproject ;;
      *) return 2 ;;
    esac
  done
  echo ""
  if [ "$uc_hand" -gt 0 ]; then
    say warn "These lines need a change by hand, since SIGMON can't tell what they should do:"
    grep '^[BTM]|' "$uc_d/out" | head -n 15 | while IFS='|' read -r k n x y; do
      case "$k" in
        B) printf "        line %-6s %s\n" "$n" "$(sed -n "${n}p" "$f" | sed 's/^[[:space:]]*//' | cut -c1-110)"; ;;
        T) if [ "$y" = "dl" ]; then printf "        line %-6s %s\n" "$x" "$n() downloads the file it checks, so SIGMON's line can't go at its start"
           else printf "        line %-6s %s\n" "$x" "$n() gives its result as text, or doesn't start with name() {"; fi ;;
        M) printf "        line %-6s %s\n" "$n" "checks a signature${x:+ in $x()}, but SIGMON can't see where the checked file comes from" ;;
      esac
    done
    if [ "$p_importway" = "own" ]; then
      hl "What they must do: install a download when releasesigverify returns 0, or else when your own check accepts it (keep that"
      hl "until the handover is finished). Edit them, then come back here."
    else
      hl "What they must do: install a download only when releasesigverify returns 0, and not stop when a separate signature file"
      hl "is missing. Edit them, then come back here."
    fi
    if [ "$p_importway" = "own" ]; then
      echo ""
      hl "In front of your own check, for example:"
      echo ""
      hl "       if releasesigverify \"\$newcopy\" sh \"\" $kb_hashfile || <your own check>; then <install it>; else <refuse it>; fi"
      echo ""
    else callexample; fi
    if [ "$uc_calls" -eq 0 ]; then
      echo ""
      say info "$kb_hashfile doesn't call releasesigverify anywhere yet, so its update code can't use SIGMON's signature."
      return 2
    fi
    blank
    if [ "$p_importway" = "own" ]; then printf "  Do these lines accept an update with SIGMON's signature too, checked by you? (y = yes, Enter = I'll edit them): "
    else printf "  Do these lines install an update without the separate signature files, checked by you? (y = yes, Enter = I'll edit them): "; fi
    read -r a || return 2
    case "$a" in [Yy]) p_importok="1"; saveproject; say ok "Noted: $kb_hashfile is taken as ready, by your word." ;; *) return 2 ;; esac
    return 0
  fi
  updatecode
  if [ "$uc_state" = "done" ]; then
    say ok "$okmsg."
    v="$(grep '^W|' "$uc_d/all" | cut -d'|' -f2 | tr '\n' ' ')"
    [ -n "$v" ] && say info "Your old code also set: ${v% }. SIGMON's line sets the ones it understands; check the texts that use them."
    return 0
  fi
  if [ -n "$uc_checks" ]; then
    say warn "Your script's own code still decides about updates: $uc_checks."
    if [ "$p_importway" = "own" ]; then
      hl "Run this step again to let SIGMON add its line, or change it yourself so that an update is accepted as well when this"
      hl "returns 0 (keep your own check beside it until the handover is finished):"
    else
      hl "Run this step again to let SIGMON switch it over, or change it yourself so that an update is installed only when this"
      hl "returns 0:"
    fi
  else
    hl "SIGMON found no place where your script checks a downloaded update. If it does download its own updates, install one only"
    hl "when this returns 0:"
  fi
  callexample
  blank
  printf "  Does your script download its own updates? (n = no, nothing to do; Enter = yes, I'll add the check): "
  read -r a || return 2
  case "$a" in [Nn]) p_importok="1"; saveproject; say ok "Noted: nothing to connect."; return 0 ;; esac
  return 2
}

# ----------------------------------------------------------------------------------------------------------------------------
# importnote $@=files just signed records a release signed both ways whose update code no longer needs the old signatures (its version, else the date)

importnote() {
  local v
  [ "$p_import" = "1" ] || return 0
  projfacts; kbpick; updatecode
  case " $* " in *" $kb_hashfile "*) ;; *) return 0 ;; esac
  [ "$uc_state" = "done" ] || return 0
  v="$(fileversion "$p_sourcedir/$kb_hashfile")"
  [ -n "$v" ] || v="$(date +%Y-%m-%d)"
  case " $p_importsince " in *" $v "*) return 0 ;; esac
  p_importsince="${p_importsince:+$p_importsince }$v"
  saveproject
}

# ----------------------------------------------------------------------------------------------------------------------------
# tail1 $@=words prints the last one

tail1() {
  [ "$#" -gt 0 ] || return 0
  shift $(($# - 1))
  printf '%s' "$1"
}

# ----------------------------------------------------------------------------------------------------------------------------
# importcount sets im_n to the releases recorded by importnote

importcount() {
  set -- $p_importsince
  im_n=$#
}

# ----------------------------------------------------------------------------------------------------------------------------
# importstate works out the seven steps of moving the loaded project to SIGMON (im1 ... im7: done, todo, wait or na) and im_next, the first one to do

importstate() {
  local i v
  flowstate
  updatecode
  importcount
  im1="done"
  oldsigdesc
  im2="todo"
  if [ "$p_importway" = "own" ]; then im2="na"; elif [ -n "$p_oldsigs" ]; then oldkeysmissing && im2="done"; elif [ -n "$p_aftersign" ]; then im2="done"; fi
  im3="todo"; [ "$fs_tag1" = "done" ] && im3="done"
  im4="todo"; [ "$im3" = "done" ] || im4="wait"
  if [ "$kb_exact" = "1" ] && [ "$kb_chk" != "0" ]; then pf "s$kb_chkfi" sup; schsup ",$pv," "$p_method" && im4="done"; fi
  im5="wait"; if [ "$im4" = "done" ]; then im5="todo"; [ "$uc_state" = "done" ] && im5="done"; fi
  im6="wait"; im7="wait"
  if [ "$im5" = "done" ] && [ "$im2" != "todo" ]; then
    if [ "$im_n" -ge "$oldkeyreleases" ]; then im6="done"; im7="todo"; else im6="todo"; fi
  fi
  im_next=""
  for i in 2 3 4 5 6 7; do eval "v=\$im$i"; [ "$v" = "todo" ] && { im_next="$i"; break; }; done
}

# ----------------------------------------------------------------------------------------------------------------------------
# importrows prints the seven steps and what comes next

importrows() {
  local nx k v
  mnames "$p_method"; k="$ms"
  if [ "$p_importway" = "own" ]; then
    msrow 1 "$im1" "Work out how your releases are signed now" "by your own tool"
    msrow 2 "$im2" "Your old private keys" "they stay with your own tool"
    msrow 3 "$im3" "Choose the new signing method and make its keys" "$([ "$im3" = done ] && echo "$k")"
    msrow 4 "$im4" "Add SIGMON's keys and check beside your old ones" "$([ "$im4" = done ] && echo "$kb_name in $kb_file")"
    msrow 5 "$im5" "Make your update code accept SIGMON's signature too" ""
    msrow 6 "$im6" "Publish handover releases, signed with your own tool" "$im_n of $oldkeyreleases published"
    msrow 7 "$im7" "Finish: SIGMON takes over the signing" ""
    echo ""
    case "$im_next" in
      3) nx="choose how SIGMON will sign $p_name; it makes the keys" ;;
      4) nx="add SIGMON's key block and check to $kb_hashfile. Your own keys and code stay in it" ;;
      5) nx="let your update code accept SIGMON's signature too. SIGMON shows each change first" ;;
      6) nx="sign $kb_hashfile with your own tool as you do now, publish it, and show SIGMON that copy"
         [ "$im_n" -gt 0 ] && nx="do the same with your next version, or finish now with 7 if all of your users have $(tail1 $p_importsince)" ;;
      7) nx="once your users have updated, let SIGMON take over the signing" ;;
      *) nx="finish the steps above" ;;
    esac
    printf "  ${CYellow}Next:${CClear} %s.\n" "$nx"
    return 0
  fi
  msrow 1 "$im1" "Work out how your releases are signed now" "$(printf '%.60s' "${osd:-your after-signing command makes the old signatures}")"
  if [ -n "$p_oldsigs" ]; then msrow 2 "$im2" "Give SIGMON a copy of your old private keys" ""
  else msrow 2 "$im2" "Name the command that makes your old signatures" "$(printf '%.60s' "$p_aftersign")"; fi
  msrow 3 "$im3" "Choose the new signing method and make its keys" "$([ "$im3" = done ] && echo "$k")"
  msrow 4 "$im4" "Add SIGMON's keys and check beside your old ones" "$([ "$im4" = done ] && echo "$kb_name in $kb_file")"
  msrow 5 "$im5" "Make your update code use SIGMON's signature" ""
  msrow 6 "$im6" "Sign and publish releases, signed both ways" "$im_n of $oldkeyreleases signed"
  msrow 7 "$im7" "Finish: stop making the old signatures" ""
  echo ""
  case "$im_next" in
    2) nx="show SIGMON your old private keys, so it can keep making the old signatures"
       [ -n "$p_oldsigs" ] || nx="give the command that makes your old signatures; SIGMON runs it after signing" ;;
    3) nx="choose how $p_name is signed from now on; SIGMON makes the keys" ;;
    4) nx="add SIGMON's key block and check to $kb_hashfile. Your old keys and code stay in it" ;;
    5) nx="connect your update code. SIGMON shows each change first" ;;
    6) nx="sign a release and publish all of its files. Every copy out there accepts it, and checks the next one the new way"
       [ "$im_n" -gt 0 ] && nx="publish the files of $(tail1 $p_importsince) if you haven't yet, and come back with your next version" ;;
    7) nx="once your users have updated, stop making the old signatures" ;;
    *) nx="finish the steps above" ;;
  esac
  printf "  ${CYellow}Next:${CClear} %s.\n" "$nx"
}

# ----------------------------------------------------------------------------------------------------------------------------
# vimport shows where moving the loaded project to SIGMON is, and does the next step

vimport() {
  local sel rc
  im_go=0; im_ctx=1
  while true; do
    [ "$p_import" = "1" ] || { im_ctx=0; return 0; }
    importstate
    cls
    heading "Moving $p_name to SIGMON"
    if [ "$p_importway" = "own" ]; then
      hl "Copies your users have now accept only your own signature. So first comes a handover: a release or two that you still sign"
      hl "yourself, and that already hold SIGMON's keys and check. Copies made from those accept either signature, and then SIGMON"
      hl "takes over. Nobody has to reinstall. You can stop at any step; SIGMON picks up where you left off."
    else
      hl "Copies your users have now accept only the old signatures. So for a few releases SIGMON signs both ways: the old one, which"
      hl "they accept, and its own, which the new copies check from then on. Nobody has to reinstall. You can stop at any step; SIGMON"
      hl "picks up where you left off."
    fi
    echo ""
    importrows
    echo ""
    [ -n "$im_next" ] && printf "  ${CGreen}(Enter)${CClear} Do step %s now   " "$im_next"
    printf "${CGreen}(2-7)${CClear} Go to a step   ${CGreen}(p)${CClear} The project's own seven steps   ${CGreen}(c)${CClear} Cancel the move   ${CGreen}(e)${CClear} Back\n"
    blank
    printf "  Select: "
    read -r sel || { im_ctx=0; return 0; }
    [ -z "$sel" ] && sel="$im_next"
    echo ""
    rc=0
    case "$sel" in
      2) if [ "$p_importway" = "own" ]; then say info "Nothing to do here: your own tool goes on using your old private keys, and SIGMON never needs them."
         elif [ -z "$p_oldsigs" ]; then heading "The command that makes your old signatures"; askaftersign
         else heading "Your old private keys"; importoldkeys; fi ;;
      3) fstep1 ;;
      4) if [ "$im3" != done ]; then say fail "Do step 3 first: the key block holds your new public key(s)."; else importcode; fi ;;
      5) if [ "$im4" != done ]; then say fail "Do step 4 first: your update code calls the check SIGMON adds there."; else heading "Your update code"; connectcode; fi ;;
      6) if [ "$p_importway" = "own" ]; then importhandover
         elif [ "$im2" = todo ]; then say fail "Do step 2 first: without the old signatures your users' copies refuse the release."
         else
           [ "$im5" = done ] || say note "Your update code (step 5) isn't connected yet, so this release doesn't count towards the $oldkeyreleases."
           fstep7
         fi ;;
      7) importfinish; rc=$? ; [ "$rc" -eq 9 ] && { im_ctx=0; pausekey; return 0; } ;;
      [Pp]) im_ctx=0; vflow; im_ctx=1; loadproject "$p_name" || { im_ctx=0; return 0; }; continue ;;
      [Cc]) importcancel; rc=$?; [ "$rc" -eq 9 ] && { im_ctx=0; pausekey; return 0; } ;;
      [Ee]) im_ctx=0; return 0 ;;
      *) say fail "Press Enter for the next step, or choose 2 to 7, p, c or e."; continue ;;
    esac
    pausekey
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# importcode adds SIGMON's own key block and check to the script, beside the old keys

importcode() {
  if [ "$kb_exact" != "1" ]; then
    heading "SIGMON's key block"
    if [ -n "$kb_name" ]; then putkeysproject || return 1
    else insertkeyblock || return 1; fi
    flowstate
    [ -n "$kb_name" ] || return 1
  fi
  p_checkcode=""
  if [ "$kb_chk" = "0" ] || [ "$fs_tag6" != "done" ]; then fstep6; fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# retireold moves the project's old key copies to the retired folder, unless another project being moved still needs them

retireold() {
  local r recs="$p_oldsigs" me="$p_name" n d other seen=" "
  d="$(date +%Y%m%d)"
  other="$(projlistset; for n in $projlist; do [ "$n" = "$me" ] && continue; loadproject "$n" >/dev/null && [ "$p_import" = "1" ] && printf '%s ' "$p_oldsigs"; done)"
  for r in $recs; do
    oldrec "$r"
    case "$seen" in *" $or_fp "*) continue ;; esac
    seen="$seen$or_fp "
    [ -f "$or_key" ] || continue
    case "$other" in *"|$or_fp|"*) say info "SIGMON keeps its copy of your old $or_type key: another project still needs it."; continue ;; esac
    mkdir -p "$keydir/retired"
    n="$(basename "${or_key%.key}")"
    mv -f "$or_key" "$keydir/retired/$n-$d.key" && mv -f "$or_pub" "$keydir/retired/$n-$d.pub" && say ok "Old $or_type key: SIGMON's copy moved to $keydir/retired. Your own file is where it was."
    passforget "$or_fp"
  done
  rmdir "$keydir/old" 2>/dev/null
  signpassreset
}

# ----------------------------------------------------------------------------------------------------------------------------
# oldsigfiles sets osf to the old signature files SIGMON made in the loaded project's release folder

oldsigfiles() {
  local r
  osf=""
  for r in $p_oldsigs; do
    oldrec "$r"
    [ -f "$p_releasedir/$or_file$or_sfx" ] && [ -n "$(signedline "$p_releasedir/$or_file")" ] && osf="${osf:+$osf }$or_file$or_sfx"
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# oldcodelist names the functions and key lines of the old check that nothing needs any more

oldcodelist() {
  local k n x y r
  hl "Old code you can take out of $kb_hashfile when you like (nothing uses it any more):"
  while IFS='|' read -r k n x y; do
    [ "$k" = "V" ] && printf "        lines %-13s %s\n" "$x-$y" "$n()"
  done < "$uc_d/all"
  findkeyblocks "$p_sourcedir/$kb_hashfile" "" | while IFS='|' read -r k n x y r; do
    [ "$k" = "B" ] && [ "$n:$x" != "$kb_name:$kb_start" ] && printf "        lines %-13s %s\n" "$x-$y" "an old public key"
  done
  hl "Keep a check function that other code still calls: only the lines below SIGMON's in it are unused."
}

# ----------------------------------------------------------------------------------------------------------------------------
# importhandover checks a handover release the author signed with their own tool, and counts it

importhandover() {
  local d s="$kb_hashfile" v def="" f k
  heading "A handover release, signed with your own tool"
  hl "1. Raise the version number in $s, as for any release."
  hl "2. Sign it with your own tool, the way you do now. SIGMON doesn't sign this one: your users' copies wouldn't accept that."
  hl "3. Test it before you publish: let a copy of your last release update itself to it."
  [ "$im_n" -gt 0 ] && hl "   Test it from $(tail1 $p_importsince), too."
  hl "4. Publish it as usual, and show SIGMON the signed copy here. It checks that the copy holds what the handover needs."
  if [ "$im5" != "done" ]; then echo ""; say fail "Do step 5 first: a copy that doesn't accept SIGMON's signature yet can't be a handover release."; return 1; fi
  [ -n "$p_releasedir" ] && [ -f "$p_releasedir/$s" ] && def="$p_releasedir"
  d="$(askfolder "Folder with the signed copy (Enter to go back)" "$def" 1)" || return 2
  [ -f "$d/$s" ] || { say fail "$s is not in $d."; return 1; }
  [ "$d" = "$p_sourcedir" ] && say note "That is your source folder; SIGMON takes the $s there as the signed copy."
  echo ""
  embeddedkeys "$d/$s" > "$work/hoall"
  splitkeys "$work" < "$work/pkx.pem" > "$work/hon"
  k=1
  while [ "$k" -le "$(cat "$work/hon")" ]; do
    v="$(sed -n 2p "$work/k$k")"
    grep -qF -- "$v" "$work/hoall" || { say fail "That copy doesn't hold SIGMON's keys. Was it made from the $s in $p_sourcedir, after step 4?"; return 1; }
    k=$((k + 1))
  done
  say ok "It holds SIGMON's key(s)."
  updatecode "$d/$s"; v="$uc_state"; updatecode
  [ "$v" = "done" ] || { say fail "Its update code doesn't accept SIGMON's signature yet. Was it made after step 5?"; return 1; }
  say ok "Its update code accepts SIGMON's signature, beside your own."
  insidesig "$d/$s"; f=""
  for v in "$d/$s".sig* "$d/$s".asc "$d/$s".sign "$d/$s".minisig; do [ -f "$v" ] && f="${v##*/}"; done
  if [ "$is_line" -gt 0 ]; then say ok "It is signed: $is_text, line $is_line."
  elif [ -n "$f" ]; then say ok "It is signed: $f is beside it."
  else
    say warn "SIGMON sees no signature in it or beside it. Unsigned, your users' copies would refuse it."
    askyn "  Is it signed, in a way SIGMON doesn't see?" || return 1
  fi
  v="$(fileversion "$d/$s")"; [ -n "$v" ] || v="$(date +%Y-%m-%d)"
  echo ""
  case " $p_importsince " in *" $v "*) say info "$v is counted already. For the next one, raise the version number first."; return 0 ;; esac
  p_importsince="${p_importsince:+$p_importsince }$v"; saveproject; importcount
  say ok "Counted: $v is handover release $im_n of $oldkeyreleases."
  if [ "$im_n" -lt "$oldkeyreleases" ]; then
    hl "Publish it if you haven't yet. A second handover release catches users who skip one; or, once all of your users have this"
    hl "one, step 7 lets SIGMON take over right away."
  else hl "Publish it if you haven't yet. Once your users have had time to update, step 7 lets SIGMON take over."; fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# handoverfinish ends a handover: SIGMON signs from the next release on, and its signature alone decides if the author agrees; returns 9 when done

handoverfinish() {
  local f="$p_sourcedir/$kb_hashfile" n ns a
  heading "SIGMON takes over the signing of $p_name"
  if [ "$uc_state" != "done" ]; then say fail "Your update code doesn't accept SIGMON's signature yet (step 5)."; return 1; fi
  if [ "$im_n" -eq 0 ]; then
    say warn "No handover release was counted yet (step 6). Copies out there would refuse every release SIGMON signs."
  elif [ "$im_n" -lt "$oldkeyreleases" ]; then say warn "Only $im_n of $oldkeyreleases handover releases went out: $p_importsince."
  else say ok "$im_n handover releases went out: $p_importsince."; fi
  hl "From the next release on, SIGMON signs $p_name, and you no longer use your own tool for it. Anyone who has none of the"
  hl "handover releases can't update by itself any more, and has to install your script again by hand once. The longer you wait,"
  hl "the fewer they are."
  ns="$(grep -nF "$eithermark" "$f" | cut -d: -f1 | tr '\n' ' ')"; ns="${ns% }"
  if [ -n "$ns" ]; then
    echo ""
    case "$ns" in
      *' '*) hl "Your update code accepts either signature now. With these changes to lines $ns, only SIGMON's counts:" ;;
      *) hl "Your update code accepts either signature now. With this change to line $ns, only SIGMON's counts in the next release:" ;;
    esac
    echo ""
    for n in $ns; do
      sed -n "${n}p" "$f" | decideline > "$uc_d/ho$n"
      printf "    ${CRed}-   %s${CClear}\n" "$(sed -n "${n}p" "$f" | sed 's/^[[:space:]]*//' | cut -c1-124)"
      printf "    ${CGreen}+   %s${CClear}\n" "$(sed 's/^[[:space:]]*//' "$uc_d/ho$n" | cut -c1-124)"
    done
    echo ""
    hl "Keep it as it is (k) if that function also checks other files or other keys, such as a verify command in your script. Your"
    hl "old key then goes on being trusted, so keep it as safe as before."
    blank
    printf "  (y) Take over, with that change   (k) Take over, and keep accepting your own signature too   (e) Not yet: "
  else
    [ "$uc_calls" -gt 0 ] && { echo ""; hl "The lines of $kb_hashfile that you changed by hand accept either signature. After this, take your own check out of them, so"; hl "that only SIGMON's counts in the next release."; }
    blank
    printf "  (y) Take over   (e) Not yet: "
  fi
  read -r a || return 2
  echo ""
  case "$a" in
    [Yy]) uc_backup=""
          for n in $ns; do changeline "$f" "$n" "$uc_d/ho$n" "" || return 1; say ok "Line $n changed."; done ;;
    [Kk]) [ -n "$ns" ] || { say info "Nothing changed."; return 1; } ;;
    *) say info "Nothing changed: your own tool goes on signing."; return 1 ;;
  esac
  updatecode
  p_import="done"; p_importway=""; p_oldsigs=""; p_importkeep=""; p_importok=""; saveproject
  say ok "$p_name is a normal SIGMON project now. Each release: open it, press Enter to sign, publish."
  insidesig "$f"
  [ "$is_line" -gt 0 ] && say note "Your working copy still ends with a signature of your own tool (line $is_line). Take it out before you sign with SIGMON."
  case "$a" in [Yy]) [ -n "$ns" ] && { echo ""; oldcodelist; } ;; esac
  return 9
}

# ----------------------------------------------------------------------------------------------------------------------------
# importfinish ends the move: no more old signatures; it lists the old code that can come out of the script. 9 = finished

importfinish() {
  local r fl n x y k
  [ "$p_importway" = "own" ] && { handoverfinish; return $?; }
  heading "Finish moving $p_name to SIGMON"
  if [ "$uc_state" != "done" ]; then say fail "Your update code still needs the old signatures (step 5). Stopping now would leave your users unable to update."; return 1; fi
  if [ "$im_n" -lt "$oldkeyreleases" ]; then
    say warn "Only $im_n of $oldkeyreleases releases went out signed both ways."
  else say ok "$im_n releases went out signed both ways: $p_importsince."; fi
  hl "From here on SIGMON makes only its own signature. Anyone still on a copy from before the move can't update by itself any"
  hl "more, and has to install your script again by hand once. The longer you wait, the fewer they are."
  oldsigfiles; fl="$osf"
  [ -n "$fl" ] && hl "SIGMON also deletes $fl from the release folder; delete them where you publish, too."
  if [ -n "$uc_refs" ]; then
    echo ""
    hl "Before you go on, look at the lines of $kb_hashfile that still mention the old signature files: $(printf '%.200s' "$uc_refs")."
    hl "They no longer stop an update, but may show an error or an old message once the files are gone."
  fi
  echo ""
  askyn "  Stop making the old signatures now?" || { say info "Nothing changed. SIGMON keeps signing both ways."; return 1; }
  echo ""
  retireold
  for r in $fl; do rm -f "$p_releasedir/$r"; done
  if [ -z "$p_oldsigs" ] && [ -n "$p_aftersign" ]; then p_aftersign=""; say info "Your after-signing command was removed (step 4 of the project can set one again)."; fi
  p_import="done"; p_oldsigs=""; p_importkeep=""; p_importok=""; saveproject
  say ok "$p_name is a normal SIGMON project now. Each release: open it, press Enter to sign, publish."
  echo ""
  oldcodelist
  return 9
}

# ----------------------------------------------------------------------------------------------------------------------------
# importcancel stops the move; the project stays, the script isn't changed. 9 = cancelled

importcancel() {
  local r
  if [ "$p_importway" = "own" ]; then
    hl "SIGMON forgets the handover. Your script is not touched: the key block, check and line SIGMON added stay in it, and do no"
    hl "harm. Releases SIGMON signs after this are refused by copies that never had a handover release."
  else
    hl "SIGMON forgets how the old signatures are made and moves its copies of your old keys to the retired folder. Your script and"
    hl "your own key files are not touched. Releases signed after this carry only SIGMON's signature, which copies from before the"
    hl "move refuse."
  fi
  askyn "  Cancel moving $p_name to SIGMON?" || return 1
  oldsigfiles
  for r in $osf; do rm -f "$p_releasedir/$r" && say info "$r deleted from the release folder: SIGMON won't renew it."; done
  retireold
  p_import=""; p_importway=""; p_oldsigs=""; p_importkeep=""; p_importok=""; p_importsince=""; saveproject
  say ok "Cancelled. $p_name is an ordinary project now."
  return 9
}

# ----------------------------------------------------------------------------------------------------------------------------
# presignold $1=file $2=its name warns when copies made from the file couldn't accept the next release, or no old signature will be made for it

presignold() {
  local r n=0 k
  ftype "$2"; [ "$ft" = "hash" ] || return 0
  for r in $p_oldsigs; do
    oldrec "$r"
    [ "$or_file" = "$2" ] || continue
    n=$((n + 1))
    [ "$uc_state" = "done" ] && continue
    k="$(sed -n 2p "$or_pub" 2>/dev/null | tr -d '\r')"
    [ -n "$k" ] && grep -qF -- "$k" "$1" && continue
    say warn "$2: your old $or_type public key isn't in it any more, but its update code still checks the old signatures,"
    say info "so copies made from this file could accept no later release. Do step 5 of the move first, or put the old key back."
    pswarn=1
  done
  if [ "$n" -eq 0 ] && [ -z "$p_aftersign" ]; then
    say warn "$2: no old signature is made for it, so copies out there refuse this release"; pswarn=1
  elif [ "$uc_state" != "done" ]; then
    say note "$2: its update code still uses the old signatures (step 5), so this release doesn't count towards the $oldkeyreleases."
  fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# importpublish $@=files just signed says which files belong to this release, and where the move is

importpublish() {
  local f r l=""
  for f in "$@"; do
    l="${l:+$l, }$f"
    for r in $p_oldsigs; do oldrec "$r"; [ "$or_file" = "$f" ] && l="$l, $f$or_sfx"; done
  done
  hl "Publish these together: $l${p_aftersign:+, and what your after-signing command made}."
  importcount
  if [ "$uc_state" != "done" ]; then hl "This release doesn't count towards the $oldkeyreleases yet: connect your update code first (step 5 of the move)."
  elif [ "$im_n" -lt "$oldkeyreleases" ]; then hl "Signed both ways so far: $im_n of $oldkeyreleases releases. Come back here with your next version."
  else hl "Signed both ways: $im_n releases. Once your users have had time to update, step 7 of the move stops the old signatures."; fi
  echo ""
}

# ----------------------------------------------------------------------------------------------------------------------------
# signedalready sets sa_sig to the first signature file beside one of the loaded project's files, in its source or release folder

signedalready() {
  local f d s
  for d in "$p_releasedir" "$p_sourcedir"; do
    [ -n "$d" ] || continue
    for f in $p_files; do
      for s in sig sig2 asc sign minisig; do [ -f "$d/$f.$s" ] && { sa_sig="$f.$s"; sa_dir="$d"; return 0; }; done
    done
  done
  return 1
}

# ----------------------------------------------------------------------------------------------------------------------------
# importoffer asks whether to move the loaded project, which is signed already, to SIGMON step by step; 0 = yes, and it has begun

importoffer() {
  local f s=""
  [ -n "$p_import" ] && return 1
  if signedalready; then
    echo ""
    say note "$sa_sig is in $sa_dir, so it looks like you sign this script already, with another tool."
    hl "Then copies your users have now accept only those signatures. SIGMON can move the script over step by step, so that every"
    hl "copy keeps updating: it goes on making the old signatures for a few releases, beside its own."
  else
    for f in $p_files; do ftype "$f"; [ "$ft" = "hash" ] && s="$f"; done
    [ -n "$s" ] && [ -z "$p_keyblock" ] && ! grep -q '^releasesigverify()' "$p_sourcedir/$s" 2>/dev/null && hasowncheck "$p_sourcedir/$s" || return 1
    echo ""
    say note "$s checks signatures with code of its own, so it looks like you sign it already, with another tool."
    hl "Then copies your users have now accept only those signatures. SIGMON can move the script over step by step, so that every"
    hl "copy keeps updating. Answer n if that code checks something else, or if you don't sign the script yet."
  fi
  askyn "  Move it to SIGMON step by step?" || return 1
  importbegin
}

# ----------------------------------------------------------------------------------------------------------------------------
# importversion offers to add the script's version variable to the names SIGMON looks for, when it finds no version

importversion() {
  local f="$p_sourcedir/$1" n
  [ -z "$(fileversion "$f")" ] || return 0
  n="$(sed -n 's/^\(readonly \|export \|declare -r \)\{0,1\} *\([A-Za-z_][A-Za-z0-9_]*[Vv][Ee][Rr][A-Za-z0-9_]*\)=["'\'']\{0,1\}v\{0,1\}[0-9][0-9]*\.[0-9].*/\2/p' "$f" | head -n 1)"
  [ -n "$n" ] || return 0
  echo ""
  hl "$1 keeps its version in $n, a name SIGMON doesn't look for yet."
  hl "With it, SIGMON writes the version into each signature, and warns when a file is older than your last release."
  askyn "  Add $n to the version names (Tools, Settings, 6)?" || return 0
  vernames="${vernames:+$vernames }$n"; savecfg
  say ok "$1 is version $(fileversion "$f")."
}

# ----------------------------------------------------------------------------------------------------------------------------
# importreport prints what learnsigs found: each signature file, the key that made it and what it signs

importreport() {
  local r w
  echo ""
  for r in $ls_recs; do
    oldrec "$r"
    case "$or_what" in file) w="signs the file itself" ;; digest) w="signs the file's SHA-256" ;; *) w="signs the file's SHA-256, written as text" ;; esac
    say ok "$or_file$or_sfx: $or_type, key $(printf '%.16s' "$or_fp")..., $w"
  done
  for r in $ls_unk; do say warn "$r: SIGMON can't tell how this one was made"; done
}

# ----------------------------------------------------------------------------------------------------------------------------
# insidesig $1=file looks for a signature inside it, in any form: is_line is the line it starts at (0 for none), is_text what stands there

insidesig() {
  local r
  r="$(awk '
    { l = $0; sub(/\r$/, "", l); u = toupper(l) }
    u ~ /BEGIN PUBLIC KEY/ { k = 1 }
    k { if (u ~ /END PUBLIC KEY/) k = 0; next }
    u ~ /^[^A-Z0-9_"$\/^\047]*BEGIN[^A-Z].*SIG(NATURE|NED|[^N]|$)/ { a = NR; t = l; next }
    u ~ /^[ \t]*(#|;|<!--)/ || u ~ /^[A-Z_]*SIG[A-Z_]*=/ {
      n = split(l, w, /[ \t:="<>,#\047]+/)
      for (i = 1; i <= n; i++) if (length(w[i]) >= 64 && w[i] ~ /^[A-Za-z0-9+\/_-]+$/ && w[i] ~ /[0-9]/ && w[i] ~ /[A-Za-z]/) { b = NR; t2 = l; break }
    }
    END { if (a) print a "|" t; else if (b) print b "|" t2; else print "0|" }' "$1" 2>/dev/null)"
  is_line="${r%%|*}"; is_text="${r#*|}"
  is_line="${is_line:-0}"
  is_text="$(printf '%s' "$is_text" | sed 's/^[[:space:]]*//' | cut -c1-50)"
}

# ----------------------------------------------------------------------------------------------------------------------------
# importinside $1=folder $2=script decides what to do when there are no signature files: 3 hand over, 4 another folder, 1 an ordinary project, 2 stop

importinside() {
  local own=0 same=0 a c e0="" e1="" e2="" e3=""
  insidesig "$1/$2"
  hasowncheck "$1/$2" && own=1
  [ "$is_line" -gt 0 ] && grep -q '^releasesigverify()' "$1/$2" && same=1
  if [ "$is_line" -gt 0 ]; then
    say ok "$2 has a signature inside it, at line $is_line: $is_text"
  else
    say warn "There is no signature file beside $2 in $1, and SIGMON sees no signature inside it either."
  fi
  for c in sha256 sha512 sha1 md5; do
    [ -f "$1/$2.$c" ] || continue
    say note "$2.$c is a checksum of the file, not a signature. Signing changes the file, so make it from the signed copy: an"
    hl "      after-signing command (step 4 of the project) can do that."
  done
  if [ "$same" = "1" ]; then
    e0=" (recommended)"; own=1
    say info "The script checks it with the check SIGMON uses, so that copy was most likely changed after it was signed. Choose 1, and give"
    say info "a folder with the script exactly as your users download it."
  elif [ "$own" = "1" ]; then
    e3=" (recommended)"
    say info "The script checks signatures with code of its own, so copies your users have accept only releases signed your way."
    echo ""
    hl "Two signatures inside one file usually break each other, so SIGMON doesn't sign beside yours. It can take over by a handover:"
    hl "you sign one or two more releases yourself, as you do now, and those already hold SIGMON's keys and check. Copies made from"
    hl "them accept either signature, and then SIGMON signs. Nobody has to reinstall, and your old private key stays with you."
    [ "$is_line" -gt 0 ] || { echo ""; hl "If you publish signature files (such as $2.sig), choose 1 and give a folder that has them beside the script."; }
  elif [ "$is_line" -gt 0 ]; then
    e2=" (recommended)"
    echo ""
    hl "SIGMON sees no code in the script that checks it. If there is none, copies out there accept an update however it is signed,"
    hl "and SIGMON can sign from the next release on (2). If your script does check it, in a way SIGMON doesn't see, choose 3: a"
    hl "release or two that you still sign yourself, and that already hold SIGMON's keys and check."
  else e1="It isn't signed yet: make it an ordinary project, and SIGMON signs from the next release on"; fi
  while true; do
    echo ""
    printf "    ${CGreen}(1)${CClear} %s\n" "Try another folder: the files as you published them$e0"
    printf "    ${CGreen}(2)${CClear} %s\n" "${e1:-Make it an ordinary project: SIGMON signs from the next release on$e2}"
    printf "    ${CGreen}(3)${CClear} %s\n" "Hand over from your own tool to SIGMON, step by step$e3"
    printf "    ${CGreen}(e)${CClear} Stop\n"
    blank
    printf "  Select: "
    read -r a || return 2
    case "$a" in
      1) return 4 ;;
      2) if [ "$own" = "1" ]; then
           echo ""
           say warn "Copies your users have now would refuse every release SIGMON signs, and they would have to install by hand."
           askyn "  Make it an ordinary project anyway?" || continue
         fi
         saveproject; say ok "$p_name is an ordinary project: its seven steps come next."; return 1 ;;
      3) return 3 ;;
      [Ee]) return 2 ;;
      *) say fail "Choose 1, 2, 3 or e." ;;
    esac
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# importbegin works out how the loaded project's releases are signed now, and starts its move to SIGMON; 0 = begun, 1 = not, 2 = stopped

importbegin() {
  local d def="" f s="" a way=""
  for f in $p_files; do ftype "$f"; [ "$ft" = "hash" ] && { s="$f"; break; }; done
  [ -n "$s" ] || { say fail "$p_name has no .sh script, so there is no update code to move."; return 1; }
  heading "1. How your releases are signed now"
  hl "SIGMON reads your last published release: the script exactly as your users download it, and its signature file(s) beside it"
  hl "(such as $s.sig). When the signature is inside the script, the script alone will do. SIGMON only reads that folder."
  hl "If your working copy has changed since then, use a folder with the files as published (download them again if needed)."
  signedalready && def="$sa_dir"
  while true; do
    d="$(askfolder "Folder with your last published release" "$def" 1)" || return 2
    def=""
    [ -f "$d/$s" ] || { say fail "$s is not in $d."; continue; }
    ls_recs=""; ls_unk=""; ls_n=0
    for f in $p_files; do learnsigs "$f" "$d"; done
    importreport
    if [ "$ls_n" -eq 0 ]; then
      sigparts "$d/$s"
      if [ "$?" -eq 0 ]; then importembedded "$d" "$s"; a=$?; [ "$a" -eq 5 ] || return "$a"; fi
      importinside "$d" "$s"; a=$?
      case "$a" in 3) way="own"; break ;; 4) continue ;; *) return "$a" ;; esac
    fi
    [ -z "$ls_unk" ] && break
    echo ""
    hl "Either the script there changed after it was signed, or the public key isn't in the script or beside it (a .pub file), or a"
    hl "tool such as gpg or minisign made the signature."
    blank
    printf "  (1) Try another folder   (2) Go on: a command of mine makes the signature(s) SIGMON can't   (e) Stop: "
    read -r a || return 2
    case "$a" in 1) continue ;; 2) askaftersign; break ;; *) return 2 ;; esac
  done
  if [ -z "$p_releasedir" ]; then
    echo ""
    if [ "$way" = "own" ]; then hl "Where SIGMON will write the signed files you publish, once it has taken over. Your working copy stays as it is."
    else hl "Where SIGMON writes the signed files you publish, each time you sign. Your working copy stays as it is."; fi
    a="$(askfolder "Release folder" "$p_sourcedir/release" 0)" || return 2
    [ "$a" = "$p_sourcedir" ] && { say fail "The release folder must differ from the source folder, so working copies stay unsigned."; return 1; }
    p_releasedir="$a"
  fi
  importversion "$s"
  p_oldsigs="$ls_recs"; p_import="1"; p_importway="$way"; p_importsince=""; p_importok=""; p_importkeep=""
  case "$p_checkcode" in skip) p_checkcode="" ;; esac
  projfacts; kbpick; [ "$kb_exact" = "1" ] || p_keyblock=""
  saveproject || return 1
  echo ""
  if [ "$way" = "own" ]; then say ok "The handover is set up. The next screen shows the steps from here; start each with Enter."
  else say ok "SIGMON knows how your releases are signed. The next screen shows the steps from here; start each with Enter."; fi
  im_go=1
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# importembedded $1=folder $2=script handles releases whose signature is inside the file in SIGMON's form: SIGMON takes over the same key(s)

importembedded() {
  local k r t m miss="" clash="" recs="" keys="$work/ie.pem"
  { embeddedkeys "$1/$2"; for k in "$1"/*.pub; do [ -f "$k" ] && tr -d '\r' < "$k"; done; } > "$keys"
  verifyfile "$1/$2" hash "$keys"
  if [ "$?" -ne 0 ]; then
    say info "Its signature stands between the same marker lines SIGMON uses, but it isn't one SIGMON makes: it was made another way, or"
    say info "that copy was changed after it was signed (then choose 1 below, and give the files as you published them)."
    return 5
  fi
  say ok "Your releases already carry their signature inside the file, in the form SIGMON makes. Nothing changes for your users:"
  say info "SIGMON signs with the same key(s) and your copies go on accepting it. It only needs your private key(s)."
  for m in $vmethod $vpqmethod; do
    mkeyinfo "$m"; mnames "$m"
    if [ "$m" = "$vmethod" ]; then r="$vfp"; else r="$vpqfp"; fi
    if [ "$mfp" = "$r" ]; then say ok "$ms key $mfps...: SIGMON has it already."
    elif [ -f "$mk" ] || [ -f "$mp" ]; then clash="$ms"
    else recs="${recs:+$recs }$2||$r|raw|raw|file|$(printf '%s' "$ms" | tr ' ' '_')"; miss="${miss:+$miss }$m"; fi
  done
  if [ -n "$clash" ]; then
    say warn "Your key set $keyname already holds another $clash key, and one key per type serves all of your projects."
    hl "Either use a key set of its own for this script (put its key files in the key folder under another name, then Tools, Settings,"
    hl "2), or sign one more release with your old tool that carries SIGMON's key block, and let SIGMON sign from then on."
    saveproject; return 1
  fi
  if [ -n "$recs" ]; then
    p_oldsigs="$recs"
    echo ""
    im_own=1; importoldkeys; t=$?; im_own=0
    if [ "$t" -ne 0 ]; then p_oldsigs=""; saveproject; return "$t"; fi
    for r in $recs; do
      oldrec "$r"
      m="${miss%% *}"; miss="${miss#* }"
      mkeypaths "$m"
      mv -f "$or_key" "$mk" && mv -f "$or_pub" "$mp" || { say fail "Could not write $mk."; p_oldsigs=""; return 1; }
      say ok "$or_type key: it is now SIGMON's ${mk##*/}, encrypted. Your own file is where it was."
    done
    rmdir "$keydir/old" 2>/dev/null
    p_oldsigs=""
    keycachereset
  fi
  p_method="$(schjoin "$vmethod" "$vpqmethod")"; p_import=""
  importversion "$2"
  saveproject
  echo ""
  say ok "$p_name is an ordinary SIGMON project, signing with $(mshort "$p_method"). Its remaining steps come next."
  return 1
}

# ----------------------------------------------------------------------------------------------------------------------------
# importnew asks for a script that is already signed, makes a project for it (or uses the one it has), and starts its move to SIGMON

importnew() {
  local v d b n page list i
  newproject
  heading "Import a script you already sign"
  hl "For a script you publish now with signatures of another tool, or of your own making. SIGMON takes it over step by step:"
  echo ""
  hl "  - it works out how your releases are signed: with signature files beside the script, or a signature inside it"
  hl "  - it makes your new keys, and adds its key block and check to the script beside the old ones, without removing anything"
  hl "  - it connects your script's own update code to that check, showing you every line before it changes"
  hl "  - signature files: it takes in your old keys and signs a few releases both ways, so that every copy keeps updating"
  hl "  - a signature inside: you sign one or two more releases with your own tool, then SIGMON takes over"
  echo ""
  hl "Have ready: your working copy of the script, your last published release, and for signature files your private keys."
  hl "Nothing is changed until you say yes, every changed script is backed up first, and you can stop and go on later."
  blank
  printf "  Your working copy of the script, the .sh file you edit (Enter to go back): "
  read -r v || return 2
  v="${v#\"}"; v="${v%\"}"
  [ -n "$v" ] || return 2
  v="$(normpath "$v")"
  case "$v" in [A-Za-z]:*'\'*) winpathfail "$v"; return 1 ;; esac
  safetext "$v" || { safewhy "$?" "file name"; return 1; }
  [ -d "$v" ] && { say fail "$v is a folder. Type the script's own path, for example $v/myscript.sh."; return 1; }
  [ -f "$v" ] || { say fail "$v not found."; return 1; }
  ftype "$v"; [ "$ft" = "hash" ] || { say fail "${v##*/} is not a .sh script. Give the script; its web page comes next."; return 1; }
  d="$(cd "$(dirname "$v")" && pwd)"; b="${v##*/}"
  case "$b" in *' '*) say fail "SIGMON can't sign a file with a space in its name."; return 1 ;; esac
  crlfrefuse "$d/$b" && return 1
  projlistset
  for n in $projlist; do
    loadproject "$n" >/dev/null || continue
    [ "$p_sourcedir" = "$d" ] || continue
    case " $p_files " in *" $b "*) ;; *) continue ;; esac
    echo ""
    if [ "$p_import" = "1" ]; then say info "$b is being moved already, as project $p_name."; im_go=1; return 0; fi
    askyn "  Your project $p_name holds this script. Move that project?" || return 2
    importbegin; return $?
  done
  newproject
  n="${b%.*}"
  checkname "$n" || n="$(printf '%s' "$n" | tr -cd 'A-Za-z0-9._-')"
  blank
  printf "  Name for it in SIGMON [%s]: " "$n"
  read -r v || return 2
  [ -n "$v" ] || v="$n"
  checkname "$v" || { say fail "Use letters, digits, dot, dash and underscore only."; return 1; }
  if findproject "$v"; then say fail "A project named $fp already exists."; return 1; fi
  p_name="$v"; p_sourcedir="$d"; p_files="$b"; p_method="ask"
  list=""
  for n in $(candidates "$d"); do ftype "$n"; [ "$ft" = "html" ] && list="${list:+$list }$n"; done
  if [ -n "$list" ]; then
    echo ""
    i=0
    for n in $list; do i=$((i + 1)); printf "    ${CGreen}(%d)${CClear} %s\n" "$i" "$n"; done
    blank
    printf "  Its web page, if you publish and sign one with it (%s, Enter for none): " "$([ "$i" -eq 1 ] && echo 1 || echo "1-$i")"
    read -r page || return 2
    case "$page" in
      '') ;;
      *[!0-9]*) say fail "Pick a number, or press Enter for none."; return 1 ;;
      *) n="$(echo $list | tr ' ' '\n' | sed -n "${page}p")"; [ -n "$n" ] || { say fail "There is no page number $page."; return 1; }; p_files="$b $n" ;;
    esac
  fi
  importbegin
}

# ----------------------------------------------------------------------------------------------------------------------------
# openproject opens the loaded project: its move to SIGMON while one is under way, else its seven steps

openproject() {
  if [ "$p_import" = "1" ]; then vimport; else vflow; fi
}

# ===== Signing =====

# ----------------------------------------------------------------------------------------------------------------------------
# presignfile $1=file $2=label $3=last signed copy $4=key block (blank = find one) $5=key type $6=post-quantum key type or empty: psbad=1 on a failure, pswarn=1 on a warning

presignfile() {
  local f="$1" n="$2" rel="$3" kb="$4" m="$5" q="$6" t chk v rv k kn
  if [ ! -f "$f" ]; then say fail "$n: not found"; psbad=1; return; fi
  ftype "$f"; t="$ft"
  if [ "$t" = "none" ]; then say fail "$n: $typesonly"; psbad=1; return; fi
  if ! tr -d '\000' < "$f" | cmp -s - "$f"; then say fail "$n: holds binary data; SIGMON signs text files only"; psbad=1; return; fi
  if [ "$(tr -dc '\r' < "$f" | wc -c)" -ne 0 ]; then say fail "$n: has CRLF line endings; convert to LF first"; psbad=1; else say ok "$n: LF line endings"; fi
  sigparts "$f" "$t"
  if [ "$?" -eq 1 ]; then
    say fail "$n: line $sp_bad is a signature marker line, but what follows it is not a complete signature at the end of the file"
    say info "Signing would cut the file at that line. Change the line (for example, build it from two strings), or remove a"
    say info "damaged old signature by hand, then sign again."
    psbad=1
  fi
  chk="$(syntaxcmd "$f")"
  if [ -n "$chk" ]; then
    if $chk "$f" >/dev/null 2>&1; then say ok "$n: $chk"; else say fail "$n: $chk reports a syntax error"; psbad=1; fi
  fi
  vernote "$f" "$n"
  if [ "$t" = "hash" ]; then
    for k in $m $q; do
      mkeypaths "$k"; mnames "$k"
      findkeyblocks "$f" "$(cat "$mp" 2>/dev/null)" > "$work/pfk"
      v="$(awk -F'|' -v kb="$kb" '$1 == "B" { c++; if (!f) f = $0; if ($2 == kb) n = $0 } END { if (n != "") print n; else if (c == 1) print f }' "$work/pfk")"
      [ -n "$v" ] || continue
      kn="$(echo "$v" | cut -d'|' -f2)"
      if [ "$(echo "$v" | cut -d'|' -f6)" = "1" ]; then say ok "$n: its $kn block holds your current $ms key"
      else say fail "$n: its $kn block does not hold your current $ms key (step 5 of the project's release, or -putkey, writes it)"; psbad=1; fi
    done
    if grep -q '^releasesigverify()' "$f"; then
      for k in $m $q; do
        checksupports "$f" "$k" && continue
        say warn "$n: its update check (releasesigverify) can't verify $(mshort "$k") signatures"
        pswarn=1
      done
    fi
  fi
  mkeypaths "${m:-$q}"
  [ -f "$rel" ] || return 0
  v="$(fileversion "$f")"; rv="$(fileversion "$rel")"
  if [ -n "$v" ] && [ -n "$rv" ] && [ "$(vercmp "$v" "$rv")" -lt 0 ]; then
    say warn "$n: v$v is older than the last signed copy v$rv"
  fi
  if [ "$t" = "hash" ] && grep -q "^$sigbegin\$" "$rel" && [ -n "$(embeddedkeys "$rel")" ] && ! haskey "$rel" "$mp"; then
    say warn "$n: users of the last signed copy${rv:+ (v$rv)} don't hold this key and will refuse the update. Ship the key first (Change a key, k, or the method switch in step 1)."
    pswarn=1
  fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# signone $1=source $2=output $3=label $4=ECDSA/RSA key type or empty $5=post-quantum key type or empty signs (post-quantum section first), verifies, tamper-tests and writes one file: 0 PASS, 1 FAIL

signone() {
  local src="$1" out="$2" n="$3" m="$4" q="$5" t d tmp now v sl chk rc pass="" qpass mkc="" mpc="" tag="" last hfp hpq kept bad hdr
  if [ -n "$m" ]; then
    mkeypaths "$m"; mkc="$mk"; mpc="$mp"
    eval "pass=\${signpass_$m:-}"
  fi
  ftype "$src"; t="$ft"
  mkwork
  d="$work/s.$$"
  rm -rf "$d"; mkdir -p "$d"
  tmp="$d/signed"
  if ! stripsig "$src" "$d/body"; then say fail "$n: its old signature is damaged or not at the end of the file; nothing was signed"; rm -rf "$d"; return 1; fi
  kept="$(grep -c '' "$d/body")"
  bad="$(droppedline "$src" "$kept")"
  if [ -n "$bad" ]; then say fail "$n: signing would drop line $bad, which is not part of an old signature; nothing was signed"; rm -rf "$d"; return 1; fi
  bad=$(($(grep -c '' "$src") - kept))
  [ "$bad" -gt 0 ] && say ok "$n: its old signature ($bad lines from line $((kept + 1))) was taken off first"
  [ -s "$d/body" ] && [ -n "$(tail -c 1 "$d/body")" ] && echo "" >> "$d/body"
  cp "$d/body" "$d/content"
  now="$(date -u +'%Y-%m-%d %H:%M:%S')"
  v="$(fileversion "$src")"
  sl="$now UTC${v:+ (v$v)}"
  hdr="$sighdrver${sigproj:+ project=$sigproj} file=$(basename "$out")${v:+ version=$v}"
  [ -n "$m" ] && hdr="$hdr sig=$(malg "$m") key=sha256:$(pubfingerprint "$mpc")"
  if [ -n "$q" ]; then mkeypaths "$q"; hdr="$hdr pq=$(mpqtag "$q") pqkey=sha256:$(pubfingerprint "$mp")"; fi
  if [ "$t" = "html" ]; then printf '<!-- Signature: %s -->\n<!-- Signed: %s -->\n' "$hdr" "$sl" >> "$d/body"
  else printf '#Signature: %s\n#Signed: %s\n' "$hdr" "$sl" >> "$d/body"; fi
  : > "$d/keys.pem"
  [ -n "$m" ] && tr -d '\r' < "$mpc" >> "$d/keys.pem"
  if [ -n "$q" ]; then
    mkeypaths "$q"
    eval "qpass=\${signpass_$q:-}"
    tr -d '\r' < "$mp" >> "$d/keys.pem"
    if ! printf '%s\n' "$qpass" | ossl pkeyutl -sign -rawin -inkey "$mk" -passin stdin $(msignargs "$q") -in "$d/body" -out "$d/pqsig" >/dev/null 2>&1; then
      say fail "$n: openssl could not sign with $(mshort "$q") (it needs OpenSSL 3.5 or later)"
      rm -rf "$d"; return 1
    fi
    tag="$(mpqtag "$q")"
    {
      cat "$d/body"
      [ "$t" = "html" ] && echo "<!--"
      echo "#-----BEGIN $tag SIGNATURE-----"
      ossl base64 -in "$d/pqsig" | tr -d '\r' | sed 's/^/#/'
      echo "#-----END $tag SIGNATURE-----"
      [ "$t" = "html" ] && echo "-->"
    } > "$d/body2"
    mv -f "$d/body2" "$d/body"
    say ok "$n: signed with $(mshort "$q") ($(wc -c < "$d/pqsig" | tr -d ' ') byte signature)"
  fi
  if [ -n "$m" ]; then
    if ! printf '%s\n' "$pass" | ossl dgst -"$(mdigest "$m")" -sign "$mkc" -passin stdin $(msignargs "$m") -out "$d/sig" "$d/body" >/dev/null 2>&1; then
      say fail "$n: openssl could not sign with $(mshort "$m") (ECDSA needs OpenSSL 3.2 or later, for deterministic signatures)"
      rm -rf "$d"; return 1
    fi
    {
      cat "$d/body"
      [ "$t" = "html" ] && echo "<!--"
      echo "$sigbegin"
      ossl base64 -in "$d/sig" | tr -d '\r' | sed 's/^/#/'
      echo "$sigend"
      [ "$t" = "html" ] && echo "-->"
    } > "$tmp"
    say ok "$n: signed with $(mshort "$m") ($(wc -c < "$d/sig" | tr -d ' ') byte signature, $sl)"
  else
    cp "$d/body" "$tmp"
    say ok "$n: signed with $(mshort "$q") alone ($sl)"
  fi
  verifyfile "$tmp" "$t" "$d/keys.pem"
  rc=$?
  hfp="$vfp"; hpq="$vpqfp"
  [ "$rc" -eq 0 ] && [ -n "$q" ] && [ "$vpq" != "0" ] && rc=1
  [ "$rc" -eq 0 ] && [ -n "$m" ] && [ "$vcl" != "0" ] && rc=1
  if [ "$rc" -eq 0 ] && [ -n "$m" ]; then say ok "$n: verifies with the public key$([ -n "$q" ] && echo "s") (key $(echo "$vfp" | cut -c1-16)...$([ -n "$q" ] && echo ", $(mshort "$q") key $(echo "$vpqfp" | cut -c1-16)..."))"
  elif [ "$rc" -eq 0 ]; then say ok "$n: verifies with the public key ($(mshort "$q") key $(echo "$vpqfp" | cut -c1-16)...)"
  else say fail "$n: does not verify (code $rc)"; rm -rf "$d"; return 1; fi
  chk="$(syntaxcmd "$src")"
  if [ -n "$chk" ]; then
    if $chk "$tmp" >/dev/null 2>&1; then say ok "$n: signed copy passes $chk"; else say fail "$n: signed copy fails $chk"; rm -rf "$d"; return 1; fi
  fi
  last="$sigend"; [ -z "$m" ] && last="#-----END $tag SIGNATURE-----"
  if [ "$t" = "hash" ]; then
    if [ "$(tail -n 1 "$tmp")" = "$last" ]; then say ok "$n: the signature block is the last thing in the file, as checkers require"
    else say fail "$n: something follows the signature block"; rm -rf "$d"; return 1; fi
  fi
  tampercopy "$tmp" "$d/tampered" "$t"
  verifyfile "$d/tampered" "$t" "$d/keys.pem"
  rc=$?
  if [ "$rc" -eq 1 ] && { [ -z "$m" ] || [ "$vcl" = "1" ]; } && { [ -z "$q" ] || [ "$vpq" = "1" ]; }; then
    if [ -n "$q" ] && [ -n "$m" ]; then say ok "$n: a copy with one character changed reads BAD for both signatures, as it should"
    else say ok "$n: a copy with one character changed reads BAD, as it should"; fi
  else say fail "$n: a tampered copy did not read BAD"; rm -rf "$d"; return 1; fi
  kept="$(grep -c '' "$d/content")"
  if head -n "$kept" "$tmp" | cmp -s - "$d/content"; then say ok "$n: nothing was dropped: the signed copy holds all $kept lines, then the signature"
  else say fail "$n: the signed copy does not hold the whole file"; rm -rf "$d"; return 1; fi
  mkdir -p "$(dirname "$out")"
  if ! cp "$tmp" "$out.tmp" || ! mv -f "$out.tmp" "$out"; then
    say fail "$n: could not write $out"; rm -f "$out.tmp"; rm -rf "$d"; return 1
  fi
  if ! cmp -s "$tmp" "$out"; then say fail "$n: the written copy differs from the verified one"; rm -rf "$d"; return 1; fi
  say ok "$n: written to $out"
  sl="$(signedline "$out")"; v="$(fileversion "$src")"
  [ -n "$m" ] && keyhistory "${sl%% UTC*}" "$n" "$v" "$m" "$hfp"
  [ -n "$q" ] && keyhistory "${sl%% UTC*}" "$n" "$v" "$q" "$hpq"
  rm -rf "$d"
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# signready $1=method checks that method's key exists and its folder is safe before any signing

signready() {
  needcfg || return 1
  mkeypaths "$1"
  if ! mhaskey "$1"; then say fail "No $(mshort "$1") key yet ($mk). Step 1 of a project's release makes it, or Keys (k), Add a key."; return 1; fi
  keydirsafe "$keydir"
}

# ----------------------------------------------------------------------------------------------------------------------------
# finishsign $1=failures $2=folder $3=1 when a file was signed but something after that failed prints the summary line

finishsign() {
  if [ "$1" -eq 0 ]; then
    printf "  ${InvGreen} ALL PASSED ${CClear}  Signed copies are in %s. Publish those files.\n\n" "$2"
    return 0
  fi
  if [ "$3" = "1" ]; then printf "  ${InvRed} %s FAILED ${CClear}  Do not publish: signed copies were written to %s, but what goes with them is not complete.\n\n" "$1" "$2"
  else printf "  ${InvRed} %s FAILED ${CClear}  Do not publish; the folder keeps the last good copy of each failed file.\n\n" "$1"; fi
  return 1
}

# ----------------------------------------------------------------------------------------------------------------------------
# bridgesigned succeeds when the release folder's copy holding the key block already carries every key of the switch target

bridgesigned() {
  local k
  [ -n "$kb_file" ] || return 0
  [ -f "$p_releasedir/$kb_file" ] || return 1
  for k in $(schkeys "$p_nextmethod"); do mkeypaths "$k"; haskey "$p_releasedir/$kb_file" "$mp" || return 1; done
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# switchnow makes the loaded project's switch: the new method signs, the old ECDSA/RSA key stays in the key block

switchnow() {
  local oldc
  schparts "$p_method"; oldc="$sc"
  p_oldmethod=""; p_oldsince=""
  [ -n "$oldc" ] && case " $(schkeys "$p_nextmethod") " in *" $oldc "*) ;; *) p_oldmethod="$oldc" ;; esac
  p_method="$p_nextmethod"; p_nextmethod=""; saveproject
  putkeysproject
}

# ----------------------------------------------------------------------------------------------------------------------------
# askswitch asks, while a switch is under way and a bridge release is out, whether this release is the switch; 1 = stop

askswitch() {
  local fms tms
  [ -n "$p_nextmethod" ] || return 0
  mnames "$p_method"; fms="$ms"
  mnames "$p_nextmethod"; tms="$ms"
  heading "Bridge release or switch"
  if ! bridgesigned; then
    hl "This is the first bridge release: it is signed with $fms and carries the $tms key(s). From the next release on,"
    hl "SIGMON asks each time whether that release is the switch to $tms. Until you say yes, it signs another bridge release."
    return 0
  fi
  projsignkeys
  if unattended "$ps_c" "$ps_q"; then
    hl "A switch to $tms is under way. This is signed as another bridge release, with $fms: -sign with stored passphrases"
    hl "asks nothing, so it never makes the switch. To make it, sign the release from the menu."
    return 0
  fi
  hl "A switch to $tms is under way, and the last release already carries the $tms key(s). Sign this release as"
  hl "another bridge release (n: signed with $fms, as before), or make it the switch (y: the first release signed with"
  hl "$tms)? Switch only once your users have had time to install a bridge release: copies still on a release from"
  hl "before the bridge refuse anything signed the new way."
  if [ "$kb_chk" != "0" ] && ! checksupports "$p_sourcedir/$kb_chkfile" "$p_nextmethod"; then
    say warn "The update check in $kb_chkfile can't verify $tms signatures yet (switch screen, step 3)."
  fi
  blank
  askyn "  Make this release the switch to $tms?" || { echo ""; say info "Signing another bridge release with $fms."; return 0; }
  sw_was="$p_method|$p_oldmethod|$p_oldsince"
  sw_next="$p_nextmethod"
  switchnow || { switchundo; say fail "The switch could not be made. Nothing was signed."; return 1; }
  sw_done=1
  flowstate
  echo ""
  say ok "$p_name now signs with $(mlabel "$p_method"); this release is the first signed the new way."
  [ -n "$p_oldmethod" ] && hl "The old $(mshort "$p_oldmethod") key stays in the key block; after $oldkeyreleases releases SIGMON asks you to take it out."
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# switchundo puts the loaded project back on its bridge releases when a switching release was not signed

switchundo() {
  local r="$sw_was"
  p_method="${r%%|*}"; r="${r#*|}"
  p_oldmethod="${r%%|*}"; p_oldsince="${r#*|}"; p_nextmethod="$sw_next"
  saveproject
  putkeysproject >/dev/null 2>&1
  sw_done=0
  say warn "Not signed, so the switch was not made: $p_name stays on bridge releases, and SIGMON asks again next time."
}

# ----------------------------------------------------------------------------------------------------------------------------
# signproject $@=files of the loaded project: the steps' state, pre-checks, the check command, passphrase, sign each, summary

signproject() {
  local rc v
  sw_done=0
  flowstate
  if [ "$sp_flow" != "1" ]; then heading "$p_name"; flowshow status; fi
  if [ "$fs_block" -gt 0 ]; then
    eval "v=\$fs_text$fs_firstblock"
    fsname "$fs_firstblock"
    echo ""
    say fail "Nothing was signed: step $fs_firstblock ($fsn) isn't done yet: $v."
    say info "Open $p_name from the menu (sh signing/sigmon.sh) to finish it."
    return 1
  fi
  askswitch || return 1
  signrun "$@"
  rc=$?
  [ "$rc" -ne 0 ] && [ "$sw_done" = "1" ] && switchundo
  return "$rc"
}

# ----------------------------------------------------------------------------------------------------------------------------
# signanyway $1 $2=key types $3=where in the menu asks whether to sign despite the warnings above; a run that asks nothing stops instead

signanyway() {
  if unattended "$1" "$2"; then
    echo ""
    say fail "Stopped at the warning above: your users' copies could refuse this file. Nothing was written."
    say info "The command line with stored passphrases asks nothing. To sign it anyway, use the menu ($3), which asks."
    return 1
  fi
  askyn "  Sign anyway?"
}

# ----------------------------------------------------------------------------------------------------------------------------
# signrun $@=files signs the loaded project's files with its current keys (called by signproject)

signrun() {
  local f fails=0 out rc late=0
  local psl
  if [ "$p_import$p_importway" = "1own" ]; then
    say fail "SIGMON doesn't sign $p_name yet: copies your users have refuse its signature until they have a handover release."
    say info "Sign and publish it with your own tool, then open $p_name from the menu: step 6 of its move to SIGMON. Nothing was signed."
    return 1
  fi
  if [ "$p_import" = "1" ] && ! oldkeysmissing; then
    say fail "SIGMON has no copy of your old key(s) yet, and the copies your users have refuse a release without the old signatures."
    say info "Open $p_name from the menu: step 2 of its move to SIGMON takes them in. Nothing was signed."
    return 1
  fi
  [ "$p_import" = "1" ] && updatecode
  projsignkeys
  psl="$(mshort "$(schjoin "$ps_c" "$ps_q")")"
  if [ -n "$ps_c" ]; then signready "$ps_c" || return 1; fi
  if [ -n "$ps_q" ]; then signready "$ps_q" || return 1; fi
  heading "Checking the files, signing with $psl"
  if [ -n "$p_nextmethod" ]; then
    hl "A bridge release: still signed with $(mshort "$p_method"), which copies of your last release accept, and carrying the keys of"
    hl "$(mshort "$p_nextmethod"), so the release after the switch is accepted too."
  fi
  psbad=0; pswarn=0
  for f in "$@"; do
    presignfile "$p_sourcedir/$f" "$f" "$p_releasedir/$f" "$kb_name" "$ps_c" "$ps_q"
    [ "$p_import" = "1" ] && presignold "$p_sourcedir/$f" "$f"
  done
  if [ -n "$p_checkcmd" ]; then
    out="$(cd "$p_sourcedir" && sh -c "$p_checkcmd" 2>&1)"
    rc=$?
    if [ "$rc" -eq 0 ]; then say ok "check command: ${out:-passed}"
    else say fail "check command failed (exit $rc): ${out:-no output}"; psbad=1; fi
  fi
  if [ "$psbad" -eq 1 ]; then echo ""; say fail "Fix the items above, then sign again. Nothing was written."; return 1; fi
  if [ "$pswarn" -eq 1 ]; then signanyway "$ps_c" "$ps_q" "open $p_name" || return 1; fi
  echo ""
  if [ -n "$ps_c" ]; then unlockkey "$ps_c" || { say fail "Key not unlocked. Nothing was written."; return 1; }; fi
  if [ -n "$ps_q" ]; then [ -n "$ps_c" ] && echo ""; unlockkey "$ps_q" || { say fail "Key not unlocked. Nothing was written."; return 1; }; fi
  if [ -n "$p_oldsigs" ]; then unlockolds || { say fail "Old key not unlocked. Nothing was written."; return 1; }; fi
  echo ""
  for f in "$@"; do
    sigproj="$p_name"
    if ! signone "$p_sourcedir/$f" "$p_releasedir/$f" "$f" "$ps_c" "$ps_q"; then fails=$((fails + 1))
    elif ! makeoldsigs "$p_releasedir/$f" "$f" || ! runaftersign "$f"; then fails=$((fails + 1)); late=1; fi
    echo ""
  done
  [ "$fails" -eq 0 ] && { oldkeynote; importnote "$@"; }
  finishsign "$fails" "$p_releasedir" "$late" || return 1
  [ "$p_import" = "1" ] && importpublish "$@"
  offerrewrap "$ps_c" "$ps_q"
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# signsingle $1=file $2=output folder $3=method signs one file outside any project

signsingle() {
  local f d out rc m="$3"
  f="$(normpath "$1")"
  case "$f" in [A-Za-z]:*'\'*) winpathfail "$f"; return 1 ;; esac
  [ -f "$f" ] || { say fail "$f not found."; return 1; }
  ftype "$f"; [ "$ft" = "none" ] && { say fail "$(basename "$f"): $typesonly. Nothing was written."; return 1; }
  f="$(cd "$(dirname "$f")" && pwd)/$(basename "$f")"
  d="$2"; [ -n "$d" ] || d="$(dirname "$f")/release"
  d="$(normpath "$d")"
  case "$d" in [A-Za-z]:*'\'*) winpathfail "$d"; return 1 ;; esac
  mkdir -p "$d" 2>/dev/null || { say fail "Can't create $d."; return 1; }
  d="$(cd "$d" && pwd)"
  [ "$d" = "$(dirname "$f")" ] && { say fail "Pick an output folder other than the file's own, so the working copy stays unsigned."; return 1; }
  [ -n "$m" ] || m="$(schemeswithkeys | cut -d' ' -f1)"
  [ -n "$m" ] || m="ecdsa"
  svalid "$m" || { say fail "Unknown signing method $m (use an ECDSA/RSA type, one plus a post-quantum type, or a post-quantum type: $classiclist, ecdsa384+mldsa87, $pqlist)."; return 1; }
  schparts "$m"
  if [ -n "$sc" ]; then signready "$sc" || return 1; schparts "$m"; fi
  if [ -n "$sq" ]; then signready "$sq" || return 1; schparts "$m"; fi
  out="$d/$(basename "$f")"
  heading "Checking $f, signing with $(mlabel "$m")"
  psbad=0; pswarn=0
  presignfile "$f" "$(basename "$f")" "$out" "" "$sc" "$sq"
  if [ "$psbad" -eq 1 ]; then echo ""; say fail "Fix the items above, then sign again. Nothing was written."; return 1; fi
  if [ "$pswarn" -eq 1 ]; then signanyway "$sc" "$sq" "Tools, 2" || return 1; fi
  echo ""
  if [ -n "$sc" ]; then unlockkey "$sc" || { say fail "Key not unlocked. Nothing was written."; return 1; }; fi
  if [ -n "$sq" ]; then [ -n "$sc" ] && echo ""; unlockkey "$sq" || { say fail "Key not unlocked. Nothing was written."; return 1; }; fi
  echo ""
  sigproj=""; signone "$f" "$out" "$(basename "$f")" "$sc" "$sq"
  rc=$?
  echo ""
  finishsign "$rc" "$d" || return 1
  offerrewrap "$sc" "$sq"
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# vsignfile asks for one file, the method and an output folder, then signs it

vsignfile() {
  local f d m keys
  heading "Sign a single file"
  hl "For a file that isn't part of a project. The signed copy goes to another folder; the file itself isn't changed."
  blank
  printf "  File to sign: "
  read -r f
  [ -n "$f" ] || return 1
  f="$(normpath "$f")"
  case "$f" in [A-Za-z]:*'\'*) winpathfail "$f"; return 1 ;; esac
  [ -f "$f" ] || { say fail "$f not found."; return 1; }
  keys="$(schemeswithkeys)"
  case "$keys" in
    "") say fail "No key yet. Your first project makes one (n on the main menu), or Keys (k), Add a key."; return 1 ;;
    *" "*) m="$(askmethod "$(echo "$keys" | cut -d' ' -f1)" "" "$keys")" || return 1 ;;
    *) m="$keys"; hl "Signing method: $(mlabel "$m") (the only key you have)." ;;
  esac
  blank
  printf "  Output folder [%s/release]: " "$(cd "$(dirname "$f")" && pwd)"
  read -r d
  signsingle "$f" "$d" "$m"
}

# ----------------------------------------------------------------------------------------------------------------------------
# vverify $@=files checks signed files against every public key on this PC (each method, current and next)

vverify() {
  local f t rc worst=0 keys h
  needcfg || return 1
  [ -n "$(methodswithkeys)" ] || { say fail "No public key on this PC yet."; return 1; }
  if [ "$#" -eq 0 ]; then
    heading "Verify signed files"
    hl "Checks a signed file the way a router will: the signature must match one of your public keys, and nothing"
    hl "may have changed since signing. Several files can be named, separated by spaces."
    blank
    printf "  File(s) to check: "
    read -r f
    [ -n "$f" ] || return 1
    set -- $f
  fi
  mkwork
  keys="$work/verifykeys.pem"
  everykey "$keys"
  for f in "$@"; do
    f="$(normpath "$f")"
    case "$f" in [A-Za-z]:*'\'*) winpathfail "$f"; worst=1; continue ;; esac
    if [ ! -f "$f" ]; then say fail "$f not found."; worst=1; continue; fi
    ftype "$f"; t="$ft"
    if [ "$t" = "none" ]; then say fail "$f: $typesonly"; worst=1; continue; fi
    verifyfile "$f" "$t" "$keys"
    rc=$?
    case "$rc" in
      0) if [ "$vcl" = "0" ]; then say ok "$f: signature good ($(mshort "$vmethod") key $vfp)"; fi
         if [ "$vpq" = "0" ]; then say ok "$f: post-quantum signature good ($(mshort "$vpqmethod") key $vpqfp)"
         elif [ "$vpqsec" = "1" ]; then say warn "$f: its $sp_tag signature was not checked (no $sp_tag key on this PC)"; fi
         say info "Signed: $(signedline "$f")"
         h="$(sighdr "$f")"
         if [ -n "$h" ]; then say info "Signature line: $h"; else say info "No Signature line (signed by an earlier SIGMON): it doesn't name its file"; fi ;;
      3) say fail "$f: no signature block"; worst=1 ;;
      *) say fail "$f: signature BAD (the file was changed after signing, or another key signed it)"; worst=1 ;;
    esac
  done
  return "$worst"
}


# ===== The code SIGMON adds to scripts =====

# ----------------------------------------------------------------------------------------------------------------------------
# codetemplate prints the code in parts (key, check, verify, end), each after an @@PART line, with @KB@ @KEYFN@ @VER@ @KEYS@ to fill in

codetemplate() {
  cat <<'SIGMONCODE'
@@PART key
# ===== Release signature: public key (added by SIGMON v@VER@) =====
# releasepubkeys prints this script's release public key(s); SIGMON keeps the lines between the two @KB@ lines current

releasepubkeys()
{
  cat <<'@KB@'
@KEYS@
@KB@
}
@@PART check
# ===== Release signature: update check (added by SIGMON v@VER@) =====
# releasesigverify <file> sh|asp [key file] [name] checks a downloaded copy: 0 genuine, 1 altered or signed as another file, 2 can't check here, 3 unsigned, 4 no key; install an update only on 0

relsigopensslpaths="/usr/sbin/openssl /usr/bin/openssl /opt/bin/openssl"  # where to look for openssl (any version checks ECDSA and RSA-PSS; one with ML-DSA/SLH-DSA, 3.5+, is preferred)

# -------------------------------------------------------------------------------------------------------------------------
# relsigopenssl prints the first openssl found for the release signature check

relsigopenssl()
{
  local b
  for b in $relsigopensslpaths; do
    [ -x "$b" ] && { echo "$b"; return 0; }
  done
  return 1
}

@@PART verify
# -------------------------------------------------------------------------------------------------------------------------
# releasesigverify $1=file $2=sh|asp [$3=key file] [$4=file name it must be signed as] returns 0 valid, 1 not valid, 2 can't check here, 3 no signature, 4 no key; a post-quantum key is required to match where openssl can read it

releasesigverify()
{
  local f="$1" t="$2" keys="$3" want="$4" o b n e last start d="/tmp/relsig.$$" i k kind tag kt txt dg po rc=1 h=0 clok=0 pqt=0 pb ps ok=1 hd
  relsigfp=""; relsigpqfp=""; relsigpq=0; relsigpqkind=""; relsigsigned=""; relsigerr=""; relsigfile=""; relsigproject=""
  rm -rf "$d"
  mkdir -p "$d" || { relsigerr="could not create $d"; return 1; }
  if [ -z "$keys" ]; then keys="$d/keys"; @KEYFN@ > "$keys"; fi
  grep -q '^-----BEGIN PUBLIC KEY-----$' "$keys" 2>/dev/null || { relsigerr="this copy holds no release key"; rm -rf "$d"; return 4; }
  case "$t" in asp|htm|html) h=1 ;; esac
  n="$(grep -n '^#-----BEGIN SIGNATURE-----$' "$f" 2>/dev/null | head -n 1 | cut -d: -f1)"
  last="$(grep -c '' "$f" 2>/dev/null)"
  if [ -n "$n" ]; then e=$((n - 1 - h)); else e="${last:-0}"; fi
  if [ "$h" -eq 1 ] && [ "$e" -ge 1 ]; then [ "$(sed -n "${e}p" "$f")" = "-->" ] && e=$((e - 1)) || e=0; fi
  tag=""; [ "$e" -ge 1 ] && tag="$(sed -n "${e}p" "$f" | sed -n 's/^#-----END \([A-Za-z0-9-]*\) SIGNATURE-----$/\1/p')"
  [ -n "$n" ] || [ -n "$tag" ] || { relsigerr="it has no release signature"; rm -rf "$d"; return 3; }
  o="$(relsigopenssl)" || { relsigerr="no openssl here can check it"; rm -rf "$d"; return 2; }
  for b in $relsigopensslpaths; do
    [ -x "$b" ] && "$b" list -signature-algorithms 2>/dev/null | grep -qF -- "${tag:-ML-DSA-}" && { o="$b"; break; }
  done
  relsigerr="its signature block is damaged or followed by other content"
  : > "$d/body"
  if [ -n "$n" ]; then
    start=$((n - h)); ok=0
    if [ "$start" -ge 1 ]; then
      head -n "$((start - 1))" "$f" > "$d/body"
      tail -n "+$start" "$f" > "$d/block"
      if [ "$h" -eq 1 ]; then [ "$(head -n 1 "$d/block")" = "<!--" ] && [ "$(tail -n 1 "$d/block")" = "-->" ] && sed '1d;$d' "$d/block" > "$d/inner"; else cp "$d/block" "$d/inner"; fi
      if [ -s "$d/inner" ] && ! grep -qv '^#' "$d/inner" && [ "$(tail -n 1 "$d/inner")" = "#-----END SIGNATURE-----" ] && cat "$d/body" "$d/block" | cmp -s - "$f"; then
        sed '1d;$d;s/^#//' "$d/inner" | "$o" base64 -d > "$d/sig" 2>/dev/null
        [ -s "$d/sig" ] && ok=1
      fi
    fi
  fi
  cp "$d/body" "$d/pqbody"
  if [ "$ok" -eq 1 ] && [ -n "$tag" ]; then
    ok=0
    pb="$(head -n "$e" "$f" | grep -n "^#-----BEGIN $tag SIGNATURE-----\$" | tail -n 1 | cut -d: -f1)"
    ps="${pb:-0}"
    if [ "$h" -eq 1 ]; then [ "$ps" -gt 1 ] && [ "$(sed -n "$((ps - 1))p" "$f")" = "<!--" ] && ps=$((ps - 1)) || ps=0; fi
    if [ "$ps" -ge 1 ] && ! sed -n "${pb},${e}p" "$f" | grep -qv '^#'; then
      head -n "$((ps - 1))" "$f" > "$d/pqbody"
      sed -n "$((pb + 1)),$((e - 1))p" "$f" | sed 's/^#//' | "$o" base64 -d > "$d/pqsig" 2>/dev/null
      [ -s "$d/pqsig" ] && ok=1
    fi
  fi
  if [ "$ok" -eq 1 ]; then
    awk -v d="$d" '/^-----BEGIN PUBLIC KEY-----$/ { c++ } c { print > (d "/k" c) }' "$keys"
    relsigerr="its signature does not match: it was changed after signing, or was not signed with the release key"
    for i in 1 2 3 4 5 6 7 8; do
      k="$d/k$i"
      [ -s "$k" ] || break
      txt="$("$o" pkey -pubin -in "$k" -text -noout 2>/dev/null)" || continue
      case "$txt" in
        ML-DSA-*|SLH-DSA-*) kind=pq; kt="${txt%% *}" ;;
        *Modulus*) kind=rsa ;;
        *P-384*|*secp384r1*) kind=p384 ;;
        *P-521*|*secp521r1*) kind=p521 ;;
        *) kind=ec ;;
      esac
      if [ "$kind" = "pq" ]; then
        pqt=1
        if [ "$relsigpq" != "1" ] && [ "$kt" = "$tag" ] && [ -s "$d/pqsig" ] && "$o" pkeyutl -verify -pubin -inkey "$k" -rawin -in "$d/pqbody" -sigfile "$d/pqsig" >/dev/null 2>&1; then
          relsigpq=1; relsigpqkind="$kt"
          relsigpqfp="$("$o" pkey -pubin -in "$k" -outform DER 2>/dev/null | "$o" dgst -sha256 2>/dev/null | tr -d '\r' | sed 's/.*= *//')"
        fi
        continue
      fi
      [ "$clok" -eq 1 ] || [ ! -s "$d/sig" ] && continue
      dg="sha256"; po=""
      [ "$kind" = "p384" ] && dg="sha384"
      [ "$kind" = "p521" ] && dg="sha512"
      [ "$kind" = "rsa" ] && po="-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32"
      if "$o" dgst -"$dg" -verify "$k" $po -signature "$d/sig" "$d/body" >/dev/null 2>&1; then
        clok=1
        relsigfp="$("$o" pkey -pubin -in "$k" -outform DER 2>/dev/null | "$o" dgst -sha256 2>/dev/null | tr -d '\r' | sed 's/.*= *//')"
      fi
    done
    if [ -n "$n" ] && [ "$clok" -ne 1 ]; then rc=1
    elif [ "$pqt" -eq 1 ] && [ "$relsigpq" != "1" ]; then rc=1; relsigerr="its post-quantum signature is missing or does not match"
    elif [ -z "$n" ] && [ "$relsigpq" != "1" ]; then rc=2; relsigerr="its only signature is post-quantum ($tag), which needs OpenSSL 3.5 or later"
    else rc=0; relsigerr=""; [ -n "$n" ] || relsigfp="$relsigpqfp"; fi
    if [ "$rc" -eq 0 ]; then
      relsigsigned="$(tail -n 1 "$d/pqbody" | tr -d '\r' | sed -n 's/^#Signed: \(.*\)$/\1/p; s/^<!-- Signed: \(.*\) -->$/\1/p')"
      hd="$(tail -n 2 "$d/pqbody" | head -n 1 | tr -d '\r' | sed -n 's/^#Signature: \(sigmon\/[0-9][0-9]* .*\)$/\1/p; s/^<!-- Signature: \(sigmon\/[0-9][0-9]* .*\) -->$/\1/p')"
      relsigfile="$(printf '%s\n' "$hd" | sed -n 's/.* file=\([^ ]*\).*/\1/p')"
      relsigproject="$(printf '%s\n' "$hd" | sed -n 's/.* project=\([^ ]*\).*/\1/p')"
      if [ -n "$want" ] && [ "$relsigfile" != "$want" ]; then
        rc=1; relsigerr="it was signed as $relsigfile, not $want"
        [ -n "$relsigfile" ] || relsigerr="its signature does not name the file it was signed for, so it can't be taken as $want"
      fi
    fi
    [ "$rc" -eq 0 ] || { relsigfp=""; relsigpqfp=""; relsigpq=0; relsigpqkind=""; relsigsigned=""; relsigfile=""; relsigproject=""; }
  fi
  rm -rf "$d"
  return "$rc"
}
@@PART end
# ===== Release signature: end =====
SIGMONCODE
}

# ----------------------------------------------------------------------------------------------------------------------------
# codepart $1=key|check|verify|all $2=key block name (key, all) or the function holding the key block (check, verify) prints that code

codepart() {
  local kb="" kfn="releasepubkeys"
  case "$1" in key|all) kb="$2" ;; *) kfn="${2:-releasepubkeys}" ;; esac
  mkwork
  projkeys "$work/codekeys.pem"
  codetemplate | awk -v want="$1" -v kb="$kb" -v kfn="$kfn" -v ver="$toolversion" -v kf="$work/codekeys.pem" '
    /^@@PART / { part = $2; if (part == "check" && want == "all") print ""; next }
    { ok = (want == "all") || (want == part) || (want == "check" && (part == "verify" || part == "end")) }
    !ok { next }
    $0 == "@KEYS@" { while ((getline l < kf) > 0) print l; close(kf); next }
    { gsub(/@KB@/, kb); gsub(/@KEYFN@/, kfn); gsub(/@VER@/, ver); print }'
}

# ===== Keys =====

# ----------------------------------------------------------------------------------------------------------------------------
# choosekeydir asks for the key folder, offers keys already there, and saves the settings

choosekeydir() {
  local d names cnt i n sel m have
  hl "Type the full path of the folder (e.g. C:\\Users\\you\\.signing-keys). It is created if it doesn't exist."
  d="$(askfolder "Key folder" "" 0)" || return 1
  keydirsafe "$d" || return 1
  chmod 700 "$d" 2>/dev/null
  names="$(keypairsin "$d")"
  cnt="$(printf '%s' "$names" | grep -c .)"
  keydir="$d"
  signpassreset
  if [ "$cnt" -eq 0 ]; then
    keyname="sigmon-release"
    savecfg
    say ok "Key folder set to $d. No keys there yet; your first project makes one (step 1)."
    return 0
  fi
  if [ "$cnt" -eq 1 ]; then
    n="$names"
    keyname="$n"; have=""
    for m in $methodlist; do mhaskey "$m" && have="${have:+$have, }$(mshort "$m") $(pubfingerprint "$mp" | cut -c1-16)..."; done
    if ! askyn "  Use the keys named $n there ($have)?"; then keyname="sigmon-release"; fi
  else
    i=0
    for n in $names; do i=$((i + 1)); printf "    ${CGreen}(%d)${CClear} %s\n" "$i" "$n"; done
    blank
    printf "  Keys to use (1-%d): " "$cnt"
    read -r sel
    n="$(echo "$names" | sed -n "${sel}p" 2>/dev/null)"
    [ -n "$n" ] || { say fail "No keys picked."; return 1; }
    keyname="$n"
  fi
  savecfg
  say ok "Key folder set to $d, keys named $keyname."
}

# ----------------------------------------------------------------------------------------------------------------------------
# vsetup is the first run: explains what SIGMON does and where things live, and asks for the key folder

vsetup() {
  echo ""
  printf "${InvGreen} ${CClear} ${CWhite}SIGMON v%s - first-run setup${CClear}\n" "$toolversion"
  echo ""
  hl "SIGMON signs your scripts, so that copies of them (and anyone checking them) can confirm a file really came from you"
  hl "and wasn't changed. It uses a key pair: a private key that makes signatures (kept on this PC, encrypted with a"
  hl "passphrase), and a public key that checks them (written into your scripts; safe to publish)."
  echo ""
  hl "SIGMON keeps its settings and project list in $sigmonhome. Your keys go in a folder you choose now:"
  hl "  - keep it outside any git repository or synced folder, so the private key is never published by mistake;"
  hl "  - back it up somewhere offline, such as a USB stick (Keys, Back up keys)."
  hl "If you already have a key pair from another tool, enter its folder: SIGMON offers to keep using it."
  echo ""
  choosekeydir
}

# ----------------------------------------------------------------------------------------------------------------------------
# vgenerate makes a key pair for a method that has none yet, then offers to write it into the key block of the projects using it

vgenerate() {
  local m
  needcfg || return 1
  keydirsafe "$keydir" || return 1
  heading "Make a key"
  hl "A project's first release makes the keys it needs (step 1). Use this to make a key of another type in advance."
  hl "One key pair per type serves all of your projects. Pick the family, then the level. A post-quantum key (ML-DSA or SLH-DSA)"
  hl "signs beside an ECDSA/RSA key, or alone; copies of your script check it only with OpenSSL 3.5 or later."
  echo ""
  m="$(askkeytype "$(for x in $methodlist; do mhaskey "$x" || { echo "$x"; break; }; done)" "" any)" || return 1
  mkeypaths "$m"
  if [ -f "$mk" ]; then
    say fail "You already have a $(mshort "$m") key ($mk). It is never overwritten here; use Change a key (c) to replace it."
    return 1
  fi
  echo ""
  genkeypair "$m" "$mk" "$mp" || return 1
  echo ""
  say ok "Private key: $mk (encrypted)"
  say ok "Public key:  $mp"
  printf "        Fingerprint: ${CGreen}%s${CClear}\n" "$(pubfingerprint "$mp")"
  echo ""
  hl "Next: back the key up (Keys, Back up keys) and write the fingerprint down."
  echo ""
  projlistset
  [ -n "$projlist" ] && askyn "  Write the public key into the key block of every project using $(mshort "$m") now?" && putkeysall "$m"
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# vfingerprint shows each method's public key(s) and fingerprints

vfingerprint() {
  local m any=0
  needcfg || return 1
  heading "Your public keys"
  hl "The fingerprint is a short, unique summary of a public key (the SHA-256 of the key, the value checking tools show)."
  hl "Publish it, for example in your README, so users can confirm a signature came from your key."
  for m in $methodlist; do
    mhaskey "$m" || continue
    any=1
    printf "\n  ${CWhite}%s${CClear}  %s\n\n" "$(mlabel "$m")" "$mp"
    sed 's/^/    /' "$mp"
    printf "\n    Fingerprint (SHA-256 of the DER public key): ${CGreen}%s${CClear}\n" "$(pubfingerprint "$mp")"
    if [ -f "$mnp" ]; then
      printf "    New key (waiting to take over): ${CYellow}%s${CClear}\n" "$(pubfingerprint "$mnp")"
    fi
  done
  [ "$any" -eq 1 ] || { say fail "No key yet. Your first project makes one (n on the main menu)."; return 1; }
  echo ""
}

# ----------------------------------------------------------------------------------------------------------------------------
# vbackup copies the key files to a backup folder: everything (encrypted private keys, public keys, waiting pairs) or public keys only

vbackup() {
  local d m f n=0 what
  needcfg || return 1
  [ -n "$(methodswithkeys)" ] || { say fail "No key yet."; return 1; }
  heading "Back up keys"
  hl "Copies your key files to another folder, such as a USB stick. The private keys stay encrypted with your passphrase."
  hl "Losing them means you can't sign with them again; a new key makes users' update checks start over."
  passreload
  [ -n "$storedpass" ] && hl "The passphrases SIGMON stores are in sigmon.cfg, so this backup doesn't hold them. Keep them somewhere safe yourself."
  echo ""
  printf "    ${CGreen}(1)${CClear} Everything: private and public keys, and any new key waiting to take over (a full backup)\n"
  printf "    ${CGreen}(2)${CClear} Public keys only: safe to share, for example to publish or to give a checking tool\n"
  blank
  printf "  Back up what (1-2, Enter=cancel): "
  read -r what || return 1
  case "$what" in 1|2) ;; *) say info "Nothing copied."; return 1 ;; esac
  d="$(askfolder "Backup folder" "" 0)" || return 1
  for m in $methodlist; do
    mkeypaths "$m"
    for f in "$mk" "$mp" "$mnk" "$mnp"; do
      [ -f "$f" ] || continue
      [ "$what" = "2" ] && case "$f" in *.key) continue ;; esac
      cp "$f" "$d/" && cmp -s "$f" "$d/$(basename "$f")" || { say fail "Copying $f failed."; return 1; }
      n=$((n + 1))
    done
  done
  for f in "$keydir"/old/*; do
    [ -f "$f" ] && [ "$what" = "1" ] || continue
    mkdir -p "$d/old" && cp "$f" "$d/old/" && cmp -s "$f" "$d/old/${f##*/}" || { say fail "Copying $f failed."; return 1; }
    n=$((n + 1))
  done
  if [ "$what" = "1" ]; then say ok "$n key file(s) copied to $d."; else say ok "$n public key file(s) copied to $d (no private keys)."; fi
  for m in $methodlist; do mhaskey "$m" && say info "Write down the $(mshort "$m") fingerprint too: $(pubfingerprint "$mp")"; done
  return 0
}

# ===== Keys: which are in use, their details, and their upkeep =====

# ----------------------------------------------------------------------------------------------------------------------------
# keysetfiles prints every file of the key set in use, one per line: each type's pair and waiting pair, then its retired copies

keysetfiles() {
  local m s f
  for m in $methodlist; do
    mkeypaths "$m"
    for f in "$mk" "$mp" "$mnk" "$mnp"; do [ -f "$f" ] && printf '%s\n' "$f"; done
  done
  for m in $methodlist; do
    msuffixv "$m"; s="$msx"
    for f in "$keydir/retired/$keyname$s"-[0-9]* "$keydir/retired/$keyname$s"-lost-* "$keydir/retired/$keyname$s"-cancelled-* "$keydir/retired/$keyname$s"-deleted-*; do
      [ -f "$f" ] && printf '%s\n' "$f"
    done
  done
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# keyroles $1=key type sets kr to what each project uses the key for (MYSCRIPT: signs now; OTHER: switch target), empty when none

keyroles() {
  local n r
  kr=""
  projlistset
  for n in $projlist; do
    loadproject "$n" >/dev/null 2>&1 || continue
    r=""
    schparts "$p_method"
    if [ "$sc" = "$1" ] || [ "$sq" = "$1" ]; then r="signs now"; [ "$p_import$p_importway" = "1own" ] && r="signs after the handover"
    elif [ -n "$p_nextmethod" ]; then projsignkeys; [ "$ps_q" = "$1" ] && r="signs the bridge releases"; fi
    if [ -n "$p_nextmethod" ]; then
      schparts "$p_nextmethod"
      { [ "$sc" = "$1" ] || [ "$sq" = "$1" ]; } && r="${r:+$r, }switch target"
    fi
    [ "$p_oldmethod" = "$1" ] && r="${r:+$r, }old key kept in the key block"
    [ -n "$r" ] && kr="${kr:+$kr; }$n: $r"
  done
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# keyhistory $1=date $2=file $3=version $4=key type $5=fingerprint adds a signed file to the signing history

keyhistory() {
  [ -n "$5" ] || return 0
  mkdir -p "$sigmonhome" 2>/dev/null || return 0
  printf '%s|%s|%s|%s|%s|%s\n' "$1" "$sigproj" "$2" "$3" "$4" "$5" >> "$historyfile"
}

# ----------------------------------------------------------------------------------------------------------------------------
# lskname $1=fingerprint sets lk to the variable holding that key's newest signing (lsk_ and its first 16 hex digits); fails for anything else

lskname() {
  local h="${1%"${1#????????????????}"}"
  lk=""
  case "$h" in ''|*[!0-9A-Fa-f]*) return 1 ;; esac
  lk="lsk_$h"
}

# ----------------------------------------------------------------------------------------------------------------------------
# keysignote $1=fingerprint $2=date $3=what keeps the newest signing seen for that key in lsk_<start of its fingerprint>

keysignote() {
  local o
  [ -n "$1" ] && [ -n "$2" ] || return 0
  lskname "$1" || return 0
  eval "o=\${$lk:-}"
  if [ -z "$o" ] || [ "x$2" \> "x${o%%|*}" ]; then eval "$lk=\"\$2|\$3\""; fi
  case " $lskeys " in *" $lk "*) ;; *) lskeys="$lskeys $lk" ;; esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# keysigscan sets each key's newest signing (lsk_<fingerprint>: date|what) from the history and from every release copy checked with every key; a copy checked before is read from keyscanfile

keysigscan() {
  local k d n f v t sl kt fp ks pth hdr="" old="" new="" key rest crc size cname
  for k in $lskeys; do unset "$k"; done
  lskeys=""
  if [ -f "$historyfile" ]; then
    while IFS='|' read -r d n f v kt fp; do keysignote "$fp" "$d" "${n:+$n, }$f${v:+ v$v}"; done < "$historyfile"
  fi
  mkwork
  ks="$work/everykey.pem"
  everykey "$ks"
  [ -s "$ks" ] || return 0
  : > "$work/kscan.list"
  set -- "$ks"
  projlistset
  for n in $projlist; do
    loadproject "$n" >/dev/null 2>&1 || continue
    [ -n "$p_releasedir" ] || continue
    for f in $p_files; do
      [ -f "$p_releasedir/$f" ] || continue
      ftype "$f"; [ "$ft" = "none" ] && continue
      printf '%s|%s|%s\n' "$n" "$ft" "$p_releasedir/$f" >> "$work/kscan.list"
      set -- "$@" "$p_releasedir/$f"
    done
  done
  [ "$#" -gt 1 ] || return 0
  cksum "$@" > "$work/kscan.ck" 2>/dev/null
  exec 3< "$work/kscan.ck"
  if read -r crc size cname <&3 && [ "$cname" = "$ks" ]; then
    hdr="keyscan 1 $toolversion $crc $size $opensslbin"
    if [ -f "$keyscanfile" ]; then
      { IFS= read -r k; if [ "$k" = "$hdr" ]; then while IFS= read -r k; do old="$old$nl$k"; done; fi; } < "$keyscanfile"
    fi
  fi
  while IFS='|' read -r n t pth <&4; do
    key=""
    if [ -n "$hdr" ]; then
      if read -r crc size cname <&3 && [ "$cname" = "$pth" ]; then key="$crc.$size.$t"; else hdr=""; fi
    fi
    rest=""
    [ -n "$key" ] && case "$old$nl" in *"$nl$key|"*) rest="${old#*"$nl$key|"}"; rest="${rest%%"$nl"*}" ;; esac
    if [ -n "$rest" ]; then
      sl="${rest%%|*}"; rest="${rest#*|}"; vcl="${rest%%|*}"; rest="${rest#*|}"
      vfp="${rest%%|*}"; rest="${rest#*|}"; vpq="${rest%%|*}"; vpqfp="${rest#*|}"
      case "$vcl$vpq|$vfp$vpqfp" in [012][012]\|*[!0-9a-f]*|[!012]*|?[!012]*) rest="" ;; esac
    fi
    if [ -z "$rest" ]; then
      sl="$(signedline "$pth")"; vcl=2; vfp=""; vpq=2; vpqfp=""
      [ -n "$sl" ] && verifyfile "$pth" "$t" "$ks" < /dev/null > /dev/null 2>&1
    fi
    if [ -n "$key" ]; then
      case "$sl" in
        *"|"*) ;;
        *) case "$new$nl" in *"$nl$key|"*) ;; *) new="$new$nl$key|$sl|$vcl|$vfp|$vpq|$vpqfp" ;; esac ;;
      esac
    fi
    [ -n "$sl" ] || continue
    f="${pth##*/}"; d="${sl%% UTC*}"; v=""
    case "$sl" in *"(v"*) v="${sl##*(v}"; v="${v%)}" ;; esac
    [ "$vcl" = "0" ] && keysignote "$vfp" "$d" "$n, $f${v:+ v$v}"
    [ "$vpq" = "0" ] && keysignote "$vpqfp" "$d" "$n, $f${v:+ v$v}"
  done 4< "$work/kscan.list"
  exec 3<&-
  if [ -n "$hdr" ] && [ "$new" != "$old" ]; then
    { printf '%s\n' "$hdr"; [ -n "$new" ] && printf '%s\n' "${new#"$nl"}"; } > "$keyscanfile.$$" 2>/dev/null &&
      mv -f "$keyscanfile.$$" "$keyscanfile" 2>/dev/null || rm -f "$keyscanfile.$$" 2>/dev/null
  fi
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# keyrow $1=number $2=key type prints one key's entry: type, strength and date made, fingerprint, files, last signing and its use

keyrow() {
  local m="$2" kd b enc k v
  mkeyinfo "$m"; mnames "$m"; msecbits "$m" > /dev/null
  kd="$(date -r "$mk" +'%b %d %Y' 2>/dev/null)"
  b="${mk##*/}"; b="${b%.key}"
  if head -n 1 "$mk" 2>/dev/null | grep -q 'ENCRYPTED'; then enc="encrypted"; else enc="${CYellow}NOT encrypted${CClear}"; fi
  printf "    ${CGreen}(%s)${CClear} ${CWhite}%-22s${CClear} %-46s made %s\n" "$1" "$ms" "${msb:+$msb-bit security}${mcat:+, NIST category $mcat}" "${kd:-?}"
  printf "        ${CDkGray}fingerprint ${CClear} ${CGreen}%s${CClear}\n" "$mfp"
  printf "        ${CDkGray}files       ${CClear} %b\n" "$b.key (private, $enc), $b.pub (public)"
  keykdf "$mk"
  case "$kdf" in
    pbkdf2) if [ "${kdfiter:-0}" -ge "$keyiter" ]; then printf "        ${CDkGray}protection  ${CClear} %s\n" "passphrase, PBKDF2-SHA256 with $(commas "$kdfiter") iterations"
            else printf "        ${CDkGray}protection  ${CClear} ${CYellow}%s${CClear}\n" "passphrase, PBKDF2-SHA256 with $(commas "$kdfiter") iterations (openssl's default): signing offers $(commas "$keyiter")"; fi ;;
    scrypt) printf "        ${CDkGray}protection  ${CClear} %s\n" "passphrase, scrypt" ;;
    other) printf "        ${CDkGray}protection  ${CClear} %s\n" "passphrase" ;;
  esac
  passfind "$mfp" && printf "        ${CDkGray}passphrase  ${CClear} ${CYellow}%s${CClear}\n" "STORED, NOT SECURE: base64 text in sigmon.cfg (Tools, Settings, 5 erases it)"
  v=""; lskname "$mfp" && eval "v=\${$lk:-}"
  if [ -n "$v" ]; then printf "        ${CDkGray}last signed ${CClear} %s UTC, %s\n" "${v%%|*}" "${v#*|}"
  else printf "        ${CDkGray}last signed ${CClear} ${CDkGray}no signed release found${CClear}\n"; fi
  keyroles "$m"
  if [ -n "$kr" ]; then printf "        ${CDkGray}used by     ${CClear} %s\n" "$kr"
  else printf "        ${CDkGray}used by     ${CClear} ${CDkGray}no project (spare: it can be deleted)${CClear}\n"; fi
  if [ -f "$mnp" ]; then printf "        ${CDkGray}new key     ${CClear} ${CYellow}waiting to take over (key change, c): %s${CClear}\n" "$(pubfingerprint "$mnp")"; fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# vkeys is the Keys screen: every key with its details and use, and the upkeep: add, rename, move, back up, delete, change

vkeys() {
  local sel m i list n
  while true; do
    list="$(methodswithkeys)"
    cls
    heading "Keys"
    hl "Key folder: $keydir"
    hl "Key files named $keyname.* (one key pair per type serves all of your projects; Rename changes the name, Move the folder)."
    keysigscan
    passreload
    echo ""
    i=0
    for m in $list; do i=$((i + 1)); keyrow "$i" "$m"; echo ""; done
    [ "$i" -gt 0 ] || { hl "No keys yet. Add one (a), or start a project (n on the main menu): its step 1 makes the key it needs."; echo ""; }
    n="$(ls "$keydir"/retired/*.key 2>/dev/null | grep -c .)"
    [ "$n" -gt 0 ] && { hl "Retired: $n key(s) in $keydir/retired (replaced, cancelled or deleted; kept, never used to sign)."; echo ""; }
    n="$(ls "$keydir"/old/*.key 2>/dev/null | grep -c .)"
    [ "$n" -gt 0 ] && { hl "Old: $n key(s) in $keydir/old, encrypted copies that still make the old signatures of a script moving to SIGMON."; echo ""; }
    printf "  ${CGreen}(a)${CClear} Add a key          ${CGreen}(r)${CClear} Rename the key files   ${CGreen}(m)${CClear} Move the key folder   ${CGreen}(b)${CClear} Back up keys\n"
    printf "  ${CGreen}(d)${CClear} Delete a key       ${CGreen}(f)${CClear} Full public keys       ${CGreen}(c)${CClear} Change a key, step by step   ${CGreen}(e)${CClear} Back\n"
    blank
    printf "  Select: "
    read -r sel || return 0
    case "$sel" in
      [Aa]) cls; vgenerate; pausekey ;;
      [Rr]) cls; vrenamekeys; pausekey ;;
      [Mm]) cls; vmovekeys; pausekey ;;
      [Bb]) cls; vbackup; pausekey ;;
      [Dd]) cls; vdelkey; pausekey ;;
      [Ff]) cls; vfingerprint; pausekey ;;
      [Cc]) cls; vkeychange || pausekey ;;
      [Ee]) return 0 ;;
      *) say fail "Choose a, r, m, b, d, f, c, or e to go back." ;;
    esac
    keycachereset
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# vrenamekeys renames every file of the key set in use and saves the new name; the keys themselves don't change, so projects are unaffected

vrenamekeys() {
  local new old f b nf cnt list
  needcfg || return 1
  heading "Rename the key files"
  list="$(keysetfiles)"
  [ -n "$list" ] || { say fail "No key files named $keyname.* in $keydir."; return 1; }
  cnt="$(printf '%s\n' "$list" | grep -c .)"
  hl "Renames your key files from $keyname.* to a new name. Only the file names change: the keys, their passphrases and their"
  hl "fingerprints stay the same, so your projects, their key blocks and your users' copies are not affected (projects record"
  hl "the key type, never a file name). These $cnt file(s) are renamed:"
  printf '%s\n' "$list" | while IFS= read -r f; do printf "      %s\n" "${f#"$keydir"/}"; done
  blank
  printf "  New name (letters, digits, dot, dash, underscore; Enter=cancel): "
  read -r new || return 1
  [ -n "$new" ] || { say info "Nothing renamed."; return 1; }
  checkname "$new" || { say fail "Use letters, digits, dot, dash and underscore only. Nothing renamed."; return 1; }
  [ "$new" = "$keyname" ] && { say fail "The files are already named $new."; return 1; }
  case " $(keypairsin "$keydir" | tr '\n' ' ') " in *" $new "*) say fail "$keydir already holds keys named $new. Nothing renamed."; return 1 ;; esac
  while IFS= read -r f; do
    b="${f##*/}"; nf="${f%/*}/$new${b#"$keyname"}"
    [ -e "$nf" ] && { say fail "${nf#"$keydir"/} already exists. Nothing renamed."; return 1; }
  done <<EOF
$list
EOF
  askyn "  Rename $cnt file(s) from $keyname to $new?" || { say info "Nothing renamed."; return 1; }
  mkwork
  : > "$work/renamed"
  while IFS= read -r f; do
    b="${f##*/}"; nf="${f%/*}/$new${b#"$keyname"}"
    if mv "$f" "$nf"; then printf '%s|%s\n' "$f" "$nf" >> "$work/renamed"; else
      say fail "Could not rename ${f#"$keydir"/}. Putting the files back as they were."
      while IFS='|' read -r f nf; do mv "$nf" "$f"; done < "$work/renamed"
      return 1
    fi
  done <<EOF
$list
EOF
  old="$keyname"; keyname="$new"
  savecfg
  if ! grep -qx "keyname=\"$new\"" "$cfgfile" 2>/dev/null; then
    say fail "Could not save the new name in $cfgfile. Putting the files back as they were."
    while IFS='|' read -r f nf; do mv "$nf" "$f"; done < "$work/renamed"
    keyname="$old"; savecfg; return 1
  fi
  say ok "$cnt file(s) renamed. SIGMON now uses the keys named $new.*."
  hl "Your projects need nothing: their key blocks hold the same public keys. Older backups hold the same keys under the old"
  hl "name; back up again (b) to have them under the new one."
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# vmovekeys moves every file of the key set to another folder (each copied and compared before the old one goes) and saves it

vmovekeys() {
  local d old list f rel cnt bad=0
  needcfg || return 1
  heading "Move the key folder"
  list="$(keysetfiles; for f in "$keydir"/old/*; do [ -f "$f" ] && printf '%s\n' "$f"; done)"
  [ -n "$list" ] || { say fail "No key files named $keyname.* in $keydir."; return 1; }
  cnt="$(printf '%s\n' "$list" | grep -c .)"
  hl "Moves your $cnt key file(s), retired copies included, from $keydir to another folder, and uses that folder from now"
  hl "on. Each file is copied and compared before the old one is removed. Your projects are not affected. Keep the new"
  hl "folder outside any git repository or synced folder."
  d="$(askfolder "New key folder" "" 0)" || return 1
  keydirsafe "$d" || return 1
  [ "$(cd "$d" && pwd -P)" = "$(cd "$keydir" && pwd -P)" ] && { say fail "That is the folder the keys are in now."; return 1; }
  while IFS= read -r f; do
    rel="${f#"$keydir"/}"
    [ -e "$d/$rel" ] && { say fail "$d already holds $rel. Nothing moved."; return 1; }
  done <<EOF
$list
EOF
  askyn "  Move $cnt file(s) to $d?" || { say info "Nothing moved."; return 1; }
  chmod 700 "$d" 2>/dev/null
  mkwork
  : > "$work/copied"
  while IFS= read -r f; do
    rel="${f#"$keydir"/}"
    mkdir -p "$(dirname "$d/$rel")" && cp "$f" "$d/$rel" && cmp -s "$f" "$d/$rel" || { bad=1; break; }
    printf '%s\n' "$d/$rel" >> "$work/copied"
    case "$f" in *.key) chmod 600 "$d/$rel" 2>/dev/null ;; esac
  done <<EOF
$list
EOF
  if [ "$bad" -eq 1 ]; then
    say fail "Copying ${rel} failed. The copies made so far were removed; your keys are still in $keydir."
    while IFS= read -r f; do rm -f "$f"; done < "$work/copied"
    return 1
  fi
  old="$keydir"; keydir="$d"
  savecfg
  if ! grep -qx "keydir=\"$d\"" "$cfgfile" 2>/dev/null; then
    keydir="$old"
    say fail "Could not save the new folder in $cfgfile. The copies were removed; your keys are still in $old."
    while IFS= read -r f; do rm -f "$f"; done < "$work/copied"
    return 1
  fi
  while IFS= read -r f; do rm -f "$f"; done <<EOF
$list
EOF
  rmdir "$old/retired" "$old/old" 2>/dev/null
  say ok "$cnt file(s) moved to $d. SIGMON uses that folder now."
  [ -n "$(ls -A "$old" 2>/dev/null)" ] && say info "Other files in $old were left where they are."
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# vdelkey retires or deletes a key no project uses, after a y/n and the key's file name typed back

vdelkey() {
  local list m i sel b how typed s stamp
  needcfg || return 1
  heading "Delete a key"
  list="$(methodswithkeys)"
  [ -n "$list" ] || { say fail "You have no key to delete."; return 1; }
  hl "A key that a project uses, or one in the middle of a key change, can't be deleted."
  echo ""
  i=0
  for m in $list; do
    i=$((i + 1)); mkeyinfo "$m"; mnames "$m"; keyroles "$m"
    printf "    ${CGreen}(%d)${CClear} %-22s %s...   %s\n" "$i" "$ms" "$mfps" "${kr:-${CDkGray}no project}${CClear}"
  done
  blank
  printf "  Delete which key (1-%d, Enter=cancel): " "$i"
  read -r sel || return 1
  case "$sel" in ''|*[!0-9]*) say info "Nothing deleted."; return 1 ;; esac
  m="$(echo $list | tr ' ' '\n' | sed -n "${sel}p")"
  [ -n "$m" ] || { say fail "There is no key number $sel."; return 1; }
  mkeyinfo "$m"; mnames "$m"; keyroles "$m"
  [ -n "$kr" ] && { say fail "The $ms key is in use ($kr). Switch those projects to another key first (their step 1)."; return 1; }
  { [ -f "$mnk" ] || [ -f "$sigmonhome/keychange-$m" ]; } && { say fail "A change of the $ms key is under way. Finish or cancel it first (c)."; return 1; }
  b="${mk##*/}"; b="${b%.key}"
  echo ""
  hl "The $ms key: $b.key (private) and $b.pub (public), fingerprint $mfp."
  hl "No project uses it. Once deleted, nothing can be signed with it again."
  askyn "  Delete the $ms key?" || { say info "Nothing deleted."; return 1; }
  echo ""
  printf "    ${CGreen}(1)${CClear} Retire it: move both files to %s/retired, where you can get them back by hand\n" "$keydir"
  printf "    ${CGreen}(2)${CClear} Delete both files for good: no copy is kept, so back them up first (b) if you might need them\n"
  blank
  printf "  Choose (1-2, Enter=cancel): "
  read -r how || return 1
  case "$how" in 1|2) ;; *) say info "Nothing deleted."; return 1 ;; esac
  blank
  printf "  To confirm, type the key's file name (%s): " "$b"
  read -r typed || return 1
  [ "$typed" = "$b" ] || { say fail "That isn't $b. Nothing deleted."; return 1; }
  if [ "$how" = "1" ]; then
    msuffixv "$m"; s="$msx"; stamp="$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$keydir/retired" || { say fail "Can't create $keydir/retired."; return 1; }
    mv "$mk" "$keydir/retired/$keyname$s-deleted-$stamp.key" && mv "$mp" "$keydir/retired/$keyname$s-deleted-$stamp.pub" ||
      { say fail "Could not move the files to $keydir/retired."; return 1; }
    say ok "The $ms key was retired: its files are in $keydir/retired."
  else
    rm -f "$mk" "$mp"
    { [ -f "$mk" ] || [ -f "$mp" ]; } && { say fail "Could not delete the files."; return 1; }
    say ok "The $ms key was deleted for good."
  fi
  passforget "$mfp"
  signpassreset
  keycachereset
  return 0
}

# ===== Help and the practice project =====

# ----------------------------------------------------------------------------------------------------------------------------
# vhelp explains the release steps, the code SIGMON adds to a script and how a script uses it, and offers the practice project

vhelp() {
  local sel
  while true; do
    cls
    heading "Help: signing a project, and the code SIGMON adds to your script"
    echo ""
    printf "  ${CWhite}%s${CClear}\n" "What signing does"
    hl "SIGMON adds a signature to the end of each file you publish: your .sh script, and its web page if it has one. Your"
    hl "public key sits inside the script. A copy of your script on a router can then check an update before installing it,"
    hl "and refuse one that was changed or signed by someone else. Your private key never leaves this PC."
    echo ""
    printf "  ${CWhite}%s${CClear}\n" "The steps (open a project from the main menu, or n for a new one)"
    hl "  1 Signing key     the method, and its key, made here if you have none (one key per type serves every project)"
    hl "  2 Project         a name, and the folder holding your working copies"
    hl "  3 Files           the .sh script and its .asp/.htm/.html page, and an optional check command run before signing"
    hl "  4 Release folder  where the signed copies go; your working copies are never changed"
    hl "  5 Key block       SIGMON adds releasepubkeys() to the script, holding your public key, and keeps it current"
    hl "  6 Update check    SIGMON adds releasesigverify() and its two helpers, which check a signed file on the router"
    hl "  7 Sign            checks, your passphrase, signs, checks each signed copy the way users' copies will, writes it"
    hl "Each later release only needs step 7: open the project and press Enter. SIGMON shows every step's state on one screen."
    echo ""
    printf "  ${CWhite}%s${CClear}\n" "A script you already sign another way (i on the main menu)"
    hl "SIGMON reads how your last release was signed. With signature files beside the script, it takes in your old keys and signs a"
    hl "few releases both ways: the old way for the copies your users have now, and its own for the ones that follow. With a"
    hl "signature inside the script, you sign one or two more releases yourself, already holding SIGMON's keys, and then SIGMON"
    hl "takes over. It shows what comes next at every point."
    echo ""
    printf "  ${CWhite}%s${CClear}\n" "The code SIGMON adds (steps 5 and 6), above your script's first function"
    hl "  releasepubkeys()      prints your public key(s). Any check needs it; never edit the key lines by hand"
    hl "  relsigopensslpaths    where to look for openssl on the router (/usr/sbin, /usr/bin, /opt/bin)"
    hl "  relsigopenssl()       prints the first openssl found there"
    hl "  releasesigverify()    releasesigverify <file> sh|asp [key file] [name] checks a file's signature and returns"
    hl "                        0 genuine, 1 altered, signed by another key or (with a name) signed as another file, 2 can't"
    hl "                        check here (no openssl, or a post-quantum signature without OpenSSL 3.5), 3 unsigned, 4 no key."
    hl "                        It sets \$relsigerr (why, for anything but 0), \$relsigfp (the key's fingerprint), \$relsigsigned"
    hl "                        (the Signed line) and \$relsigfile/\$relsigproject (from the Signature line SIGMON writes)"
    echo ""
    printf "  ${CWhite}%s${CClear}\n" "Using it in your script"
    hl "Check a downloaded update before installing it, and install it only on 0 (the check that protects your users):"
    printf "      %s\n" 'releasesigverify "$newcopy" sh "" myscript.sh'
    printf "      %-62s ${CDkGray}# %s${CClear}\n" 'case $? in' ""
    printf "        %-60s ${CDkGray}# %s${CClear}\n" '0) mv -f "$newcopy" "$script" ;;' "genuine, signed as myscript.sh: install it"
    printf "        %-60s ${CDkGray}# %s${CClear}\n" '*) rm -f "$newcopy"; echo "Update refused: $relsigerr" ;;' "altered, unsigned or unchecked: refuse it"
    printf "      %s\n" 'esac'
    hl "An unsigned copy (3) or one that can't be checked (2) could be anyone's. To refuse an older release too, compare the"
    hl "new copy's version line with your own before installing it."
    hl "Check the script itself, for example at startup or from a menu item (the practice script's selfcheck does this):"
    printf "      %s\n" 'releasesigverify "$0" sh'
    printf "      %-62s ${CDkGray}# %s${CClear}\n" 'case $? in' ""
    printf "        %-60s ${CDkGray}# %s${CClear}\n" '0) echo "Genuine, signed $relsigsigned" ;;' "key fingerprint in \$relsigfp"
    printf "        %-60s ${CDkGray}# %s${CClear}\n" '1) echo "WARNING: changed after signing: $relsigerr" ;;' "damaged, edited or not yours"
    printf "        %-60s ${CDkGray}# %s${CClear}\n" '*) echo "Not checked: $relsigerr" ;;' ""
    printf "      %s\n" 'esac'
    hl "For the web page use asp: releasesigverify /path/to/page.asp asp. A working copy reads unsigned (3) until you sign"
    hl "it; check the signed copy in the release folder. A copy checking itself catches damage and edits, but someone who"
    hl "changes the script on purpose can take the check out too, so checking updates before installing them matters most."
    echo ""
    printf "  ${CWhite}%s${CClear}\n" "Updating SIGMON"
    hl "Update SIGMON (u) on the main menu checks GitHub for a new version, shows what's new, and installs it only when it was"
    hl "signed with the release key in this copy, as sigmon.sh, using the same check SIGMON adds to your scripts. The copy it"
    hl "replaces goes to ~/.sigmon/backups. The main menu also checks once a day by itself (Tools, Settings, 4 turns that off)."
    echo ""
    printf "  ${CGreen}(p)${CClear} Make a practice project: a small .sh script and page to try every step on   ${CGreen}(e)${CClear} Back\n"
    blank
    printf "  Select: "
    read -r sel || return 0
    case "$sel" in
      [Pp]) cls; vpractice || pausekey ;;
      [Ee]) return 0 ;;
      *) say fail "Choose p, or e to go back." ;;
    esac
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# practicefiles $1=folder writes the practice script hello.sh and its page hello.asp there

practicefiles() {
  printf '#!/bin/sh\n%s\n%s\n\n' "# HELLO - a practice script made by SIGMON, to try the release steps on (run: sh hello.sh, or sh hello.sh selfcheck)" 'version="1.0"' > "$1/hello.sh"
  cat >> "$1/hello.sh" <<'SIGMONPRACTICE'
# ----------------------------------------------------------------------------------------------------------------------------
# greet prints a greeting

greet()
{
  echo "Hello from HELLO v$version"
}

# ----------------------------------------------------------------------------------------------------------------------------
# selfcheck checks this script's own signature, once SIGMON has added its code (steps 5 and 6) and signed it (step 7)

selfcheck()
{
  if ! type releasesigverify >/dev/null 2>&1; then
    echo "This copy has no signature check yet: SIGMON adds it in steps 5 and 6."
    return 2
  fi
  releasesigverify "$0" sh
  case $? in
    0) echo "Genuine: signed $relsigsigned, key $relsigfp" ;;
    1) echo "WARNING: this copy was changed after signing: $relsigerr" ;;
    *) echo "Not checked: $relsigerr" ;;
  esac
}

case "$1" in
  selfcheck) selfcheck ;;
  *) greet ;;
esac
SIGMONPRACTICE
  cat > "$1/hello.asp" <<'SIGMONPRACTICE'
<!-- HELLO web page v1.0 (a practice page made by SIGMON) -->
<html>
<head><title>HELLO</title></head>
<body><p>Hello from the HELLO practice page.</p></body>
</html>
SIGMONPRACTICE
}

# ----------------------------------------------------------------------------------------------------------------------------
# vpractice writes the practice files into a folder you pick, adds them as a project, and offers to walk through its steps

vpractice() {
  local d n i=1 m
  needcfg || return 1
  heading "Make a practice project"
  hl "SIGMON writes hello.sh (a small script with a selfcheck) and hello.asp (its page) into a folder you pick, and adds"
  hl "them as a project. Its steps add the key block and the update check to hello.sh and sign both files with your key,"
  hl "into the folder's release subfolder. Afterwards, sh release/hello.sh selfcheck shows the script checking itself."
  hl "Nothing else is touched; delete the folder and the project (Tools) when you're done."
  d="$(askfolder "Folder for the practice files (new or empty)" "" 0)" || return 1
  { [ -e "$d/hello.sh" ] || [ -e "$d/hello.asp" ]; } && { say fail "$d already holds hello.sh or hello.asp. Pick another folder."; return 1; }
  n="PRACTICE"
  while findproject "$n"; do i=$((i + 1)); n="PRACTICE$i"; done
  practicefiles "$d" || { say fail "Could not write the practice files to $d."; return 1; }
  m="$(schemeswithkeys | cut -d' ' -f1)"
  newproject
  p_name="$n"; p_sourcedir="$d"; p_files="hello.sh hello.asp"; p_releasedir="$d/release"; p_method="${m:-ecdsa}"
  saveproject || { say fail "Could not save the project."; return 1; }
  say ok "Wrote $d/hello.sh and $d/hello.asp, and added the project $n, signing with $(mshort "$p_method")."
  echo ""
  askyn "  Open $n now and go through its steps?" && { loadproject "$n" && vflow; }
  return 0
}

# ===== Changing a key, step by step =====

# ----------------------------------------------------------------------------------------------------------------------------
# kcrow $1=step $2=done|todo|wait|skip $3=title $4=detail prints one step of the key change

kcrow() {
  local c w
  case "$2" in
    done) c="$CGreen"; w="done" ;; todo) c="$CYellow"; w="to do" ;; skip) c="$CDkGray"; w="skipped" ;; *) c="$CDkGray"; w="waiting" ;;
  esac
  printf "    Step %s  %-66s ${c}%-8s${CClear} %s\n" "$1" "$3" "$w" "$4"
}

# ----------------------------------------------------------------------------------------------------------------------------
# kcproj $1=row file $2=project $3=done|todo $4=detail appends a project's line under a step to that file

kcproj() {
  local c w
  if [ "$3" = "done" ]; then c="$CGreen"; w="done"; else c="$CYellow"; w="to do"; fi
  printf "              %-14s ${c}%-8s${CClear} %s\n" "$2" "$w" "$4" >> "$1"
}

# ----------------------------------------------------------------------------------------------------------------------------
# kcscan $1=method $2=start|ship|after works out each project's part in the change: rows in $work/kc2, kc3, kc5, the to-do names in kc_todo2/3/5

kcscan() {
  local n m="$1" st="$2" src rel
  mkwork
  : > "$work/kc2"; : > "$work/kc3"; : > "$work/kc5"
  kc_names=""; kc_todo2=""; kc_todo3=""; kc_todo5=""; kc_none=""
  projlistset
  for n in $projlist; do
    loadproject "$n" >/dev/null || continue
    projuses "$m" || continue
    projfacts
    kbpick
    if [ -z "$kb_name" ]; then kc_none="${kc_none:+$kc_none, }$n"; continue; fi
    kc_names="$kc_names $n"
    mkeypaths "$m"
    src="$p_sourcedir/$kb_file"; rel="$p_releasedir/$kb_file"
    case "$st" in
      ship)
        if haskey "$src" "$mnp"; then kcproj "$work/kc2" "$n" done "$kb_name in $kb_file holds both keys"
        else kc_todo2="$kc_todo2 $n"; kcproj "$work/kc2" "$n" todo "$kb_name in $kb_file doesn't hold the new key yet"; fi
        if [ -f "$rel" ] && haskey "$rel" "$mnp"; then kcproj "$work/kc3" "$n" done "the signed $kb_file in its release folder holds the new key"
        else kc_todo3="$kc_todo3 $n"; kcproj "$work/kc3" "$n" todo "its last signed $kb_file doesn't hold the new key yet"; fi ;;
      after)
        if [ -f "$rel" ] && verifyfile "$rel" hash "$mp"; then kcproj "$work/kc5" "$n" done "the signed $kb_file is signed with the new key"
        else kc_todo5="$kc_todo5 $n"; kcproj "$work/kc5" "$n" todo "not signed with the new key yet"; fi ;;
    esac
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# kcpick $1=names asks which of those projects to sign now and loads it

kcpick() {
  local n i=0 sel
  for n in $1; do i=$((i + 1)); printf "    ${CGreen}(%d)${CClear} %s\n" "$i" "$n"; done
  [ "$i" -gt 0 ] || { say info "No project uses this key."; return 1; }
  blank
  printf "  Sign which project (1-%d, Enter=cancel): " "$i"
  read -r sel || return 1
  case "$sel" in ''|*[!0-9]*) return 1 ;; esac
  n="$(echo $1 | tr ' ' '\n' | sed -n "${sel}p")"
  [ -n "$n" ] || { say fail "There is no project number $sel."; return 1; }
  loadproject "$n"
}

# ----------------------------------------------------------------------------------------------------------------------------
# vlostkey $1=method $2=record file replaces a lost key at once: users of the old key have to reinstall by hand once

vlostkey() {
  local m="$1" mark="$2" s stamp old ofp
  mnames "$m"
  heading "Replace a lost $ms key"
  hl "Without the private key or its passphrase nothing can be signed with it any more, so the change can't go through a"
  hl "release signed with it. Copies of your scripts that hold only the lost key will refuse every release signed with a new"
  hl "one: their users have to reinstall your script by hand, once. Tell them, and publish the new key's fingerprint so they"
  hl "can check what they install."
  hl "If you still have the key but think it was stolen, don't use this: change it in the two releases, without waiting."
  blank
  askyn "  Replace the lost $ms key with a new one now?" || return 0
  mkeyinfo "$m"; old="$mfps"; ofp="$mfp"; s="$(msuffix "$m")"; stamp="$(date +%Y%m%d-%H%M%S)"
  mkdir -p "$keydir/retired" || { say fail "Can't create $keydir/retired."; return 1; }
  [ -f "$mk" ] && mv "$mk" "$keydir/retired/$keyname$s-lost-$stamp.key"
  [ -f "$mp" ] && mv "$mp" "$keydir/retired/$keyname$s-lost-$stamp.pub"
  echo ""
  passforget "$ofp"
  genkeypair "$m" "$mk" "$mp" || return 1
  keycachereset
  eval "signpass_$m="
  printf 'lost|%s|%s\n' "$(date +'%Y-%m-%d %H:%M')" "$old" > "$mark"
  mkeyinfo "$m"
  echo ""
  say ok "New $ms key made. Fingerprint: $mfp"
  say info "The lost key's files, if any were left, are in $keydir/retired."
  putkeysall "$m"
  echo ""
  hl "Next: sign and publish each project with the new key (step 5 of Change a key), tell your users to reinstall by hand"
  hl "once, and publish the new fingerprint."
}

# ----------------------------------------------------------------------------------------------------------------------------
# vkeychange guides a key change through its five steps, showing each project's part and what to do next

vkeychange() {
  local m keys sel stage mark kind when old ofp s stamp nx d1 r2 r3 r4
  needcfg || return 1
  keys="$(methodswithkeys)"
  [ -n "$keys" ] || { say fail "You have no key yet. Your first project makes one (n on the main menu)."; return 1; }
  case "$keys" in
    *" "*) heading "Change a key"; m="$(askmethod "$(echo "$keys" | cut -d' ' -f1)" "Which key do you want to change?")" || return 1 ;;
    *) m="$keys" ;;
  esac
  mark="$sigmonhome/keychange-$m"
  while true; do
    mkeyinfo "$m"
    if [ -f "$mnk" ]; then stage=ship; elif [ -f "$mark" ]; then stage=after; else stage=start; fi
    kind=""; when=""; old=""
    [ -f "$mark" ] && IFS='|' read -r kind when old < "$mark"
    kcscan "$m" "$stage"
    mkeyinfo "$m"; mnames "$m"
    if [ "$stage" = after ] && [ -z "$kc_todo5" ]; then
      rm -f "$mark"
      cls
      heading "Change your $ms key"
      say ok "Key change complete: every project is signed with the new key (fingerprint $mfps...)."
      say info "Copies of your scripts that installed those releases no longer accept the old key."
      pausekey
      return 0
    fi
    cls
    heading "Change your $ms key"
    hl "Copies of your scripts accept only files signed with a key they already hold. So a new key first travels to your users"
    hl "inside a release signed with your current key, and only then takes over. That takes two releases of each project:"
    echo ""
    case "$stage" in
      start) kcrow 1 todo "Make the new key" ""
             kcrow 2 wait "Write it into each project's key block, beside the current key" ""
             printf "              ${CDkGray}projects using this key:%s${CClear}\n" "$(for x in $kc_names; do printf ' %s' "$x"; done)${kc_none:+ (no key block: $kc_none)}"
             kcrow 3 wait "Sign and publish a release of each project, with your CURRENT key" ""
             kcrow 4 wait "Switch: the new key becomes your signing key" ""
             kcrow 5 wait "Sign and publish each project again, with the new key" "this takes the old key out of users' copies" ;;
      ship)  d1="$(printf 'new key %.16s...' "$(pubfingerprint "$mnp")")"
             r2=done; [ -n "$kc_todo2" ] && r2=todo
             r3=done; [ -n "$kc_todo3" ] && r3=todo
             kcrow 1 done "Make the new key" "$d1"
             kcrow 2 "$r2" "Write it into each project's key block, beside the current key" ""
             cat "$work/kc2"
             kcrow 3 "$r3" "Sign and publish a release of each project, with your CURRENT key" ""
             cat "$work/kc3"
             kcrow 4 todo "Switch: the new key becomes your signing key" "once your users have had time to update"
             kcrow 5 wait "Sign and publish each project again, with the new key" "this takes the old key out of users' copies" ;;
      after) r3=done; r4="switched $when"
             [ "$kind" = "lost" ] && { r3=skip; r4="the old key was lost; replaced $when"; }
             kcrow 1 done "Make the new key" "$(printf 'key %.16s...' "$mfp")"
             kcrow 2 done "Write it into each project's key block, beside the current key" ""
             kcrow 3 "$r3" "Sign and publish a release of each project, with your CURRENT key" ""
             kcrow 4 done "Switch: the new key becomes your signing key" "$r4"
             kcrow 5 todo "Sign and publish each project again, with the new key" "this takes the old key out of users' copies"
             cat "$work/kc5" ;;
    esac
    echo ""
    case "$stage" in
      start) nx="make the new key (1). SIGMON then writes it into your projects' key blocks (step 2)" ;;
      ship) if [ -n "$kc_todo2" ]; then nx="write the new key into the key blocks (2)"
            elif [ -n "$kc_todo3" ]; then nx="sign and publish$kc_todo3 (3); then switch (4) once your users have had time to update"
            else nx="switch to the new key (4) once your users have had time to install those releases"; fi ;;
      after) nx="sign and publish$kc_todo5 with the new key (5)"
             [ "$kind" = "lost" ] && nx="$nx, and tell your users to reinstall by hand once" ;;
    esac
    printf "  ${CYellow}Next:${CClear} %s.\n" "$nx"
    if [ "$stage" != after ]; then
      echo ""
      hl "If you think the key was stolen, go through the steps without waiting at step 4: until users install the step 5"
      hl "release, their copies also accept files signed with the stolen key."
    fi
    echo ""
    case "$stage" in
      start) printf "  ${CGreen}(1)${CClear} Make the new key   ${CGreen}(l)${CClear} My key or its passphrase is lost   ${CGreen}(e)${CClear} Back\n" ;;
      ship)  printf "  ${CGreen}(2)${CClear} Write the new key in   ${CGreen}(3)${CClear} Sign a project now   ${CGreen}(4)${CClear} Switch to the new key\n"
             printf "  ${CGreen}(c)${CClear} Cancel the change      ${CGreen}(e)${CClear} Back\n" ;;
      after) printf "  ${CGreen}(5)${CClear} Sign a project now   ${CGreen}(e)${CClear} Back\n" ;;
    esac
    blank
    printf "  Select: "
    read -r sel || return 0
    echo ""
    case "$stage:$sel" in
      start:1)
        heading "Step 1: make the new key"
        hl "It gets its own passphrase. Until step 4 you keep signing with your current key."
        echo ""
        genkeypair "$m" "$mnk" "$mnp" || { pausekey; continue; }
        rm -f "$mark"
        keycachereset
        eval "signpass_$m="
        say ok "New key made. Fingerprint: $(pubfingerprint "$mnp")"
        heading "Step 2: write it into your projects' key blocks"
        putkeysall "$m"
        pausekey ;;
      start:[Ll]) vlostkey "$m" "$mark"; pausekey ;;
      ship:2) putkeysall "$m"; pausekey ;;
      ship:3|after:5)
        if [ "$stage" = ship ]; then kcpick "$kc_names"; else kcpick "$kc_todo5"; fi || continue
        vflow ;;
      ship:4)
        if [ -n "$kc_todo3" ]; then
          say warn "The last signed copies of$kc_todo3 don't hold the new key yet: users on those releases would refuse every"
          say info "release signed with the new key. Do step 3 first, unless nobody uses those releases."
        fi
        askyn "  Switch to the new key now?" || continue
        old="$mfps"; ofp="$mfp"; s="$(msuffix "$m")"; stamp="$(date +%Y%m%d-%H%M%S)"
        mkdir -p "$keydir/retired" || { say fail "Can't create $keydir/retired."; pausekey; continue; }
        if mv "$mk" "$keydir/retired/$keyname$s-$stamp.key" && mv "$mp" "$keydir/retired/$keyname$s-$stamp.pub" &&
           mv "$mnk" "$mk" && mv "$mnp" "$mp"; then
          keycachereset
          eval "signpass_$m="
          printf 'switched|%s|%s\n' "$(date +'%Y-%m-%d %H:%M')" "$old" > "$mark"
          mkeyinfo "$m"
          say ok "Switched. Your $ms signing key's fingerprint is now $mfp"
          say info "The old key is in $keydir/retired. Back up the new key (Keys, Back up keys)."
          passforget "$ofp"
          putkeysall "$m"
        else
          say fail "The switch failed partway; check $keydir by hand."
        fi
        pausekey ;;
      ship:[Cc])
        askyn "  Cancel the change? The new key moves to the retired folder and comes out of your key blocks." || continue
        s="$(msuffix "$m")"; stamp="$(date +%Y%m%d-%H%M%S)"; ofp="$(pubfingerprint "$mnp")"
        mkdir -p "$keydir/retired" && mv "$mnk" "$keydir/retired/$keyname$s-cancelled-$stamp.key" && mv "$mnp" "$keydir/retired/$keyname$s-cancelled-$stamp.pub" ||
          { say fail "Couldn't move the new key; check $keydir by hand."; pausekey; continue; }
        keycachereset
        say ok "Change cancelled; you keep signing with your current key."
        passforget "$ofp"
        putkeysall "$m"
        pausekey ;;
      *:[Ee]) return 0 ;;
      *) say fail "Choose one of the numbers or letters shown." ;;
    esac
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# vstorepass turns storing passphrases on, after a clear warning and y/n, or off, which erases every stored one

vstorepass() {
  passreload
  if [ "$storepass" = "1" ]; then
    passnames
    if [ "$pc" -gt 0 ]; then
      hl "This erases the $pc stored passphrase(s) ($pn). From then on you type them each time you sign."
      hl "SIGMON can't show or recover them, and a key can't sign without its passphrase, so make sure you know them first."
      blank
      askyn "  Stop storing passphrases, and erase them now?" || { echo ""; say info "Nothing changed: passphrases are still stored."; return 1; }
      echo ""
    fi
    storepass=0; storedpass=""
    savecfg pass
    signpassreset
    passreload
    if [ "$storepass" = "1" ] || [ -n "$storedpass" ]; then say fail "$cfgfile could not be changed: take the storepass and storedpass lines out by hand."; return 1; fi
    say ok "Off. No passphrase is stored any more; SIGMON asks for each one when you sign."
    [ "$pc" -gt 0 ] && say info "Copies of sigmon.cfg made while it held them (backups, synced folders) still do: destroy those."
    return 0
  fi
  heading "Store your passphrases"
  echo ""
  printf "  ${InvRed} WARNING ${CClear} ${CRed}%s${CClear}\n" "A STORED PASSPHRASE IS NOT SECURE. YOU DO THIS AT YOUR OWN RISK."
  echo ""
  hl "SIGMON would keep each passphrase you type in its settings file, $cfgfile,"
  hl "as base64 text. Base64 is not encryption: anyone who can read that file can turn it back into your passphrase in a second."
  echo ""
  hl "  - It does not protect you from malicious actors. Anyone, or any program or malware, that can read your files on this PC gets"
  hl "    your passphrase, and so does anyone who obtains a copy of the file: a stolen PC or disk, a backup, or a synced folder."
  hl "  - With your key files as well, they can sign files as you, and copies of your scripts accept those as genuine updates."
  hl "  - Signing stops asking: anyone or any program using your account on this PC can sign with SIGMON without typing anything."
  echo ""
  hl "If you go on, the next time you sign with a key, or make a new one, the passphrase you type is stored for that key and used"
  hl "from then on. Keep your passphrases somewhere safe as well: SIGMON can't show them, and Back up keys doesn't copy them."
  hl "Choose this item again at any time to turn it off, which erases them."
  blank
  askyn "  Store passphrases anyway, knowing they are not secure?" || { echo ""; say info "Nothing changed: no passphrase is stored."; return 1; }
  echo ""
  storepass=1
  savecfg pass
  signpassreset
  passreload
  if [ "$storepass" != "1" ]; then say fail "The setting could not be saved in $cfgfile. No passphrase is stored."; return 1; fi
  say warn "On. The next passphrase you type for a key is stored in sigmon.cfg as base64 text, not secure."
}

# ----------------------------------------------------------------------------------------------------------------------------
# vsettings shows and changes the key folder, key name, openssl command, the daily update check and storing passphrases

vsettings() {
  local sel v m have
  while true; do
    have=""
    passreload
    for m in $methodlist; do mhaskey "$m" && have="${have:+$have, }$(basename "$mk")"; done
    cls
    heading "Settings"
    hl "Stored in $cfgfile."
    echo ""
    printf "    ${CGreen}(1)${CClear} Key folder      : %s\n" "${keydir:-not set}"
    printf "    ${CGreen}(2)${CClear} Key set in use  : %s (%s)\n" "$keyname" "${have:-no keys yet}"
    printf "    ${CGreen}(3)${CClear} openssl command : %s (%s)\n" "$opensslbin" "$("$opensslbin" version 2>/dev/null | tr -d '\r' | cut -d' ' -f1-2)"
    if [ "$autoupdatecheck" = "1" ]; then printf "    ${CGreen}(4)${CClear} Update check    : once a day, when the main menu opens\n"
    else printf "    ${CGreen}(4)${CClear} Update check    : off (Update SIGMON, u on the main menu, checks when you choose it)\n"; fi
    if [ "$storepass" = "1" ]; then
      passnames
      printf "    ${CGreen}(5)${CClear} Passphrases     : ${CYellow}%s${CClear}\n" "STORED, NOT SECURE: ${pn:-none yet, the next one you type for a key is saved}"
    else printf "    ${CGreen}(5)${CClear} Passphrases     : typed each time you sign (not stored)\n"; fi
    printf "    ${CGreen}(6)${CClear} Version names   : %.110s\n" "${vernames:+$vernames, then }version Version toolversion"
    echo ""
    printf "  Select (1-6, e=Back): "
    read -r sel || return 0
    case "$sel" in [Ee]) ;; *) echo "" ;; esac
    case "$sel" in
      1) hl "The folder holding your key files. This only points SIGMON at another folder; to move your files, use Keys (k), Move."
         choosekeydir
         pausekey ;;
      2) hl "Which key files SIGMON uses when the key folder holds more than one set (<name>.key, <name>-p384.key, ...)."
         hl "This picks among the sets already there. To rename your key files, use Keys (k), Rename: it renames the files too."
         echo ""
         setkeyset ;;
      3) hl "The openssl program SIGMON runs. Signing ECDSA needs OpenSSL 3.2 or later, ML-DSA and SLH-DSA need 3.5 or later."
         blank
         printf "  openssl command: "; read -r v
         if [ -n "$v" ] && safetext "$v" && "$v" version >/dev/null 2>&1; then opensslbin="$v"; savecfg; else say fail "That command doesn't run openssl."; fi ;;
      4) if [ "$autoupdatecheck" = "1" ]; then
           autoupdatecheck=0; savecfg
           say ok "SIGMON no longer checks GitHub by itself. Update SIGMON (u) on the main menu still checks when you choose it."
         else
           autoupdatecheck=1; savecfg
           say ok "SIGMON checks GitHub for a new version once a day, when the main menu opens."
         fi
         pausekey ;;
      5) if [ "$storepass" != "1" ]; then cls; fi
         vstorepass
         pausekey ;;
      6) cls
         vvernames
         pausekey ;;
      [Ee]) return 0 ;;
      *) say fail "Choose 1 to 6, or e to go back." ;;
    esac
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# vvernames sets the variable names SIGMON reads a script's version from, then shows the version it now finds in each project's scripts

vvernames() {
  local v w out="" rc
  heading "Version names"
  hl "SIGMON signs each script with its version, read from the line that sets it, for example version=\"1.2.0\". It always looks for"
  hl "version=, Version= and toolversion=. If your scripts use other names, enter them here: one or more, with a space between them."
  echo ""
  hl "Your names are checked first, in the order you enter them, in every project. Capitals matter. The line must start with the"
  hl "name, or with readonly, export, declare or typeset before it. A web page's version comes from a comment on its first lines."
  echo ""
  hl "Your names now: ${vernames:-none}"
  blank
  if [ -n "$vernames" ]; then printf "  Version names (Enter keeps them, - removes them all): "; else printf "  Version names, for example SCRIPT_VERSION (Enter for none): "; fi
  read -r v || return 0
  echo ""
  [ -n "$v" ] || { say info "Nothing changed."; return 0; }
  safetext "$v"; rc=$?
  [ "$rc" -eq 2 ] && { safewhy 2 "name"; return 1; }
  if [ "$v" != "-" ]; then
    set -f
    for w in $(printf '%s' "$v" | tr ',;' '  '); do
      w="${w#\$}"; w="${w%%=*}"
      case "$w" in
        readonly|export|declare|typeset|-*) continue ;;
        ''|[0-9]*|*[!A-Za-z0-9_]*) set +f; say fail "Not a variable name: ${w:-=}. Use letters, digits and _, not starting with a digit. Nothing changed."; return 1 ;;
      esac
      case " $out " in *" $w "*) ;; *) out="${out:+$out }$w" ;; esac
    done
    set +f
    [ -n "$out" ] || { say fail "There is no variable name in that. Nothing changed."; return 1; }
  fi
  vernames="$out"; savecfg
  if [ "$vernames" != "$out" ]; then say fail "The setting could not be saved in $cfgfile."; return 1; fi
  if [ -n "$out" ]; then say ok "Saved. SIGMON looks for: $out, then version, Version and toolversion."
  else say ok "Removed. SIGMON looks for version, Version and toolversion."; fi
  verreport
}

# ----------------------------------------------------------------------------------------------------------------------------
# verreport lists the version SIGMON finds in each project's scripts (in a subshell, so no project stays loaded)

verreport() (
  projlistset
  shown=0
  for n in $projlist; do
    loadproject "$n" || continue
    for f in $p_files; do
      { ftype "$f"; [ "$ft" = "hash" ]; } || continue
      [ -f "$p_sourcedir/$f" ] || continue
      [ "$shown" = "0" ] && { echo ""; hl "The version it finds in your projects:"; shown=1; }
      v="$(fileversion "$p_sourcedir/$f")"
      if [ -n "$v" ]; then printf "    %-16s %-28s v%s\n" "$p_name" "$f" "$v"
      else printf "    %-16s %-28s ${CYellow}none found${CClear}\n" "$p_name" "$f"; fi
    done
  done
)

# ----------------------------------------------------------------------------------------------------------------------------
# setkeyset picks the key set SIGMON uses among those in the key folder; a name with no files there is never saved

setkeyset() {
  local names i n sel
  names="$(keypairsin "$keydir")"
  [ -n "$names" ] || { say fail "No key files in $keydir yet."; return 1; }
  i=0
  for n in $names; do
    i=$((i + 1))
    if [ "$n" = "$keyname" ]; then printf "    ${CGreen}(%d)${CClear} %s   (in use)\n" "$i" "$n"; else printf "    ${CGreen}(%d)${CClear} %s\n" "$i" "$n"; fi
  done
  blank
  printf "  Key set (1-%d, Enter=keep %s): " "$i" "$keyname"
  read -r sel || return 1
  [ -n "$sel" ] || return 0
  case "$sel" in *[!0-9]*) say fail "Pick a key set by its number; there is no key set $sel."; return 1 ;; esac
  n="$(printf '%s\n' $names | sed -n "${sel}p")"
  [ -n "$n" ] || { say fail "There is no key set number $sel."; return 1; }
  keyname="$n"; savecfg
  signpassreset
  say ok "SIGMON now uses the keys named $n."
}

# ===== Updates: SIGMON checks GitHub for a new version of itself, and installs one only when this copy's release key signed it =====

# ----------------------------------------------------------------------------------------------------------------------------
# sigmonkeys prints the release public key(s) a new SIGMON must be signed with; signing SIGMON as a project keeps the lines between the two SIGMONKEYS lines current

sigmonkeys() {
  cat <<'SIGMONKEYS'
-----BEGIN PUBLIC KEY-----
MIIKMjALBglghkgBZQMEAxMDggohAF3llC7fDBGuujMdvOYFKszv8S9xQireBGin
RVpBynM9bRVO7qRxAcpWKeumvTxow8frdctkNwz1CdKwRdKB8iFATVlmlpSjXMSw
s3cvVF3IO7wbJbrxvoDziOPMRqYbuS6s4oukBaurRnD2l2hV7PR04XS1e5z6ujtt
udP5vWbvX40xbNgxrHjr6rPcHgtZhwoABhF9yI9hkJicQ0pCZ5trxmFhG/0kdU4f
+FONvhsqA6G4c60d0AqoD/k0rVhPPikwsaGjqlvz3OOZeIFPuu/O3CE3EVdYgz6F
ToITLykE7cQWAJd4yP+e3+xREZxlJFv2vr9ih6bU1F8z17hH5CF00P/eo+pSu/P8
ku3Y/W+llLpTpbKGQ0mb8pIKSa5ZZBd6DLVjmqUvapCM+aT3OIxAFOl5Q8xyVxdP
t8DAOfJnbcNToDRhEduQYS66zHIMvFtgK+8KdfIX1qEWzDUZMVnsFDSL8UwRJalu
3PTEXEy0Rr1bnTxS1GtcIEBfQIVIlowXEWb2wZ/7dicAYRgtk2qoP12NC/d+nRhq
dST78Xzo11eOUaMh/WtQeC7TtA0uNo78HWln1XBM6L/gMs7gtPZ4dDgiS7E6VVF8
uzMUlytaU86OqWdMZfVwHrHeK5WijTITesr2EA7hlAXaFKfTucoH1gapDLzOQaC9
S7DsMrJMKonQ5i4Vs3CCuLf/DQUlBQbMjxF5NgJa2FIdpw1VI/xykAC6WXmCZLgn
lpDrZ+wM0Oi2Dnie6d55SkYFwdnhk71uMzG9IDVPOboa4hc5ypYkR9AIxnpYiFvG
6oyA6k+W/jAN/F4bh+rjygyRoQYoNUI5yI8vrE+4N+fVOgnrtPCVoGkRKNuvND7N
KG7r+k3izgBWZxB3vsYv+u1+w6tv/IVJMmJHWlNvZomsLgCQIlS600DWLGGXAPYN
AeLAhCwf2O68li5/hcan7Bi4qulmZLOUFtoBk2Xs4Dm+8AkD7EV+GGjEk5fhuhSZ
E2swmyU3GyEi/QK80TBVzc4JLsvU6/xRyoLeLeb6W5IkiSSjFCuM6+u9iOltFYpA
MwCJ6LDpDP+RUQMxjART7o5oSdORxsX+ctdOfoBK5jmTUDkmX5QXIlB9u1+Bkya/
ROJC21AEAEiE4OQCOkwTs0xz2KvV18U5KDqg1IPVNoBsjvIcK1UU4ikJ58tkLHvd
PDO3UyBXmnMbY5dT6RVH/58aR/27HTlE/wWfTGbNXC4SfnFUo0Z/iL/k3szfWCJ+
DmwuaP9eH32XC/johTU3/gR44YhO9I803QGulIHehvGQI51S/pboeVYkJ8vSBt3q
6hDFMS8mHLEcklhmeZXB8oxZiXNwNz6/jS0IWWaaODxAh8R0cdX8Mq1i8uTlHFTA
20PMraeSrQD5DoC5g5oZkppizjVImBa1wn1ejS/MmI2Rd2jpaaC6l2+kEDwPN+fh
MsBqSuFFD8v7OQTqcKTeu5kPCWuwdL7yB142RPNJFjMsVeGRNooWOFQmYTen5ZbS
K9vfebUqm9nU2nN+aovXAjqFZ1zhk+/J5WlwSmKdn1xNwctESSI7jdRtoWhQHfKC
HFgjqfRJrdw7xRpKH8EihfkSpZkXbPpZNOSsXVXLL+lfzh34sok1F7qBLXYJR7Lq
ehKUl8szMDNRh1g4xijAX1haBUeBON9NWrtSEP6467DHC5HaF9qmtR+t+TbZxqBO
BQrSzH1DKkJv/mNutdGClgfLAoGDMVzKvhDbZrvRo9dlIf8v311SKRyIGBXf1byr
WfFELgnG0K+bp45HVkouEqOKtOcp0FS/zzfCiwicT487cRn+hGBUbVxiWIIIVPfz
KX/tYv9v3XMRk+F5aLUnOibsrBkUXLETz0lWai3phEGUoLNxHeiujRkP8MxUPh8I
YFfe10hYG7eTAwxHCBk7D8vfXa/s/nc59/XaZN7xXcX1jOn5d95REsjVvkbw62pr
853R2Cc0+nQybSes51fhdquA/SddOsLTNNt2w9XY7/bztJszQZaRjdOsszspVtlL
jORRJI8JSNJd70ZvG4l69bfcKaagxFSf0SZ4jFqA9iVXcwDGf9E5SBky6MJnvllV
fX6lIWxdFHZoUnfhMQTqKJg89tUBkkYRrKSPx1ARJnKCEtNWDcpOjNmoLrnaO9yK
M4+G7ctbgMgftsZSI3fqUpUPLWysD0AzCusleYHY8oNXW0DyjilxNXVxQucOuxwZ
O7ESIs9whHTPkdc1k8Q3dl2mxgJSkC7vlgoD5tSkviKHqsd1CvX8g7su4QWHaJK+
fxMy6u0bNT+dsGnOukLeFUpVwHjPpVdSBWvV+/FT1FnD+E9Ikwg9vqhdUpx25IBW
JrlE5nOQj4oaX7ifQivDQbk8WY1Vx3JwS9v//BDxw762YhXqIi6rZY9M4MgWIUW0
2jPsxxsd7JJFLKeltL/x3tri8WXeATtiuscgVjP4imoANOtKoU7hQIWirsZQgOau
AkWRZ8UN0CoqBqxNEU7R8hJDFtdxa7nYo8ph4Bx54j3fnsSWFGMlW7CV42I3dIQE
uECbygrDoBGJOab/5tXl9aRHGujhMBBVEH65lYm+byPeb9M6Uqjj309HiiFZBiop
oq5QK/EcUhTCLLSsU/M8yQuotKrJKCKvnQmNx74piSefBxxo2nODOeche7ASOJF3
zIj+tEih5d3PE1XGzUlojkjvun8kSYojG5HYvPxPK/aQ5RxZtXTjo/GINng50NwX
LeVM+YnD8MFtFPFtpReREsxXXWc65cpmev8hqsesTtObNEdVFdFbF58zugHS3AaZ
nUbmaq/ooJHpHoPbvpes6MKfVNRW1gyLPEJNabpnFM36PeAzas/q65Fc2aejir2l
TtN3wHaV3Fyx5Jcf2ZCLceacPnF4OWg/2PKXwr1+pr+oBtCLx4L4MbQJEC9YQWm1
s/jDsijA8W8xjPBH8qn8qX4SiHtgHLpfwxC2IpCmBuaI9nufXrNgWy4F9lACp+g3
1R6AR5ZicTjlLErqErSWEoH9BXx3mQ65USse9h5naM7B/TCnYmcp2HClafhbYuwI
HmBonuW6Kop/xrEvfHxdQhfTeEOd1PVNoeYmhTzm5QnCKg7E/23gCvyd8MDQpwLD
vdap9QBG7FuStG0RfJEv6eH3lROmaZFaxNrqIgKnsmzjzHwAVmpkTh+Ta1mFpy+2
GJooDblW/WqTBDmBnP3/m1kxjYmD4nm3J+rNsKu1Ksvs5Rix/mlyQCvkykNwK2X6
lIYbFsZjPSb5lUTxfIs7CHz5dd3NRhswcABUbOBuBeZcXc8iKZzmhqOFoxebuAvZ
ziHA7gbZDb/YOMYN41HKPqXcAW0nxvoxFCj++1nitsIOcZfuOUKl53BjRtGFh1zE
zYWK9SU4g0eaFG+1NOjCo/kaTBG2v8UNA/PWYOcVg7YSb9Pm1CKyLCa2ykRaqFua
lr/jNY/SUSHy4RbDA6I3yzq0OQowOA==
-----END PUBLIC KEY-----
SIGMONKEYS
}

# ----------------------------------------------------------------------------------------------------------------------------
# validver $1=text succeeds for a dotted version number such as 1.4.2, the only form SIGMON takes from GitHub

validver() {
  case "$1" in ''|.*|*.|*..*|*[!0-9.]*) return 1 ;; esac
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# updatestate reads the last update check: upchecked (when, 0 for never) and upknown (the version GitHub listed then, or empty)

updatestate() {
  upchecked=0; upknown=""
  [ -f "$updatestamp" ] && read -r upchecked upknown < "$updatestamp" 2>/dev/null
  case "$upchecked" in ''|*[!0-9]*) upchecked=0 ;; esac
  validver "$upknown" || upknown=""
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# stampwrite $1=version GitHub listed (empty when the check failed) records an update check made now

stampwrite() {
  mkdir -p "$sigmonhome" 2>/dev/null
  printf '%s %s\n' "$(date +%s)" "${1:--}" > "$updatestamp" 2>/dev/null
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# fetchversion downloads version.txt: 0 sets upver to the version GitHub lists, 1 sets uperr to why it couldn't

fetchversion() {
  local v
  upver=""; uperr=""
  mkwork
  rm -f "$work/version.txt"
  cmdpath curl >/dev/null || { uperr="curl is not installed"; return 1; }
  curl -fsS --connect-timeout 5 --max-time 15 "$updateurl/version.txt" -o "$work/version.txt" 2>/dev/null || { uperr="version.txt could not be downloaded from GitHub"; return 1; }
  v="$(head -n 1 "$work/version.txt" | tr -d ' \r\t')"
  validver "$v" || { uperr="GitHub's version.txt does not hold a version number"; return 1; }
  upver="$v"
}

# ----------------------------------------------------------------------------------------------------------------------------
# dailyupdatecheck checks GitHub when the main menu opens at a terminal, the setting is on and the last check is updatehours old

dailyupdatecheck() {
  local now
  [ "$autocheck" = "1" ] && [ "$autoupdatecheck" = "1" ] || return 0
  updatestate
  now="$(date +%s)"
  [ "$upchecked" -le "$now" ] && [ $((now - upchecked)) -lt $((updatehours * 3600)) ] && return 0
  printf "  Checking GitHub for a new SIGMON (once a day)...\n"
  if fetchversion; then stampwrite "$upver"; else stampwrite "$upknown"; fi
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# updatebanner prints the main menu's banner when the last check found a newer SIGMON; 1 when there is none

updatebanner() {
  updatestate
  [ -n "$upknown" ] && [ "$(vercmp "$upknown" "$toolversion")" = "1" ] || return 1
  printf "${InvYellow} ${InvDkGray}${CWhite} %-103s${CClear}\n" "Update available: SIGMON v$toolversion -> v$upknown   Press (u) to see what's new and install it."
}

# ----------------------------------------------------------------------------------------------------------------------------
# selfauth checks this copy against its own key block once a run, and again once the file changes: sa_rc (0 verified, 1 not valid, 2 not checked, 3 not signed, 4 no key), sa_signed, sa_file, sa_project, sa_why, sa_keys, sa_time

selfauth() {
  local fp seen=""
  mkwork
  if [ -n "$sa_rc" ] && [ -f "$work/selfauth.stamp" ] && [ ! "$selfpath" -nt "$work/selfauth.stamp" ]; then return 0; fi
  : > "$work/selfauth.stamp"
  sa_time="$(date +%H:%M)"
  selfverify "$selfpath" > /dev/null 2>&1; sa_rc=$?
  sa_signed="$relsigsigned"; sa_file="$relsigfile"; sa_project="$relsigproject"; sa_why="$relsigerr"; sa_keys=""
  for fp in $relsigfp $relsigpqfp; do
    case " $seen " in *" $fp "*) continue ;; esac
    seen="$seen $fp"
    sa_keys="${sa_keys:+$sa_keys + }$(selfkeyname "$fp")"
  done
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# selfkeyname $1=fingerprint prints a key of this copy's key block as its type and short fingerprint, with "(your key)" when it is one of yours

selfkeyname() {
  local m h l t=""
  h="${1%"${1#????????????????}"}"
  for m in $methodlist; do
    mkeyinfo "$m"
    [ -n "$mfp" ] && [ "$mfp" = "$1" ] && { mnames "$m"; printf '%s %s... (your key)' "$ms" "$h"; return 0; }
  done
  while IFS= read -r l; do case "$l" in *" $h...") t="${l% *}"; break ;; esac; done <<EOF
$(selfkeys)
EOF
  printf '%s %s...' "${t:-key}" "$h"
}

# ----------------------------------------------------------------------------------------------------------------------------
# selfbanner prints a red banner above the main menu's title while this copy fails its own signature check

selfbanner() {
  [ "$sa_rc" = "1" ] || return 1
  printf "${InvRed} ${CClear}${CRed} %s${CClear}\n" "$sa_warn"
  printf "${InvRed} ${CClear}${CRed} %s${CClear}\n" "Download the release from GitHub before you sign anything, so you know it's a genuine copy. The reason is under the title."
}

# ----------------------------------------------------------------------------------------------------------------------------
# tailfit $1=text $2=width prints the text, or "..." and its end when it is longer than the width

tailfit() {
  if [ "${#1}" -le "$2" ]; then printf '%s' "$1"; else printf '...%s' "$(printf '%s' "$1" | awk -v n="$(($2 - 3))" '{ print substr($0, length($0) - n + 1) }')"; fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# selfgate stops a copy that fails its own signature check: at a terminal it asks y/n, in a script it refuses; 1 = stop

selfgate() {
  selfauth
  if [ "$sa_rc" != "1" ]; then
    [ -n "$keydir" ] || { sa_rc=""; keycachereset; }
    return 0
  fi
  {
    echo ""
    printf "${InvRed} ${CClear}${CRed} %s${CClear}\n" "$sa_warn"
    hl "Copy: $selfpath"
    hl "Why:  $sa_why"
    hl "Download the release from GitHub before you type a passphrase into it, so you know you're working with a genuine copy:"
    hl "${updatescripturl%/download/*}"
    echo ""
  } >&2
  if [ "$interactive" != "1" ]; then
    say fail "Refused: SIGMON isn't running at a terminal, so it can't ask whether to use this copy anyway." >&2
    return 1
  fi
  askyn "  Use this copy anyway?" && return 0
  hl "Stopped. Nothing was signed or changed."
  return 1
}

# ----------------------------------------------------------------------------------------------------------------------------
# selfauthlines prints the main menu's lines on this copy, from column 27 like the key fingerprints: its check, then its Signed line and the keys that signed it (or why not)

selfauthlines() {
  local w wp p a="                        " n rel=""
  case "$sa_rc" in
    0) wp="[verified]"; w="${CGreen}$wp${CClear}" ;;
    1) wp="[NOT VALID]"; w="${InvRed}${CWhite}$wp${CClear}" ;;
    2) wp="[not checked]"; w="${CYellow}$wp${CClear}" ;;
    3) wp="[not signed]"; w="${CYellow}$wp${CClear}" ;;
    *) wp="[no release key]"; w="${CDkGray}$wp${CClear}" ;;
  esac
  p="$(tailfit "$selfpath" $((110 - ${#wp})))"
  printf "${InvGreen} ${CClear} %-24s%b  %s\n" "SIGMON Authenticity:" "$w" "$p"
  case "$sa_rc" in
    0) printf "${InvGreen} ${CClear} %sSigned: %s%s\n" "$a" "$sa_signed" "${sa_file:+, as $sa_file}${sa_project:+ (project $sa_project)}"
       printf "${InvGreen} ${CClear} %sKey:    %s, checked %s\n" "$a" "${sa_keys:-?}" "$sa_time" ;;
    1) printf "${InvGreen} ${CClear} %s${CRed}Why:    %.100s${CClear}\n" "$a" "$sa_why"
       printf "${InvGreen} ${CClear} %sDownload a genuine copy: %s\n" "$a" "${updatescripturl%/download/*}" ;;
    2) printf "${InvGreen} ${CClear} %s${CYellow}Why:    %.100s${CClear}\n" "$a" "$sa_why" ;;
    3) projlistset
       for n in $projlist; do
         loadproject "$n" > /dev/null 2>&1 || continue
         [ "$p_sourcedir/${selfpath##*/}" = "$selfpath" ] && [ -n "$p_releasedir" ] && [ -f "$p_releasedir/${selfpath##*/}" ] && { rel="$p_releasedir/${selfpath##*/}"; break; }
       done
       if [ -n "$rel" ]; then printf "${InvGreen} ${CClear} %sA working copy: run the signed one, %s\n" "$a" "$(tailfit "$rel" 76)"
       else printf "${InvGreen} ${CClear} %sA working copy, with no signature: run a signed release of SIGMON to see it checked here.\n" "$a"; fi ;;
    *) printf "${InvGreen} ${CClear} %s${CDkGray}This copy holds no release key, so it can't check itself (SIGMON's own releases hold one).${CClear}\n" "$a" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# selfkeys prints this copy's release keys, one "<type> <fingerprint start>..." per line; nothing when it holds none

selfkeys() {
  local n i t fp
  mkwork
  rm -rf "$work/sk"; mkdir -p "$work/sk"
  n="$(sigmonkeys | tr -d '\r' | splitkeys "$work/sk")"
  i=0
  while [ "$i" -lt "$n" ]; do
    i=$((i + 1))
    if t="$(mofkey "$work/sk/k$i")"; then mnames "$t"; else ms="unknown key type"; fi
    fp="$(ossl pkey -pubin -in "$work/sk/k$i" -outform DER 2>/dev/null | ossl dgst -sha256 2>/dev/null | tr -d '\r' | sed 's/.*= *//')"
    printf '%s %.16s...\n' "$ms" "$fp"
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# selfcheckcode prints the update check SIGMON adds to scripts (its check and verify parts), reading this copy's keys from sigmonkeys

selfcheckcode() {
  codetemplate | awk '/^@@PART / { p = $2; next } p == "check" || p == "verify" { gsub(/@KEYFN@/, "sigmonkeys"); print }'
}

# ----------------------------------------------------------------------------------------------------------------------------
# selfverify $1=file checks a downloaded SIGMON the way scripts check their updates: signed with this copy's key(s), as sigmon.sh

selfverify() {
  local o code
  code="$(selfcheckcode)"
  case "$code" in *"releasesigverify()"*) ;; *) relsigerr="SIGMON's check code could not be read in this shell"; return 2 ;; esac
  eval "$code"
  o="$(cmdpath "$opensslbin")"
  relsigopensslpaths="${o:-$opensslbin}"
  releasesigverify "$1" sh "" sigmon.sh
}

# ----------------------------------------------------------------------------------------------------------------------------
# shownotes prints GitHub's release notes for every version newer than this one (control characters taken out, 60 lines at most)

shownotes() {
  local f="$work/releasenotes.txt"
  rm -f "$f"
  if ! curl -fsS --connect-timeout 5 --max-time 20 "$updateurl/releasenotes.txt" -o "$f" 2>/dev/null; then
    hl "The release notes could not be downloaded; GitHub shows them with the release."
    return 0
  fi
  tr -d '\000-\010\013-\037\177' < "$f" | cut -c1-160 | awk -v cur="$toolversion" '
    function newer(a, b,   x, y, n1, n2, n, i, p, r) {
      n1 = split(a, x, "."); n2 = split(b, y, "."); n = (n1 > n2) ? n1 : n2
      for (i = 1; i <= n; i++) { p = x[i] + 0; r = y[i] + 0; if (p != r) return p > r }
      return 0
    }
    /^v[0-9]/ { v = $1; sub(/^v/, "", v); show = newer(v, cur); if (show && shown) print "" }
    show && $0 != "" { if (shown < 60) print "    " $0; else more = 1; shown++ }
    END { if (!shown) print "    No notes are listed for the new version yet."; else if (more) print "    ..." }'
}

# ----------------------------------------------------------------------------------------------------------------------------
# installupdate downloads the latest release, checks its version, signature and syntax, backs this copy up, puts the new one in place and starts it

installupdate() {
  local new="$work/sigmon.new" v rc pqnote=""
  rm -f "$new"
  hl "Downloading SIGMON v$upver from GitHub..."
  if ! curl -fsSL --connect-timeout 10 --max-time 120 "$updatescripturl" -o "$new" 2>/dev/null || [ ! -s "$new" ]; then
    say fail "The download failed. v$toolversion is unchanged; check your connection and try again."
    return 1
  fi
  v="$(sed -n 's/^toolversion="\([^"]*\)".*/\1/p' "$new" | head -n 1)"
  if [ -z "$v" ]; then
    say fail "The download isn't a SIGMON script (it has no version line), so it was refused. v$toolversion is unchanged."
    return 1
  fi
  if [ "$v" != "$upver" ]; then
    say fail "GitHub's latest release is v$v, but version.txt says v$upver: the release may not be published yet. v$toolversion is unchanged."
    return 1
  fi
  selfverify "$new"; rc=$?
  if [ "$rc" -ne 0 ]; then
    case "$rc" in
      3) say fail "The download is not signed, so it was refused. v$toolversion is unchanged." ;;
      2) say fail "The download can't be checked here ($relsigerr), so it was refused. v$toolversion is unchanged." ;;
      *) say fail "The download was refused: $relsigerr. v$toolversion is unchanged." ;;
    esac
    return 1
  fi
  [ "$relsigpq" = "1" ] && pqnote="$(printf ' and %s key %.16s...' "$relsigpqkind" "$relsigpqfp")"
  say ok "$(printf 'Signed with your release key %.16s...%s, %s' "$relsigfp" "$pqnote" "${relsigsigned:-at an unknown time}")"
  if ! sh -n "$new" 2>/dev/null; then
    say fail "The download has a syntax error, so it was refused. v$toolversion is unchanged."
    return 1
  fi
  backupsrc "$selfpath" || return 1
  if ! cp "$new" "$selfpath.new" 2>/dev/null || ! chmod 755 "$selfpath.new" 2>/dev/null || ! mv -f "$selfpath.new" "$selfpath" 2>/dev/null; then
    rm -f "$selfpath.new"
    say fail "SIGMON could not replace $selfpath. v$toolversion is unchanged."
    return 1
  fi
  stampwrite "$v"
  say ok "SIGMON v$v is installed in $selfpath."
  hl "The copy it replaced (v$toolversion) is in ${bkmsg#the file as it was is in }."
  if [ "$interactive" = "1" ]; then
    echo ""
    printf "  Press Enter to start SIGMON v%s..." "$v"
    read -r _ || true
  else
    hl "Starting SIGMON v$v."
  fi
  cleanup
  exec sh "$selfpath"
}

# ----------------------------------------------------------------------------------------------------------------------------
# vupdate checks GitHub for a new SIGMON, shows what's new, and installs it once its signature checks out with this copy's key(s)

vupdate() {
  local c keys
  heading "Update SIGMON"
  hl "Checks GitHub for a newer SIGMON and installs it, but only when it was signed with the release key held in this copy."
  echo ""
  keys="$(selfkeys)"
  printf "    Installed       : v%s   %s\n" "$toolversion" "$selfpath"
  if fetchversion; then
    stampwrite "$upver"
    c="$(vercmp "$upver" "$toolversion")"
    printf "    On GitHub       : v%s\n" "$upver"
  else
    c=""
    printf "    On GitHub       : ${CYellow}unknown${CClear} (%s)\n" "$uperr"
  fi
  if [ -n "$keys" ]; then
    printf '%s\n' "$keys" | awk 'NR == 1 { printf "    Release key     : %s\n", $0; next } { printf "                      %s\n", $0 }'
  else
    printf "    Release key     : ${CYellow}none in this copy${CClear} (so it can't check a download)\n"
  fi
  if [ "$autoupdatecheck" = "1" ]; then printf "    Automatic check : once a day, when the main menu opens (Tools, Settings, 4 turns it off)\n"
  else printf "    Automatic check : off (Tools, Settings, 4 turns it on)\n"; fi
  echo ""
  case "$c" in
    "") say fail "Couldn't check for a new SIGMON: $uperr. v$toolversion is unchanged; try again later."; return 0 ;;
    0) say ok "You have the latest SIGMON (v$toolversion)."; return 0 ;;
    -1) say info "This copy (v$toolversion) is newer than the one on GitHub (v$upver), so there is nothing to install."; return 0 ;;
  esac
  printf "  ${CWhite}%s${CClear}\n" "What's new since v$toolversion"
  shownotes
  echo ""
  if [ -z "$keys" ]; then
    say fail "This copy of SIGMON holds no release key, so it can't check a download, and SIGMON installs only checked ones."
    hl "Download v$upver yourself from the release page, ${updatescripturl%/download/*},"
    hl "and put it in place of $selfpath."
    return 0
  fi
  askyn "  Install SIGMON v$upver now?" || { hl "Nothing was changed."; return 0; }
  echo ""
  installupdate
}

# ===== Menus =====

# ----------------------------------------------------------------------------------------------------------------------------
# vdelproject picks a project and deletes SIGMON's settings for it (its files, release folder and keys are kept)

vdelproject() {
  heading "Delete a project"
  hl "Removes SIGMON's settings for a project. Its files, its release folder and your keys are kept."
  pickproject "Delete which project" || return 0
  askyn "  Delete project $p_name?" || return 0
  [ -n "$p_oldsigs" ] && retireold
  rm -f "$projdir/$p_name.cfg" && say ok "Project $p_name deleted."
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# vtools is the second menu: verifying, single files, deleting a project, settings

vtools() {
  local sel
  while true; do
    cls
    heading "Tools"
    echo ""
    printf "    ${CGreen}(1)${CClear} Verify signed files            check signed copies the way your users' copies will\n"
    printf "    ${CGreen}(2)${CClear} Sign a single file             for a file that isn't part of a project\n"
    printf "    ${CGreen}(3)${CClear} Delete a project               SIGMON's settings for it only; its files are kept\n"
    printf "    ${CGreen}(s)${CClear} Settings                       key folder, key set in use, openssl, update check, storing passphrases, version names\n"
    blank
    hl "Keys (fingerprints, back up, add, rename, move, delete, change) are under Keys (k) on the main menu."
    blank
    printf "  Select (1-3, s=Settings, e=Back): "
    read -r sel || return 0
    case "$sel" in
      1) cls; vverify; pausekey ;;
      2) cls; vsignfile; pausekey ;;
      3) cls; vdelproject; pausekey ;;
      [Ss]) vsettings ;;
      [Ee]) return 0 ;;
      *) say fail "Choose 1-3, s for Settings, or e to go back." ;;
    esac
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# nextstep prints the main menu's hint: a key change under way, the project steps still to do, or ready

nextstep() {
  local n i=0 hint="" m kc=""
  for m in $methodlist; do
    mkeypaths "$m"
    { [ -f "$mnk" ] || [ -f "$sigmonhome/keychange-$m" ]; } && kc="$kc, $(mshort "$m")"
  done
  [ -n "$kc" ] && printf "  ${CYellow}Key change under way (%s):${CClear} Keys (k), then Change a key (c), shows where it is and what comes next.\n" "${kc#, }"
  projlistset
  if [ -z "$projlist" ]; then
    printf "  ${CYellow}Next:${CClear} start your first project with (n). It walks you through the key, the files and the code, then signs.\n"
    return 0
  fi
  for n in $projlist; do
    i=$((i + 1))
    loadproject "$n" >/dev/null || continue
    projectcounts
    if [ "$p_import" = "1" ]; then hint="${hint:+$hint, }$p_name ($i): its move to SIGMON"
    elif [ -n "$cl_stop" ]; then hint="${hint:+$hint, }$p_name ($i): step $cl_stop"; fi
    if [ -n "$p_oldmethod" ]; then
      oldkeycount
      [ "$ok_n" -ge "$oldkeyreleases" ] && printf "  ${CYellow}Old key:${CClear} %s (%s) has signed %s releases since its switch; take the old %s key out (open it, then step 1).\n" "$p_name" "$i" "$ok_n" "$(mshort "$p_oldmethod")"
    fi
  done
  if [ -n "$hint" ]; then printf "  ${CYellow}Next:${CClear} open %s.\n" "$hint"
  else printf "  ${CGreen}Ready:${CClear} open a project to sign a release.\n"; fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# newproject clears the loaded project, so the release flow starts a new one

newproject() {
  p_name=""; p_sourcedir=""; p_files=""; p_releasedir=""; p_method=""; p_nextmethod=""; p_keyblock=""; p_checkcmd=""; p_checkcode=""
  p_oldmethod=""; p_oldsince=""; p_aftersign=""; p_import=""; p_importway=""; p_oldsigs=""; p_importsince=""; p_importok=""; p_importkeep=""
}

# ----------------------------------------------------------------------------------------------------------------------------
# vmenu is the main menu: the projects, what to do next, and the way into each project's release flow

vmenu() {
  local sel keystate m names cnt n kn upnew
  dailyupdatecheck
  while true; do
    keystate=""; kn=0
    stcreset
    for m in $methodlist; do
      mkeyinfo "$m"
      mhaskey "$m" || continue
      kn=$((kn + 1)); mnames "$m"; keyroles "$m"
      [ "${#kr}" -gt 84 ] && kr="$(printf '%.81s' "$kr")..."
      [ "$kn" -gt 1 ] && keystate="$keystate\n${InvGreen} ${CClear}       "
      keystate="$keystate$(printf '%-17s' "$ms") ${CGreen}$mfps...${CClear}  ${kr:-${CDkGray}spare: no project uses it${CClear}}"
      [ -f "$mnk" ] && keystate="$keystate ${CYellow}(new key waiting)${CClear}"
    done
    [ -n "$keystate" ] || keystate="${CDkGray}none yet: a project's step 1 makes the key it needs${CClear}"
    projlistset; names="$projlist"; cnt="$projn"
    selfauth
    cls
    upnew=0; updatebanner && upnew=1
    selfbanner
    echo ""
    printf "${InvGreen} ${CClear} ${CWhite}%-24s${CClear}Key folder: %s\n" "SIGMON v$toolversion" "$(tailfit "$keydir" 100)"
    selfauthlines
    printf "${InvGreen} ${CClear}\n"
    printf "${InvGreen} ${CClear} Keys: %b\n" "$keystate"
    printf "${CDkGray}%s${CClear}\n" "---------------------------------------------------------------------------------------------------------"
    heading "Your projects"
    listprojects 1
    echo ""
    nextstep
    printf "${CDkGray}%s${CClear}\n" "---------------------------------------------------------------------------------------------------------"
    if [ "$cnt" -eq 1 ]; then printf "  ${CGreen}%-7s${CClear} Release %s: check each step, then sign\n" "(1)" "$names"
    elif [ "$cnt" -gt 1 ]; then printf "  ${CGreen}%-7s${CClear} Release a project: check each step, then sign\n" "(1-$cnt)"; fi
    printf "  ${CGreen}%-7s${CClear} New project: set it up step by step, then sign it\n" "(n)"
    printf "  ${CGreen}%-7s${CClear} Import a script you already sign, and its keys: SIGMON takes it over step by step\n" "(i)"
    printf "  ${CGreen}%-7s${CClear} Keys: which project uses each key, their details; add, rename, move, back up, delete or change a key\n" "(k)"
    printf "  ${CGreen}%-7s${CClear} Tools: verify, sign a single file, delete a project, settings\n" "(t)"
    printf "  ${CGreen}%-7s${CClear} Help: the steps, the code SIGMON adds and how your script uses it, and a practice project\n" "(h)"
    if [ "$upnew" = "1" ]; then printf "  ${CGreen}%-7s${CClear} ${CYellow}Update SIGMON: v%s is available; see what's new and install it${CClear}\n" "(u)" "$upknown"
    else printf "  ${CGreen}%-7s${CClear} Update SIGMON: check GitHub for a new version, see what's new and install it\n" "(u)"; fi
    printf "  ${CGreen}%-7s${CClear} Exit\n" "(e)"
    blank
    printf "  Select: "
    read -r sel || exit 0
    case "$sel" in
      [Nn]) newproject; vflow ;;
      [Ii]) cls; importnew; n=$?
            if [ "$im_go" = "1" ]; then pausekey; vimport
            elif [ "$n" -eq 1 ]; then pausekey; [ -n "$p_name" ] && [ -f "$projdir/$p_name.cfg" ] && [ "$p_import" != "1" ] && vflow; fi ;;
      [Kk]) vkeys ;;
      [Tt]) vtools ;;
      [Hh]) vhelp ;;
      [Uu]) cls; vupdate; pausekey ;;
      [Ee]) exit 0 ;;
      ''|*[!0-9]*) say fail "Choose a project's number, or n, i, k, t, h, u or e." ;;
      *) n="$(printf '%s\n' "$names" | sed -n "${sel}p")"
         if [ -n "$n" ]; then loadproject "$n" && openproject; else say fail "There is no project number $sel."; fi ;;
    esac
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# routercheck warns (on stderr) when SIGMON runs on a router, and at a terminal asks y/n to go on; 1 = stop

routercheck() {
  local d
  [ -d "$routerjffs" ] || return 0
  cmdpath nvram >/dev/null || return 0
  d="$sigmonhome"; [ -d "$d" ] || d="$(dirname "$d")"
  d="$(cd -P "$d" 2>/dev/null && pwd -P)"
  {
    echo ""
    say warn "SIGMON is running on a router (this device has $routerjffs and nvram). It is meant to run on your PC, in Git Bash."
    say "" "Here the private key it signs with is kept on a device that faces the internet, and the files you sign must be on the"
    say "" "router too. Folders are the router's own (/jffs/..., /tmp/mnt/<drive>/...): C:\\... paths don't exist here."
    case "$d" in /tmp|/tmp/*)
      say "" "Its settings folder, $sigmonhome, is in RAM here and is lost at reboot."
      say "" "To keep the settings, set SIGMON_HOME to a folder on /jffs or a USB drive before starting SIGMON." ;;
    esac
    echo ""
  } >&2
  [ "$interactive" = "1" ] || return 0
  askyn "  Use SIGMON on this router anyway?" && return 0
  hl "Stopped. To sign on your PC instead, copy sigmon.sh there and run it in Git Bash: sh sigmon.sh"
  return 1
}

# ----------------------------------------------------------------------------------------------------------------------------
# cliproject $1=name loads a project for a command-line switch, or explains why not

cliproject() {
  needcfg || return 1
  [ -n "$1" ] || { say fail "Name a project (sh signing/sigmon.sh -projects lists them)."; return 1; }
  loadproject "$1"
}

routercheck || exit 1
loadcfg
mkwork
methodhints="$(mhintsall)"
"$opensslbin" version >/dev/null 2>&1 || { echo "openssl not found ($opensslbin)."; exit 2; }
case "$1" in ""|-sign|-signfile|-putkey) selfgate || exit 1 ;; esac
case "$1" in -sign|-signfile) cliuse=1 ;; esac

case "$1" in
  -sign)
    cliproject "$2" || exit 1
    shift 2
    if [ "$#" -eq 0 ]; then set -- $p_files; else
      for f in "$@"; do case " $p_files " in *" $f "*) ;; *) say fail "$f is not one of $p_name's files ($p_files)."; exit 1 ;; esac; done
    fi
    signproject "$@"; exit $? ;;
  -signfile) [ -n "$2" ] || { say fail "Name the file to sign."; exit 1; }; needcfg || exit 1; signsingle "$2" "$3" "$4"; exit $? ;;
  -verify) shift; [ "$#" -gt 0 ] || { say fail "Name the file(s) to check."; exit 1; }; vverify "$@"; exit $? ;;
  -status)
    cliproject "$2" || exit 1
    flowstate
    if [ "$fs_block" -eq 0 ] && [ "$p_import" = "1" ] && ! oldkeysmissing; then fsset 7 block "SIGMON has no copy of your old key(s) yet" "step 2 of the move to SIGMON, below"; fi
    [ "$fs_block" -eq 0 ] && [ "$p_import$p_importway" = "1own" ] && fsset 7 block "not by SIGMON yet: your own tool signs until the handover is finished" "the handover's steps, below"
    stb="$fs_block"; stw="$fs_warn$fs_stop"
    heading "$p_name"
    flowshow status
    if [ "$p_import" = "1" ]; then importstate; heading "Moving $p_name to SIGMON"; importrows; fi
    echo ""
    if [ "$stb" -gt 0 ]; then printf "  ${CRed}Not ready to sign: %s step(s) to do first.${CClear}\n" "$stb"; exit 1; fi
    if [ "$stw" != "0" ]; then printf "  ${CYellow}Ready to sign; read the steps marked above first.${CClear}\n"
    else printf "  ${CGreen}Ready to sign.${CClear}\n"; fi
    exit 0 ;;
  -putkey) cliproject "$2" || exit 1; putkeysproject; exit $? ;;
  -snippet)
    cliproject "$2" || exit 1
    projfacts; kbpick
    [ -s "$work/pkx.pem" ] || { say fail "No $(mshort "$p_method") key yet. Open $p_name from the menu: step 1 makes it." >&2; exit 1; }
    kb="$kb_name"
    [ -n "$kb" ] || kb="$(kbnewname "${kb_hashfile:+$p_sourcedir/$kb_hashfile}")"
    codepart all "$kb"; exit $? ;;
  -projects) needcfg || exit 1; listprojects ""; exit 0 ;;
  -fingerprint) vfingerprint; exit $? ;;
  -h|--help) awk 'NR == 2 { next } /^# =====/ { exit } NR > 2 { sub(/^# ?/, ""); print }' "$0"; exit 0 ;;
  "")
    if [ -z "$keydir" ]; then cls; vsetup || exit 1; pausekey; fi
    vmenu ;;
  *) echo "Unknown option: $1 (sh signing/sigmon.sh -h lists them)"; exit 1 ;;
esac

exit 0
#Signature: sigmon/1 project=SIGMON file=sigmon.sh version=1.5.2 pq=ML-DSA-87 pqkey=sha256:18a1b9ba7caff5565121beb48df032863c94acce406b3eb79374b04b8ade50de
#Signed: 2026-12-27 18:32:09 UTC (v1.5.2)
#-----BEGIN ML-DSA-87 SIGNATURE-----
#fcpdkvzJ5CeJn9bV79XXOj7GtDn7+wZxWbEkay5KqIWdLuAYVXUdhHvJjzUS/yzK
#Hb8ZgiEdyICaRUfmXe0v5v5F0LdRSmRLV2AhKeBSgQU2x7de9hWpt9fqBUBvG0r6
#bpyHK3Cjch8MvvYExgcCk6fxgpNp6z/cm9ZtN+F1UUkx2iu54LBj7hTUqT0Lv/Gt
#dOp/ZDpmO40EXcrlCaTt+FNsKzNCFR4/UbRHs5PR/yL0a34PwldbN7pRTbB7q+6K
#7O9AOm6pvoCjf9Dbctf7P1wVtSfp0ioeSpwvpA03kCrBf7/lLeCIyFcxb4vZ+GJz
#VEiFuhW4VMwpnTuIw8aRdweMIuS2JJrFhp5yNE1/ZGS79ERUZefsupD3H6s84Biz
#k3g57Yh+EIv/7B54SfX2xRswd+pqKG9bArO7Lotk7OjCFZvPuLhFmYk82cZdRMo5
#cuDQ8CS6zhU34y3+uaofGmmGypL/m8utQVbszk0wvvRxg2GxVBs98rMyyLj6U/pQ
#6qQM5JZ5O25GI5Rx30bdcIJMWg7eyJ+SyHroX/E04PdiGaCJcjybxUMYqoSTlpq7
#vz0T5HganVS0vpBvYxufKMn16nghr45oiZeDIcJjY2XLonP5DWw+PRC0SFdBCcwY
#4yXZhgUtJBV7mrk2hrD9M34msH/uk2HPxEmBiZsd6lNopPABR6AW9d7l5S3nmOSr
#IHrntTLliUuDV+A8rtl7zsMx0nh21zf9bt2/VD4ImMgamDCiSsQKl2hlnr92V/4y
#HEtXjfNqxhun4QS7zupvSDcJDmBGyMHEkdk3PMw380jHYEXtQ1bzIGm2Yot3kJ+D
#BuVYy5VGOLVaMYJkZt+bYI5CnpJhVen3Oo2+Hzap3HW/8eDX9OYqg03g3Mmv12Lb
#NsgNY1rMwoOkJcmJpQypNC3kFesxzB9QsXjn2/atXdRD6tvvjfv8sJF2yYGuf3Qt
#to/60yaivoQ0CnSS4tKpWxKMMqbhWNe8p3sun+wHa3vQD4v/J8iXZV46+NhHF0LO
#rNxy1hsAD5sVg7CIoQXp5qPF53MqbdJuEFCfjDr3Pj/8J7NfwGqDTym8fP2aE4UY
#HfpVtKY+pdo2I4xhJDFXI6wP9CYYLH1N0yDuXaKe83hBm/3zGktfGkpUbt7pKbre
#GmH4WlbLxSi6f5lL33Q4siXcbCgSE+l9VoDBxJWnXSVSxF2AKjvmWffhXPx71W4T
#ZSE+IwHA/B6pcenxGNGsKg8wWMfMGR4wTRYvuORwT/xr3x5gQyG11MfYbzT+O9SJ
#4l8hFB0Wrs112UfQvP7odhsZmNiAe+cT2Tm19/y4VHuqZgc53QQGc6Ko1Jw/ePGB
#vz/Y2AXRPSuMPkMED8gsqgpsr6fbOnHc8J4W2hOFVdk4tdhhqSRyjUNP4CAFPKAV
#i4HgmSfHoRwpmlPLUTvfzEa/O9vUnamjMAVpuCOTovfqkEGbI28rQ/h4GbV2Vc56
#ug50Rm1gouoZpEhgm1DrgabQSRtIx6NAZ/G3pIGjB9yExZkeK/6ULh0KP8JC534u
#36IEUe0GOnL+B8V+EkC5ZKv3151uT9Y+XzRLAcb+aywX/RAHUxOXSJ/C0yzSbDu6
#nwnDzwF8JWyPnKl2UGfnge10matJC1p2oSfJNsyv71pMi6QFMA2jZahSOLjkAUsI
#PrZNkfeegsRP4Xc0qwBQ9d/JamBDLnAZPzkF52lfPfjF+iIzhQGNaK23wstkqI4v
#PzqcfWX4ip9h0SSDFjbLwi8oJoq1DN22OuyeQnh28Cr8JrWhQcFxqbWvGRrAops6
#XA6dbkj6fSMKF1cc45wnrSpO4t8+tT2/bD9JRc4xGO2grKKMWea5kd7wJFgwKDmr
#gIt2YC6z39qd2UV4Cbt/8JkTlqJTug5HO7j4u5p5v9xhBbkfiCe4W4muRLAChS9j
#dqPqx/qJkiiEy/LF5jcEg8YijHjsG6Pjtq7eT7u40aXnE9vM20HeX3+uOODWVd+7
#teFv+c/VozCmPJCDM/fGeqdqog/W2G5CkT1HVQrRzGjhEMxo+o9lsjoTLax+0gWD
#r5JMe/1UOCYQiWVgv+Nu/n0Tbq7RT/8Qq6WvueYfvjAjvM6O3S3ymwWaZBwV6CsJ
#DgYYECdsYlk1RWG70SZTy7hLqweDpgjrX636VI0R4Z+zhZQDzpWwOoaiXy0/ckyP
#kL4iy8HKU0pyLoQzWy0YlP+LGGZMuCZ/LOjBz7DBcDKzaTK4izSRceN3P4WfCEQy
#qjebtXX6QPcByjpKGEAcIayZHurTmMPvSYlZxBUuttpzHW2XnYVfaS4YqsrW42Pr
#QEASOo1GQdT/q1piyXxTk6MzbjsV8uNP9T+BFcvY2RVrbm1/Srgj5lWLNYPDzCmC
#FYABfNk7m8ExqrBZJRC8YIOmzD7OH2OIas5a++R/+6LU0h3m27Z2M4vaqW1LNBFr
#E7QrMaB/fs4EeQvH8FWOUDo97J6cfxSnDwZSzdZRqd1AC388TzEYO7zgqK7VoMul
#0WtZi10jQSzg/16gMtQPjf6oAQ7s00617UqdH+mKFaNthjyssQWVcgJ0xPAYPm9W
#r7SFA2H88aKPAb0VDvfsbMKNmhggRjgWWEnbkV9sTcXiePuZDXOh6gPFi03RoBZs
#vq0DA4cf6agRsljBJ65RXho+OXoPlOcOXDQch7U7td6uKKp84APTGD3za9RWUE22
#ONodVt3HBVmsui0hsBOA3O5Pkbh/bBj0wD7JoE1DkHcwHh524TacF+eo0A2somcF
#ThRniSiZcFcuk0rIOky8enlkpsPsA5jO/BBw5yeFt3U/xwficpi2ghr9GwBeJdpf
#dqbaR3hdXKN1sUom0UisoNtu6HlIDA6en1B60zOa2A/e8vcjskQDuBvku4/2V0KC
#Oq0PPQu24VXM27uvZtvy5Z9B1yvMhY5ovwoFdnSllJrNN+adgcmsnpUXVYD2QREY
#y3jn0h1v3HH2S5Z5XmdWDf1pnIKE4WQJpsgwdOB8+t419jph04EWxEVJ6YAmaTKE
#NvVKLlu2yxIjUIEGn0bdcjLSKUrARu4fQpah186Re4WDRrCSHwVOOWZ92E3JK7HV
#8RHr9xuFRkI8KBhopOSuInEha3A/X4MqGxNTNGMInk0A9GrUVGhAC984YYMOZTmY
#kjltOKxH9AarVR2VEXDDdtlEHslHx4sk50neZlP3haA2qrg8rZNxflWJCaUZtjiW
#gruhRGmMzgwlK5FqLYUYlXvOgM+2gxvwxTmuY/zjcOOpNOMzkJ8uIcTEVYO+GTp2
#qBt+/jgiKFBd/LzCDOQMs+wQ5+s9PjULWDVdyBgmNjDP5vPFIkSHtPgHU3I3/Eos
#iamHV6CMV6nwTM2k+TehouQhzS7KWtTi2XXO0AGclqcV7AHFK8x+4pPblgWGpnL3
#/dVeW9NFXo2x0f6ncEjxUeo0pD5po1rFq3SBGNjFO5ADs3V2R8FE8LDBzvNZVc+7
#PHjuEBnnWBKp0h9YALJe7MuwoJSDyg6pwD+nVQV6RxGFC/yFzXZT/ZnoI56PRekQ
#mIAl94c/pjGn4ILmI6j8WB2/W0LpvwTy41PySYVhdIJmg84jxEYiplPWoeO7wbB5
#BiJHD65GvNy4x0Y0zS4SXnrsk4KKBj/nTs5ZjyUi3QqONzZMQ+NEUKs16I+jD3UH
#0f/2YAXyFCQYUX3ODY5a4qwe+5UqtW8tqxZ36peHJ2QBJLEAPmszv0B5oe8k1d3v
#DDZq9DkXOiVvKQTDdP86NbPe9/Xfn7liEud+UcKwzAkTWSE6Ro0SxKR0tlsVvbLt
#VmwQmRdwRVddigeQkth5b4nRH0+j7L0IXe/Sov7iPPhViGfW9ztRwgNOSCQAnuCs
#GoiVZpEdMrVvxl1KjoHNWyaB/QxnnI5JKlFdxiMohLveY1A03kNakeO/6scLL87n
#JWYSF/4NcP1up4VOQpOEDrk7+MHkRnxa4gB4BI8P72IMgg46I1a9PWIeY/paPbB4
#/GN6MqV/DbMRjTE9wxS3hcHFgJTCOTQ5+4GLoAKItGDYfiwxoDSggJsJt5yOhhJ3
#NtFUYf/u2bdZkE4zpO43OFVeZnt/75o7yT0IjelBtR2LpNf86AL6HOKrLNv4uSc4
#zu2Ayvm5q+RzH58jeuNKUHfaWpwHUndLPGMvFevb6zUWOfmmcfoWCH7uEPMlAysj
#HLRXksAq6Tm3fRCWxs4mCvmhOQ+djLcKgRIf6wXQitlf91NAg3kYWDG0pi8RWS8q
#8eadmdyltFgYvD6v37pSt+SRboP+O3HXWjhZ8U1ZIaTbhUnKcm4p/Inax7MtDYVT
#Bwpr+KaZUmCA8XwATQ8SMAsie742JzluSyXwwiXat0nk4D8onZCQCUjmgTF5feIY
#7DoaKM+nQsVKPBS15zEimIW03G2Jxfvv/f0K/p+V8gRs+iTWfCCqsxOzECFjuz3I
#2BRd31I+WUQusotyJ00/3JH0grmJ/JDUCbHivSaBztKJ7+8UCx0MUQvkp5bYqZL0
#cmPeoHureHeGabFgXdTTrxyanOtm7j26eNPg/sn1AnLJAJp72ejUbcWdIDcX+VvL
#HOLnoJ+IYoGyY0oFxOkouWscItUlCl8WXt/ntD5hUiYmDeqwD58YsUiwym1tGNBD
#ffnDF2EpiOlObRLSP6vSz/HNFu90q0qGRBcRaO1tlMpJFZEcZY58LJKceUDB6xXU
#bE1+edMIYtGjxUUGJRRHMAJmcPL4bZ/6g2t6Rm9U8kqXZmjqe38ZDn65WHSnxkwE
#vtpMk2EVnj4IwcayCf2j2uFK4YmUA7qUwN09+0sGL7BRoKR+X5OeLp8RX2/8P6/H
#2IWchjRY4M/M3losq34hgdmFMML47PhcxRxHHiQPJkCIlpaAytzklGZ1r19UYODD
#s+6X/TmqjdQALhRCpO2S5xD2RVoHpNPOJuCBdw/7cjmFpcexSByGFAjhad9Bapm9
#nZqaMiOir6VuF8wemMF0f8251AzhTbtZtkhY7FaWY/o+uCuhn6tl66lBJhgcD/3f
#8aAvgst55Kr4YM1/jz/NzQeIsBQ4Nm5vCLRINBx2nYZVkoi45MzeE3ulherxjltp
#u/+cdVfvJrHUn4fgj6J/KRbSMN1RJQ0faKoyqFs+SvMkctDnfyPVTIYKHo8j0Gia
#AfsWRXdjGjQ/XsUVS3jB/IzkvpN/2zWN1Sh0nAVHmmuVLOJ80fHscD8ZKTqR9gsf
#oMBLUr7cFfigwESVAyOlUfc4oEiMyx1EtR5AomEqkt5tfGzIfWkt0id7vInNxn7S
#Z2oX51Z7Mcw1cnZsEDOZBKlTbMoKFzELpso1WlkQchvohFLELaynkaVA18d+3728
#kIF3jyCndJBzchm3MuehpxV+T6iYn0UXQlXLFEiLNrfwNt5mPzXc59LaEmQVf3u9
#kNoJqYdkpvfr7wUsY1CbFcvStt/WIWmiCgBbMPleO9NfP8uG48jw0DGBzB3eqEiK
#6XsAyIQaxDb+ZO6/TzwYFGW2/RazAz60dAGWfO2bcomsZF8jID03fCW5guPrOSGB
#GZ0i0QfrUUqjd4ksN2dF5C+4Dg2v2zDz9KG9ZrPrziiGES/4HJ1IDxbw8HMN/j+w
#gqP5JYjK+kLab+uxi+oWuCKeELDuyPTRIOObmasSGrQiPXXeeDiDQBkwu9t4R4vN
#hCrFTLytB0oN1BhAIqFWVJc08Lod09XDOfP1Igl30DkzZGBurllxxc0/Wdsgseqg
#h8x0jBhNR9CqtDrWo8etm7VAb0xA4XunP7Z9e8NvmJSFO1NUHeNhcaoP61NTfHZm
#RcbhV/UN/WojKZD/2BlIMj7JwJYp6WeHmI06CRxnZn0qIXt/ftsaQ8licmVwh/Og
#lPCPSP6S0aDxj/HgFNyzZSaX53260vMEV2mH69mubMKboGlR8RWFM5egBgOBlZoK
#gN5n9kmJ6GRw/DXHY5XPhABg4HtNU3zlwDgqQAvp1ZN84qKADu9TV5yxpKyhcEUg
#/+jwtv87rrVL3Sx/ZWBvL0qO6G6iFN+ic/qi/Mx1wjVNHOc1PoGMPLmvy2DwJhF1
#MRwZZYM13uFkkwwtDed1En4vB8hBr3B9fkwu7qPKlVQJEzJ7rc3vBgweLEJNYXiG
#scLX2Q08TVVvccL6+zQ9QVF3iXCho7jF5RIgOoSOn9U2UpOVqwd0kMTqAAAAAAAA
#AAAAAAAAAAAAAAAHFB0jKTA1Og==
#-----END ML-DSA-87 SIGNATURE-----
