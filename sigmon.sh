#!/bin/sh
# ============================================================================================================================
# SIGMON - release signing for shell scripts and web pages (private: never publish this tool, its settings or your keys)
# Runs in Git Bash, or any POSIX shell with OpenSSL 1.1 or later. Signs files with ECDSA P-256 or RSA-PSS 4096 (SHA-256 both);
# the signature sits at the end of each file in a comment block (inside <!-- --> for web pages), and the public key that
# checks it sits inside the script, in its key block.
#
# Usage:
#   sh signing/sigmon.sh                                : menu: each project's release flow step by step, key changes, tools
#   sh signing/sigmon.sh -sign <project> [file ...]     : sign a project's files (all, or the ones named) into its release folder
#   sh signing/sigmon.sh -signfile <file> [folder] [m]  : sign one file into a folder (default: release/ beside it); m = method
#   sh signing/sigmon.sh -verify <file> [file ...]      : check signed files against your public key(s)
#   sh signing/sigmon.sh -status <project>              : show a project's seven steps: what is done, and what to do
#   sh signing/sigmon.sh -putkey <project>              : write your public key(s) into the project's key block
#   sh signing/sigmon.sh -snippet <project>             : print the code SIGMON adds to a script (key block and update check)
#   sh signing/sigmon.sh -projects                      : list the projects
#   sh signing/sigmon.sh -fingerprint                   : show the public keys and their fingerprints
#
# Signing methods (m): ecdsa = ECDSA P-256 + SHA-256 (deterministic, RFC 6979); rsapss = RSA-PSS 4096 + SHA-256, salt length 32.
#
# Files:
#   ~/.sigmon/sigmon.cfg                                : settings: key folder, key name, openssl command (SIGMON_HOME moves it)
#   ~/.sigmon/projects/<name>.cfg                       : one per project: folders, files, method, key block, check command
#   ~/.sigmon/backups/<file>.<date>                     : a script as it was before SIGMON wrote a key or code into it
#   ~/.sigmon/keychange-<method>                        : a key change between its switch and the last project's release
#   <key folder>/<key name>.key, .pub                   : the ECDSA key pair (private key AES-256 encrypted with your passphrase)
#   <key folder>/<key name>-rsa.key, -rsa.pub           : the RSA-PSS key pair
#   <key folder>/<key name>[-rsa]-next.key, .pub        : a new key pair waiting to take over (Change a key)
#   <key folder>/retired/                               : keys that were replaced
# ============================================================================================================================

toolversion="1.2.1"
sigmonhome="${SIGMON_HOME:-$HOME/.sigmon}"
cfgfile="$sigmonhome/sigmon.cfg"
projdir="$sigmonhome/projects"
methodlist="ecdsa rsapss"  # signing methods in menu order; a new one (e.g. ed25519) adds its name here and a branch in each m* function

# Defaults, overridden by sigmon.cfg
keydir=""
keyname="sigmon-release"
opensslbin="openssl"

CRed="\033[1;31m"
CGreen="\033[1;32m"
CYellow="\033[1;33m"
CWhite="\033[1;37m"
CDkGray="\033[1;90m"
InvGreen="\033[1;42m"
InvRed="\033[1;41m"
CClear="\033[0m"

sigbegin="#-----BEGIN SIGNATURE-----"
sigend="#-----END SIGNATURE-----"
work=""
interactive=0  # 1 when typing at a terminal: screens are cleared, results wait for Enter, errors stay 3 s; off for piped input
[ -t 0 ] && [ -t 1 ] && interactive=1
[ -n "$SIGMON_INTERACTIVE" ] && interactive="$SIGMON_INTERACTIVE"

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
# mvalid $1=method succeeds for a method SIGMON knows

mvalid() {
  case " $methodlist " in *" $1 "*) [ -n "$1" ] ;; *) return 1 ;; esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# mlabel $1=method prints its full name

mlabel() {
  case "$1" in
    ecdsa) echo "ECDSA P-256 + SHA-256" ;;
    rsapss) echo "RSA-PSS 4096 + SHA-256" ;;
    *) echo "unknown method ($1)" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# mshort $1=method prints its short name

mshort() {
  case "$1" in
    ecdsa) echo "ECDSA P-256" ;;
    rsapss) echo "RSA-PSS 4096" ;;
    *) echo "$1" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# mabout $1=method prints one plain line on when to choose it

mabout() {
  case "$1" in
    ecdsa) echo "smaller signature (2 lines) and faster; the default choice" ;;
    rsapss) echo "larger signature (11 lines), slower but widely supported method" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# msuffix $1=method prints what its key files add to the key name (ECDSA has none, so a plain <name>.key pair is ECDSA)

msuffix() {
  case "$1" in
    rsapss) echo "-rsa" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# mgenargs $1=method prints the openssl genpkey arguments that make its key

mgenargs() {
  case "$1" in
    ecdsa) echo "-algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve" ;;
    rsapss) echo "-algorithm RSA -pkeyopt rsa_keygen_bits:4096" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# msignargs $1=method prints the openssl dgst -sign options (ECDSA: deterministic nonces, RFC 6979; RSA: PSS, salt length 32)

msignargs() {
  case "$1" in
    ecdsa) echo "-sigopt nonce-type:1" ;;
    rsapss) echo "-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# mverifyargs $1=method prints the openssl dgst -verify options

mverifyargs() {
  case "$1" in
    rsapss) echo "-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# mrouterhint $1=method prints text found in a script's own releasesigverify when that check can verify this method

mrouterhint() {
  case "$1" in
    ecdsa) echo "dgst -sha256 -verify" ;;
    rsapss) echo "rsa_padding_mode:pss" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# mofkey $1=public key file prints the method its key belongs to

mofkey() {
  case "$(ossl pkey -pubin -in "$1" -text -noout 2>/dev/null | tr -d '\r')" in
    *Modulus*) echo rsapss ;;
    *prime256v1*|*P-256*) echo ecdsa ;;
    *) return 1 ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# mkeypaths $1=method sets mk, mp (key pair) and mnk, mnp (the next pair) for that method

mkeypaths() {
  local s
  s="$(msuffix "$1")"
  mk="$keydir/$keyname$s.key"; mp="$keydir/$keyname$s.pub"
  mnk="$keydir/$keyname$s-next.key"; mnp="$keydir/$keyname$s-next.pub"
}

# ----------------------------------------------------------------------------------------------------------------------------
# mkeyinfo $1=method sets mfp (its public key's fingerprint) and mtype (the method the key file really holds), cached for this run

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
# mnames $1=method sets ml (full name) and ms (short name) without starting a subshell

mnames() {
  case "$1" in
    ecdsa) ml="ECDSA P-256 + SHA-256"; ms="ECDSA P-256" ;;
    rsapss) ml="RSA-PSS 4096 + SHA-256"; ms="RSA-PSS 4096" ;;
    *) ml="unknown method ($1)"; ms="$1" ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# mhintsall prints "method=hint;..." for every method, the text that shows a script's own check can verify it

mhintsall() {
  local m
  for m in $methodlist; do printf '%s=%s;' "$m" "$(mrouterhint "$m")"; done
}

# ----------------------------------------------------------------------------------------------------------------------------
# mhaskey $1=method succeeds when that method's key pair exists

mhaskey() {
  mkeypaths "$1"
  [ -f "$mk" ] && [ -f "$mp" ]
}

# ----------------------------------------------------------------------------------------------------------------------------
# methodswithkeys prints the methods that have a key pair, space separated

methodswithkeys() {
  local m out=""
  for m in $methodlist; do mhaskey "$m" && out="${out:+$out }$m"; done
  echo "$out"
}

# ===== General helpers =====

# ----------------------------------------------------------------------------------------------------------------------------
# loadcfg reads the settings

loadcfg() {
  [ -f "$cfgfile" ] && . "$cfgfile"
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# savecfg writes the settings

savecfg() {
  mkdir -p "$sigmonhome" || return 1
  {
    echo "keydir=\"$keydir\""
    echo "keyname=\"$keyname\""
    echo "opensslbin=\"$opensslbin\""
  } > "$cfgfile"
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
# normpath $1 prints a typed path in this shell's form: ~ expanded, C:\... converted with cygpath when present

normpath() {
  local p="$1"
  case "$p" in "~") p="$HOME" ;; "~/"*) p="$HOME/${p#??}" ;; esac
  case "$p" in [A-Za-z]:*) which cygpath >/dev/null 2>&1 && p="$(cygpath -u "$p")" ;; esac
  printf '%s' "$p"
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
# readsecret $1=variable $2=prompt reads a passphrase without echo

readsecret() {
  local v
  printf "%s" "$2"
  stty -echo 2>/dev/null
  IFS= read -r v
  stty echo 2>/dev/null
  echo ""
  eval "$1=\$v"
}

# ----------------------------------------------------------------------------------------------------------------------------
# unlockkey $1=method asks for that private key's passphrase once per run and checks it opens the key

unlockkey() {
  local m="$1" tries=0 p have
  eval "have=\${signpass_$m:-}"
  [ -n "$have" ] && return 0
  mkeypaths "$m"
  hl "Your private key is encrypted. Type its passphrase to sign (it is never shown or stored)."
  blank
  while [ "$tries" -lt 3 ]; do
    readsecret p "  Passphrase for $mk: "
    if printf '%s\n' "$p" | ossl pkey -in "$mk" -passin stdin -noout >/dev/null 2>&1; then
      eval "signpass_$m=\$p"
      return 0
    fi
    say fail "That passphrase does not open the key."
    tries=$((tries + 1))
  done
  return 1
}

# ----------------------------------------------------------------------------------------------------------------------------
# filetype $1=name prints html (.asp/.htm/.html, block inside <!-- -->), none (formats SIGMON can't sign) or hash (# block)

filetype() {
  ftype "$1"
  echo "$ft"
}

# ----------------------------------------------------------------------------------------------------------------------------
# ftype $1=name sets ft the way filetype prints it, without starting a subshell (the release flow calls it often)

ftype() {
  case "$1" in
    *.[Aa][Ss][Pp]|*.[Hh][Tt][Mm]|*.[Hh][Tt][Mm][Ll]) ft=html ;;
    *.[Jj][Ss]|*.[Mm][Jj][Ss]|*.[Cc][Ss][Ss]|*.[Jj][Ss][Oo][Nn]|*.[Pp][Nn][Gg]|*.[Jj][Pp][Gg]|*.[Jj][Pp][Ee][Gg]|*.[Gg][Ii][Ff]|*.[Ii][Cc][Oo]|*.[Ss][Vv][Gg]) ft=none ;;
    *.[Zz][Ii][Pp]|*.[Gg][Zz]|*.[Tt][Gg][Zz]|*.[Tt][Aa][Rr]|*.[Ii][Pp][Kk]|*.[Bb][Ii][Nn]|*.[Ee][Xx][Ee]|*.[Pp][Dd][Ff]) ft=none ;;
    *) ft=hash ;;
  esac
}

# ----------------------------------------------------------------------------------------------------------------------------
# fileversion $1=file prints its version: version=/Version= for a script, a vN.N in a comment on a page's first lines

fileversion() {
  if { ftype "$1"; [ "$ft" = "html" ]; }; then
    head -n 5 "$1" | sed -n 's/^<!--.*[[:space:]]v\([0-9][0-9.]*\)[^0-9.].*-->.*$/\1/p' | head -n 1
  else
    sed -n "s/^[Vv]ersion=[\"']\{0,1\}\([^\"' #]*\).*/\1/p" "$1" | head -n 1
  fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# vercmp $1 $2 compares dotted versions: prints -1, 0 or 1

vercmp() {
  awk -v a="$1" -v b="$2" 'BEGIN { na = split(a, x, "."); nb = split(b, y, "."); n = (na > nb) ? na : nb
    for (i = 1; i <= n; i++) { if ((x[i] + 0) < (y[i] + 0)) { print -1; exit } if ((x[i] + 0) > (y[i] + 0)) { print 1; exit } } print 0 }'
}

# ----------------------------------------------------------------------------------------------------------------------------
# syntaxcmd $1=file prints the syntax check for a shell script (bash -n, else dash -n or sh -n), nothing for other files

syntaxcmd() {
  local l
  { ftype "$1"; [ "$ft" = "hash" ]; } || return 0
  l="$(head -n 1 "$1" 2>/dev/null)"
  case "$l" in
    '#!'*bash*) echo "bash -n"; return 0 ;;
    '#!'*/sh|'#!'*/sh' '*|'#!'*/ash*|'#!'*/dash*|'#!'*env' 'sh*) ;;
    '#!'*) return 0 ;;
    *) case "$1" in *.sh) ;; *) return 0 ;; esac ;;
  esac
  if which dash >/dev/null 2>&1; then echo "dash -n"; else echo "sh -n"; fi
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
# stripsig $1=file $2=output writes the content without an existing signature block and its Signed line

stripsig() {
  local n end
  n="$(grep -n "^$sigbegin\$" "$1" | head -n 1 | cut -d: -f1)"
  if [ -z "$n" ]; then
    cp "$1" "$2"
    return 0
  fi
  end=$((n - 1))
  [ "$(sed -n "${end}p" "$1")" = "<!--" ] && end=$((end - 1))
  head -n "$end" "$1" | awk '{ l[NR] = $0 } END { if (l[NR] ~ /^(#Signed: |<!-- Signed: )/) NR--; for (i = 1; i <= NR; i++) print l[i] }' > "$2"
}

# ----------------------------------------------------------------------------------------------------------------------------
# splitsigned $1=file $2=hash|html $3=folder writes body and sig there: 0 ok, 1 malformed, 3 no block (the router's rules)

splitsigned() {
  local f="$1" t="$2" d="$3" n start
  n="$(grep -n "^$sigbegin\$" "$f" | head -n 1 | cut -d: -f1)"
  [ -n "$n" ] || return 3
  start="$n"
  if [ "$t" = "html" ]; then
    [ "$n" -gt 1 ] && [ "$(sed -n "$((n - 1))p" "$f")" = "<!--" ] || return 1
    start=$((n - 1))
  fi
  head -n "$((start - 1))" "$f" > "$d/body"
  tail -n "+$start" "$f" > "$d/block"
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
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# verifyfile $1=file $2=hash|html $3=PEM key file: 0 ok, 1 bad, 3 no block; sets vfp/vmethod to the matching key's fingerprint and method

verifyfile() {
  local f="$1" t="$2" keys="$3" d rc i cnt m
  vfp=""; vmethod=""
  mkwork
  d="$work/v.$$"
  rm -rf "$d"; mkdir -p "$d"
  splitsigned "$f" "$t" "$d"
  rc=$?
  if [ "$rc" -ne 0 ]; then rm -rf "$d"; return "$rc"; fi
  cnt="$(tr -d '\r' < "$keys" | splitkeys "$d")"
  i=1
  while [ "$i" -le "$cnt" ]; do
    m="$(mofkey "$d/k$i")"
    if [ -n "$m" ] && ossl dgst -sha256 -verify "$d/k$i" $(mverifyargs "$m") -signature "$d/sig" "$d/body" >/dev/null 2>&1; then
      vfp="$(pubfingerprint "$d/k$i")"; vmethod="$m"
      rm -rf "$d"
      return 0
    fi
    i=$((i + 1))
  done
  rm -rf "$d"
  return 1
}

# ----------------------------------------------------------------------------------------------------------------------------
# tampercopy $1=file $2=output changes one character in the middle of the signed part, to prove a tampered copy fails

tampercopy() {
  local f="$1" out="$2" n mid
  n="$(grep -n "^$sigbegin\$" "$f" | head -n 1 | cut -d: -f1)"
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
      s="$(msuffix "$m")"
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
  hl "The private key is stored encrypted with a passphrase you choose now. You type it each time you sign."
  hl "It can't be recovered: without it, or without the key file, you can never sign with this key again."
  blank
  while true; do
    readsecret p1 "  New passphrase (12+ characters recommended): "
    if [ "${#p1}" -lt 8 ]; then say fail "Use at least 8 characters."; continue; fi
    readsecret p2 "  Type it again: "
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
  keycachereset
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# askmethod $1=default $2=intro line prints the method picked by number (Enter = default)

askmethod() {
  local i m sel def=1
  {
    [ -n "$2" ] && hl "$2"
    i=0
    for m in $methodlist; do
      i=$((i + 1))
      [ "$m" = "$1" ] && def="$i"
      printf "    ${CGreen}(%d)${CClear} %-24s %s%s\n" "$i" "$(mlabel "$m")" "$(mabout "$m")" "$(mhaskey "$m" && echo " (you have this key)")"
    done
    echo ""
    printf "  Signing method (1-%d) [%d]: " "$i" "$def"
  } >&2
  read -r sel
  [ -z "$sel" ] && sel="$def"
  case "$sel" in ''|*[!0-9]*) say fail "Pick a number." >&2; return 1 ;; esac
  m="$(echo $methodlist | tr ' ' '\n' | sed -n "${sel}p")"
  [ -n "$m" ] || { say fail "No method number $sel." >&2; return 1; }
  echo "$m"
}

# ===== Projects =====

# ----------------------------------------------------------------------------------------------------------------------------
# projectnames prints the project names, one per line

projectnames() {
  local f
  for f in "$projdir"/*.cfg; do
    [ -f "$f" ] && basename "$f" .cfg
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# findproject $1=name prints the project's stored name, matched without regard to case

findproject() {
  local n want
  want="$(printf '%s' "$1" | tr 'A-Z' 'a-z')"
  for n in $(projectnames); do
    [ "$(printf '%s' "$n" | tr 'A-Z' 'a-z')" = "$want" ] && { echo "$n"; return 0; }
  done
  return 1
}

# ----------------------------------------------------------------------------------------------------------------------------
# loadproject $1=name reads a project into p_name, p_sourcedir, p_files, p_releasedir, p_method, p_nextmethod, p_keyblock, p_checkcmd, p_checkcode

loadproject() {
  local n
  n="$(findproject "$1")" || { say fail "No project named $1. Start one with New project (n) on the main menu."; return 1; }
  p_name=""; p_sourcedir=""; p_files=""; p_releasedir=""; p_keyblock=""; p_checkcmd=""; p_method=""; p_nextmethod=""; p_checkcode=""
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
    echo "p_keyblock=\"$p_keyblock\""
    echo "p_checkcode=\"$p_checkcode\""
    printf "p_checkcmd='%s'\n" "$(printf '%s' "$p_checkcmd" | sed "s/'/'\\\\''/g")"
  } > "$projdir/$p_name.cfg"
}

# ----------------------------------------------------------------------------------------------------------------------------
# projkeys $1=output writes the keys the loaded project's key block should hold: its method's (current and new), and the next method's during a switch

projkeys() {
  : > "$1"
  methodkeys "$p_method" "$1"
  [ -n "$p_nextmethod" ] && [ "$p_nextmethod" != "$p_method" ] && methodkeys "$p_nextmethod" "$1"
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# checksupports $1=file $2=method succeeds when that file's releasesigverify can verify the method

checksupports() {
  grep -qF -- "$(mrouterhint "$2")" "$1" 2>/dev/null
}

# ----------------------------------------------------------------------------------------------------------------------------
# scanawk is awk code shared by findkeyblocks and projfacts: it follows here-documents and functions to find key blocks by content

scanawk='
function scaninit() {
  hd1 = "<<-?[ \t]*" q "[A-Za-z_][A-Za-z0-9_]*" q "[ \t]*$"
  hd2 = "<<-?[ \t]*\"[A-Za-z_][A-Za-z0-9_]*\"[ \t]*$"
  hd3 = "<<-?[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*$"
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
  if (match(l, hd1) || match(l, hd2) || match(l, hd3)) {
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
  mkeyinfo "$p_method"; t1="$mpt"; t2=""
  [ -n "$p_nextmethod" ] && { mkeyinfo "$p_nextmethod"; t2="$mpt"; }
  kx="$(cat "$work/pkx.pem")"
  SIGMON_K1="$t1" SIGMON_K2="$t2" SIGMON_KX="$kx" awk -v BINMODE=3 -v map="$map" -v hints="$methodhints" -v q="'" "$scanawk"'
    function reset() { cr = 0; ver = ""; signed = ""; keys = ""; pk = 0; sig = 0; for (h in hm) seen[h] = 0; scanreset() }
    function emit(   s, h) {
      scandone()
      s = ""; for (h in hm) if (seen[h]) s = s (s == "" ? "" : ",") h
      gsub(/[|]/, "/", signed); gsub(/[|]/, "/", ver)
      printf "%s|%d|%s|%d|%s|%s|%d|%d|%d|%s|%d|%d|%d|%d\n", lab[fi], cr, ver, chk, s, signed, (keys != ""), (k1 != "" && index(keys, k1) > 0), (k2 != "" && index(keys, k2) > 0), blocks, loose, fn1, rpk, rso
    }
    BEGIN {
      split(map, lab, " "); fi = 0; k1 = ENVIRON["SIGMON_K1"]; k2 = ENVIRON["SIGMON_K2"]; kx = ENVIRON["SIGMON_KX"]; scaninit()
      n = split(hints, hl, ";"); for (i = 1; i <= n; i++) if (hl[i] != "") { e = index(hl[i], "="); hm[substr(hl[i], 1, e - 1)] = substr(hl[i], e + 1) }
    }
    FNR == 1 { if (fi) emit(); fi++; reset(); html = (tolower(FILENAME) ~ /\.(asp|htm|html)$/) }
    {
      l = $0
      if (l ~ /\r$/) { cr = 1; sub(/\r$/, "", l) }
      if (!sig && l == "#-----BEGIN SIGNATURE-----") sig = 1
      if (ver == "") {
        if (html) {
          if (FNR <= 5 && l ~ /^<!--.*-->/) { s = l; while (match(s, /[ \t]v[0-9][0-9.]*/)) { ver = substr(s, RSTART + 2, RLENGTH - 2); s = substr(s, RSTART + RLENGTH) } }
        } else if (l ~ /^[Vv]ersion=/) { v = substr(l, 9); sub("^[\"" q "]", "", v); sub("[\"" q " #].*", "", v); ver = v }
      }
      for (h in hm) if (!seen[h] && index(l, hm[h])) seen[h] = 1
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
# kbpick sets kb_* for the loaded project (after projfacts): the key block named p_keyblock, else the only one found; kb_count counts all

kbpick() {
  local i f b first="" firstf="" firsti=""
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
      if [ -z "$kb_file" ] && [ "${b%%:*}" = "$p_keyblock" ]; then kbset "$b"; kb_file="$f"; kb_fi="$i"; fi
    done
  done
  if [ -z "$kb_file" ] && [ "$kb_count" -eq 1 ]; then
    kbset "$first"; kb_file="$firstf"; kb_fi="$firsti"; kb_adopted=1
  fi
  [ -n "$kb_file" ] || kb_name=""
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
  local i f t=0 bad="" files="" last="" pms pns v sup
  fs_block=0; fs_warn=0; fs_stop=""; fs_firstblock=""; fs_relkeys=0
  mnames "$p_method"; pms="$ms"
  mnames "$p_nextmethod"; pns="$ms"
  if ! mvalid "$p_method"; then fsset 1 block "not chosen yet" "pick a signing method; SIGMON makes its key if you have none"
  else
    mkeyinfo "$p_method"
    if [ ! -f "$mk" ] || [ ! -f "$mp" ]; then fsset 1 block "no $pms key yet" "SIGMON makes it in this step"
    elif [ "$mtype" != "$p_method" ]; then fsset 1 block "${mp##*/} is not a $pms key" "check the key name under Tools, Settings"
    else
      v="$pms, key $mfps..."
      [ -n "$p_nextmethod" ] && v="$v; switching to $pns (step 1 shows where the switch is)"
      [ -f "$mnk" ] && v="$v; a new key is waiting (Change a key, k on the main menu)"
      fsset 1 done "$v"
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
    elif [ "$ft" = "none" ]; then bad="$bad; $f is a format SIGMON can't sign"
    elif pf "s$i" cr; [ "$pv" = "1" ]; then bad="$bad; $f has Windows (CRLF) line endings: convert it to LF"
    else pf "s$i" ver; files="${files:+$files, }$f${pv:+ v$pv}"; fi
    [ "$ft" = "hash" ] && t=1
    pf "r$i" signed; [ -n "$pv" ] && [ -z "$last" ] && last="$pv"
    pf "r$i" keys; [ "$pv" = "1" ] && [ "$ft" = "hash" ] && fs_relkeys=1
  done
  if [ -z "$p_files" ]; then fsset 3 block "none picked" "pick the script, and its web page if it has one"
  elif [ -n "$bad" ]; then fsset 3 block "${bad#; }" "fix the file, or change the list"
  else fsset 3 done "$files${p_checkcmd:+; check command set}"; fi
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
  elif [ "$kb_count" -gt 1 ]; then fsset 5 block "$kb_count key blocks found: pick the one SIGMON keeps current" "pick it in step 5"
  elif [ "$p_keyblock" = "-" ]; then fsset 5 warn "none, by your choice: nothing can check the signature" "step 5 adds one"
  elif [ "$kb_loose" != "0" ]; then fsset 5 fix "a public key at line $kb_loose of $kb_loosefile isn't inside a key block" "let SIGMON add a key block, or put the key in one"
  else fsset 5 fix "no key block in $kb_hashfile yet" "let SIGMON add one, or sign without one"; fi
  if [ "$t" -eq 0 ]; then fsset 6 skip "not used: the project has no shell script"
  elif [ "$kb_chk" != "0" ]; then
    pf "s$kb_chkfi" sup; sup=",$pv,"
    v="releasesigverify in $kb_chkfile, line $kb_chk"
    case "$sup" in
      *",$p_method,"*)
        if [ -z "$p_nextmethod" ]; then fsset 6 done "$v checks $pms"
        else
          case "$sup" in
            *",$p_nextmethod,"*) fsset 6 done "$v checks $pms and $pns" ;;
            *) fsset 6 warn "$v can't check $pns signatures yet" "step 6 replaces it with SIGMON's version" ;;
          esac
        fi ;;
      *) fsset 6 warn "$v can't check $pms signatures" "step 6 replaces it with SIGMON's version" ;;
    esac
  elif [ -z "$kb_name" ]; then
    if [ "$p_keyblock" = "-" ]; then fsset 6 skip "not used without a key block"; else fsset 6 wait "after step 5: it reads the key block"; fi
  elif [ "$p_checkcode" = "skip" ]; then fsset 6 opt "none, by your choice: updates are installed without a check" "step 6 adds it"
  else fsset 6 ask "none yet (optional)" "add it, or say your script doesn't need it"; fi
  fs_relwarn=""
  if [ -n "$kb_fi" ]; then
    pf "r$kb_fi" keys
    if [ "$pv" = "1" ]; then pf "r$kb_fi" k1; [ "$pv" = "1" ] || fs_relwarn="users of the last release hold another key and will refuse this one"; fi
  fi
  if [ "$fs_block" -gt 0 ]; then fsset 7 wait "after the steps marked to do"
  elif [ -n "$fs_relwarn" ]; then fsset 7 warn "ready, but $fs_relwarn" "see Change a key (k), or the method switch in step 1"
  else fsset 7 ready "ready${last:+; last signed $last}"; fi
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# flowshow $1=status (adds what to do under open steps) $2=step being worked on prints the seven steps with their state

flowshow() {
  local i tag text d c w mark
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
    printf "  %b %s  %-15s ${c}%-9s${CClear} %s\n" "$mark" "$i" "$fsn" "$w" "$text"
    if [ "$1" = "status" ] && [ -n "$d" ]; then
      case "$tag" in block|fix|ask|warn) printf "                                 ${CDkGray}-> %s${CClear}\n" "$d" ;; esac
    fi
  done
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# projectcounts sets cl_block, cl_stop and cl_warn for the loaded project, worked out once per screen (stcreset starts a new screen)

projectcounts() {
  local key v
  key="stc_$(printf '%s' "$p_name" | tr -c 'A-Za-z0-9_' '_')"
  eval "v=\${$key:-}"
  if [ -n "$v" ]; then cl_block="${v%%|*}"; v="${v#*|}"; cl_stop="${v%%|*}"; cl_warn="${v#*|}"; return 0; fi
  flowstate
  cl_block="$fs_block"; cl_stop="$fs_stop"; cl_warn="$fs_warn"
  eval "$key=\"\$cl_block|\$cl_stop|\$cl_warn\""
  stckeys="$stckeys $key"
}

# ----------------------------------------------------------------------------------------------------------------------------
# stcreset forgets the project states worked out for the last screen

stcreset() {
  local k
  for k in $stckeys; do unset "$k"; done
  stckeys=""
}

# ----------------------------------------------------------------------------------------------------------------------------
# projectstate prints a short status for the loaded project from projectcounts: ready, ready with warnings, or the step to do

projectstate() {
  if [ "$cl_block" -gt 0 ]; then printf "${CYellow}step %s to do before signing${CClear}" "$cl_stop"
  elif [ -n "$cl_stop" ]; then printf "${CYellow}step %s to do${CClear}" "$cl_stop"
  elif [ "$cl_warn" -gt 0 ]; then printf "${CYellow}ready, %s warning(s)${CClear}" "$cl_warn"
  else printf "${CGreen}ready${CClear}"; fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# projectblock $1=number (or empty) prints the loaded project's list entry: name, method, state, folders and files

projectblock() {
  local f fl="" rel sl=""
  for f in $p_files; do fl="${fl:+$fl, }$f"; done
  for f in $p_files; do
    rel="$p_releasedir/$f"
    [ -n "$p_releasedir" ] && [ -f "$rel" ] && sl="$(signedline "$rel")" && [ -n "$sl" ] && break
  done
  projectcounts
  if [ -n "$1" ]; then printf "    ${CGreen}(%s)${CClear} %-14s" "$1" "$p_name"; else printf "    %-18s" "$p_name"; fi
  printf " %-24s %b\n" "$(mshort "$p_method")$([ -n "$p_nextmethod" ] && echo " -> $(mshort "$p_nextmethod")")" "$(projectstate)"
  printf "        ${CDkGray}source ${CClear} %s\n" "${p_sourcedir:-not set}"
  printf "        ${CDkGray}files  ${CClear} %s\n" "${fl:-none}"
  printf "        ${CDkGray}release${CClear} %s%s\n" "${p_releasedir:-not set}" "${sl:+   last signed $sl}"
}

# ----------------------------------------------------------------------------------------------------------------------------
# listprojects $1=numbered (1) prints every project's entry

listprojects() {
  local n i=0
  for n in $(projectnames); do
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
  names="$(projectnames)"
  if [ -z "$names" ]; then say fail "No projects yet. Start one with New project (n) on the main menu."; return 1; fi
  echo ""
  stcreset
  listprojects 1
  cnt="$(echo "$names" | grep -c .)"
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
# candidates $1=folder prints the files there SIGMON could sign: .sh, web pages, and files starting with #!

candidates() {
  local f b
  for f in "$1"/*; do
    [ -f "$f" ] || continue
    b="$(basename "$f")"
    case "$b" in *' '*) continue ;; esac
    ftype "$b"; case "$ft" in none) continue ;; html) echo "$b"; continue ;; esac
    case "$b" in *.sh) echo "$b"; continue ;; esac
    [ "$(head -c 2 "$f" 2>/dev/null)" = "#!" ] && echo "$b"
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
    { ftype "$n"; [ "$ft" = "none" ]; } && { say fail "$n: SIGMON signs shell-style (#) files and web pages only." >&2; return 1; }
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
# keywho $1=fingerprint sets who to whose key it is: one of yours (current, new or retired) or not one of yours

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
    [ "$who" = "not one of your keys" ] && lk_foreign=$((lk_foreign + 1))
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
  [ "$kb_hk1" = "1" ] || [ "$kb_n" = "0" ] || say warn "$kb_name held a key that isn't your current $(mshort "$p_method") key; it is replaced."
  writekeys "$p_sourcedir/$kb_file" "$kb_start" "$kb_end" "$work/pkx.pem" "$kb_name"
}

# ----------------------------------------------------------------------------------------------------------------------------
# putkeysall $1=method (empty = all) writes the keys into the key block of every project using that method

putkeysall() {
  local n
  for n in $(projectnames); do
    loadproject "$n" >/dev/null || continue
    [ -z "$1" ] || [ "$p_method" = "$1" ] || [ "$p_nextmethod" = "$1" ] || continue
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
  local m def
  stephead 1 "Signing key"
  if [ -n "$p_nextmethod" ]; then vmethodswitch; return $?; fi
  hl "SIGMON signs with your private key, which only you hold: it stays on this PC, encrypted with a passphrase. Copies of"
  hl "your script check each signature with the matching public key, which SIGMON writes into the script in step 5."
  hl "One key per method serves all of your projects. Both methods are secure; ECDSA is the usual choice."
  def="$p_method"
  [ -n "$def" ] || def="$(methodswithkeys | cut -d' ' -f1)"
  [ -n "$def" ] || def="ecdsa"
  m="$(askmethod "$def")" || return 1
  if [ -n "$p_method" ] && [ "$m" != "$p_method" ] && [ -f "$projdir/$p_name.cfg" ]; then
    if releasedwithkeys; then vmethodswitch "$m"; return $?; fi
    say info "No release of $p_name holds a key yet, so it switches to $(mshort "$m") at once."
  fi
  p_method="$m"
  mkeyinfo "$m"
  if ! mhaskey "$m"; then
    echo ""
    hl "You have no $(mshort "$m") key yet, so SIGMON makes one now."
    genkeypair "$m" "$mk" "$mp" || return 1
    mkeyinfo "$m"
    echo ""
    say ok "Private key: $mk (encrypted)"
    say ok "Public key:  $mp"
    say info "Fingerprint: $mfp"
    hl "Back the key up now (Tools, t on the main menu, then Back up keys) and keep the passphrase safe. Without both you"
    hl "can't sign with this key again, and copies of your script would refuse releases signed with any other key."
  else
    echo ""
    say ok "Signing with your $(mshort "$m") key, ${mk##*/} (fingerprint $mfps...)."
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
  if findproject "$n" >/dev/null && [ "$(findproject "$n")" != "$p_name" ]; then say fail "A project named $(findproject "$n") already exists."; return 1; fi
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
  local v
  stephead 3 "Files to sign"
  hl "Pick the files you publish: usually the script, plus its web page if it has one. Files signed before are fine: SIGMON"
  hl "replaces the old signature when it signs. It signs shell-style (#) files and web pages (.asp, .htm, .html)."
  [ "$fs_tag3" = "block" ] && [ -n "$p_files" ] && { echo ""; say fail "$fs_text3"; }
  v="$(askfiles "$p_sourcedir" "$p_files")" || return 1
  p_files="$v"
  echo ""
  hl "Optional: a command SIGMON runs in the source folder before every signing, to catch mistakes (for example, a script"
  hl "that checks the version numbers agree). If it fails, nothing is signed and its message is shown."
  blank
  if [ -n "$p_checkcmd" ]; then printf "  Check command [%s] (Enter keeps it, - removes it): " "$p_checkcmd"; else printf "  Check command (Enter for none): "; fi
  read -r v || v=""
  if [ "$v" = "-" ]; then p_checkcmd=""; elif [ -n "$v" ]; then p_checkcmd="$v"; fi
  saveproject
}

# ----------------------------------------------------------------------------------------------------------------------------
# fstep4 asks for the release folder

fstep4() {
  local v def
  stephead 4 "Release folder"
  hl "Where SIGMON writes the signed copies, replacing the last ones each time. These are the files you publish. It must"
  hl "differ from the source folder, so your working copies stay unsigned."
  def="$p_releasedir"; [ -n "$def" ] || def="$p_sourcedir/release"
  v="$(askfolder "Release folder" "$def" 0)" || return 1
  [ "$v" = "$p_sourcedir" ] && { say fail "The release folder must differ from the source folder, so working copies stay unsigned."; return 1; }
  p_releasedir="$v"
  saveproject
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
  local sel i b f
  stephead 5 "Key block"
  hl "The key block is the part of your script that holds your public key as text: the lines between one ending in <<'NAME'"
  hl "and one holding only NAME. Copies of your script check updates with it, and other tools read it to confirm a copy is"
  hl "yours. SIGMON finds it by what it holds, whatever its name, and keeps the key in it current."
  if [ "$fs_tag5" = "skip" ]; then echo ""; say info "$p_name has no shell script, so it needs no key block."; return 0; fi
  if [ -z "$kb_name" ] && [ "$kb_count" -gt 1 ]; then
    echo ""
    hl "Your files hold $kb_count key blocks. Pick the one that holds this project's release key:"
    i=0
    for b in $kb_all; do
      i=$((i + 1))
      f="$(echo $p_files | tr ' ' '\n' | sed -n "${b%%:*}p")"
      kbset "${b#*:}"
      printf "    ${CGreen}(%d)${CClear} %s in %s, line %s (%s key(s))\n" "$i" "$kb_name" "$f" "$kb_start" "$kb_n"
    done
    blank
    printf "  Key block (1-%d): " "$i"
    read -r sel || return 2
    case "$sel" in ''|*[!0-9]*) say fail "Pick one by its number."; return 1 ;; esac
    b="$(echo $kb_all | tr ' ' '\n' | sed -n "${sel}p")"
    [ -n "$b" ] || { say fail "There is no key block number $sel."; return 1; }
    kbset "${b#*:}"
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
    if [ "$lk_foreign" -gt 0 ]; then
      say warn "This takes out $lk_foreign key(s) that aren't yours here. Copies of your script that hold only such a key will refuse"
      say info "releases signed with yours, so their users would have to reinstall it by hand once. If your users run a release"
      say info "carrying that key and you still have its private key, sign with that key instead: put it in your key folder"
      say info "(Tools, then Settings) before going on."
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
  if [ "$kb_loose" != "0" ]; then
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
  hl "$kb_hashfile has no key block yet. SIGMON can add one: a small function, releasepubkeys, holding your public key in a"
  hl "block named $name. It goes at line $L, before the first function, so it is defined before any of your code runs:"
  echo ""
  showspot "$f" "$L" "$(grep -c '' "$work/kbcode.sh")"
  blank
  printf "  (y) Add it   (n) Not now: sign without a key block (nothing can check the signature)   (e) Stop: "
  read -r a || return 2
  case "$a" in
    [Yy]) echo ""
          insertcode "$f" "$L" "$work/kbcode.sh" || return 1
          p_keyblock="$name"; saveproject ;;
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
          callexample ;;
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
  hl "SIGMON can replace it (lines $kb_chk-$e of $kb_chkfile) with its own version, which checks ECDSA and RSA-PSS alike and"
  hl "is called the same way."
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
  echo ""
  hl "Your script calls it on a downloaded update before installing it, for example:"
  echo ""
  hl "       releasesigverify \"\$newcopy\" sh"
  hl "       case \$? in"
  printf "           %-58s # %s\n" '0) mv -f "$newcopy" "$script" ;;' "genuine: install it"
  printf "           %-58s # %s\n" '1) rm -f "$newcopy"; echo "Update refused: $relsigerr" ;;' "altered: don't install it"
  printf "           %-58s # %s\n" '*) echo "Update could not be checked: $relsigerr" ;;' "unsigned, or no openssl: your choice"
  hl "       esac"
  echo ""
  hl "For a web page, use asp in place of sh. It returns 0 genuine, 1 altered, 2 no openssl, 3 unsigned, 4 no key, and"
  hl "\$relsigerr says why for anything but 0."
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
      [ "$rc" -eq 2 ] && return 0
      if [ "$rc" -ne 0 ]; then flowagain "$fs_stop" || return 0; last=""; continue; fi
      pausekey
      continue
    fi
    echo ""
    if [ "$fs_tag7" = "warn" ]; then printf "  ${CYellow}Every step is done, but read the warning on step 7 before signing.${CClear}\n"
    else printf "  ${CGreen}Every step is done: ready to sign.${CClear}\n"; fi
    blank
    printf "  Enter = sign now, 1-6 = change a step, e = back to the menu: "
    read -r sel || return 0
    case "$sel" in
      "") echo ""; flowstep 7; pausekey; return 0 ;;
      [1-6]) last=""; flowstep "$sel" revisit; rc=$?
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
# vmethodswitch $1=new method (when starting) moves the loaded project to another signing method in two releases, step by step

vmethodswitch() {
  local m from sel s1 s2 s3 s4 nx rel fms tms
  m="${p_nextmethod:-$1}"
  from="$p_method"
  [ -n "$m" ] || return 1
  mnames "$from"; fms="$ms"
  mnames "$m"; tms="$ms"
  while true; do
    flowstate
    mkeypaths "$m"
    s1=todo; s2=wait; s3=wait; s4=wait
    mhaskey "$m" && s1=done
    [ "$s1" = done ] && s2=todo
    if [ -n "$p_nextmethod" ] && [ -n "$kb_file" ] && haskey "$p_sourcedir/$kb_file" "$mp"; then s2=done; fi
    if [ "$kb_chk" = "0" ]; then s3=na
    elif checksupports "$p_sourcedir/$kb_chkfile" "$m"; then s3=done
    else s3=todo; fi
    rel="$p_releasedir/$kb_file"
    if [ "$s2" = done ]; then
      s4=todo
      [ -n "$kb_file" ] && [ -f "$rel" ] && haskey "$rel" "$mp" && s4=done
    fi
    cls
    heading "Switch $p_name from $fms to $tms"
    hl "Copies of your script accept only signatures made with a key they already hold. So the $tms key first"
    hl "travels to your users inside a release still signed with $fms, and only then can releases be signed the new"
    hl "way. That takes two releases:"
    echo ""
    msrow 1 "$s1" "Make your $tms key" "$( [ "$s1" = done ] && printf 'key %.16s...' "$(pubfingerprint "$mp")")"
    msrow 2 "$s2" "Write it into ${kb_name:-the key block}, beside your $fms key" ""
    msrow 3 "$s3" "Make the update check able to verify $tms" "$( [ "$s3" = na ] && echo "the script has no releasesigverify")"
    msrow 4 "$s4" "Sign and publish a release, still with $fms" "$( [ "$s4" = done ] && echo "the release folder's $kb_file holds both keys")"
    msrow 5 wait "Switch $p_name to $tms" ""
    msrow 6 wait "Sign and publish the next release, now with $tms" "this is your next release after the switch"
    echo ""
    if [ -z "$p_nextmethod" ]; then nx="start the switch: steps 1 and 2 (s)"
    elif [ "$s2" != done ]; then nx="write the $tms key into the key block (2)"
    elif [ "$s3" = todo ]; then nx="replace the update check (3), in this same release"
    elif [ "$s4" != done ]; then nx="sign and publish a release with $fms (4)"
    else nx="switch once your users have had time to update (5)"; fi
    printf "  ${CYellow}Next:${CClear} %s.\n" "$nx"
    echo ""
    if [ -z "$p_nextmethod" ]; then
      printf "  ${CGreen}(s)${CClear} Start the switch   ${CGreen}(e)${CClear} Back, keep %s\n" "$fms"
    else
      printf "  ${CGreen}(2)${CClear} Write the key in   ${CGreen}(3)${CClear} Replace the update check   ${CGreen}(4)${CClear} Sign a release now\n"
      printf "  ${CGreen}(5)${CClear} Switch now         ${CGreen}(c)${CClear} Cancel the switch          ${CGreen}(e)${CClear} Back\n"
    fi
    blank
    printf "  Select: "
    read -r sel || return 2
    echo ""
    case "$sel" in
      [Ss]) [ -z "$p_nextmethod" ] || continue
            if ! mhaskey "$m"; then
              hl "You have no $tms key yet, so SIGMON makes one now."
              genkeypair "$m" "$mk" "$mp" || { pausekey; continue; }
              say ok "$tms key made. Fingerprint: $(pubfingerprint "$mp")"
            fi
            p_nextmethod="$m"; saveproject
            putkeysproject
            pausekey ;;
      2) [ -n "$p_nextmethod" ] && putkeysproject; pausekey ;;
      3) [ -n "$p_nextmethod" ] || continue
         if [ "$s3" = todo ]; then replacecheck; else say info "Nothing to do for step 3."; fi
         pausekey ;;
      4) [ -n "$p_nextmethod" ] || continue
         [ "$s2" = done ] || { say fail "Do step 2 first: the release must carry the $tms key."; pausekey; continue; }
         fstep7; pausekey ;;
      5) [ -n "$p_nextmethod" ] || continue
         if [ "$s4" != done ]; then
           say warn "The last signed copy of ${kb_file:-the script} doesn't hold the $tms key yet: users on it would refuse releases"
           say info "signed the new way. Do step 4 first, unless nobody uses an earlier release."
         fi
         [ "$s3" = todo ] && say warn "The update check in $kb_chkfile can't verify $tms signatures yet (step 3)."
         askyn "  Switch $p_name to $tms now?" || continue
         p_method="$m"; p_nextmethod=""; saveproject
         say ok "$p_name now signs with $(mlabel "$p_method")."
         putkeysproject
         hl "Next: sign and publish the next release (step 6). It carries only the $tms key from now on."
         pausekey
         return 0 ;;
      [Cc]) [ -n "$p_nextmethod" ] || continue
            askyn "  Cancel the switch to $tms?" || continue
            p_nextmethod=""; saveproject
            say ok "Switch cancelled; $p_name keeps $(mlabel "$p_method")."
            putkeysproject
            pausekey
            return 0 ;;
      [Ee]) return 0 ;;
      *) say fail "Choose one of the letters or numbers shown." ;;
    esac
  done
}

# ===== Signing =====

# ----------------------------------------------------------------------------------------------------------------------------
# presignfile $1=file $2=label $3=last signed copy $4=key block (blank = find one) $5=method: psbad=1 on a failure, pswarn=1 on a warning

presignfile() {
  local f="$1" n="$2" rel="$3" kb="$4" m="$5" t chk v rv
  mkeypaths "$m"
  if [ ! -f "$f" ]; then say fail "$n: not found"; psbad=1; return; fi
  ftype "$f"; t="$ft"
  if [ "$t" = "none" ]; then say fail "$n: SIGMON signs shell-style (#) files and web pages (.asp/.htm/.html) only"; psbad=1; return; fi
  if ! tr -d '\000' < "$f" | cmp -s - "$f"; then say fail "$n: holds binary data; SIGMON signs text files only"; psbad=1; return; fi
  if [ "$(tr -dc '\r' < "$f" | wc -c)" -ne 0 ]; then say fail "$n: has CRLF line endings; convert to LF first"; psbad=1; else say ok "$n: LF line endings"; fi
  chk="$(syntaxcmd "$f")"
  if [ -n "$chk" ]; then
    if $chk "$f" >/dev/null 2>&1; then say ok "$n: $chk"; else say fail "$n: $chk reports a syntax error"; psbad=1; fi
  fi
  if [ "$t" = "hash" ]; then
    findkeyblocks "$f" "$(cat "$mp" 2>/dev/null)" > "$work/pfk"
    v="$(awk -F'|' -v kb="$kb" '$1 == "B" { c++; if (!f) f = $0; if ($2 == kb) n = $0 } END { if (n != "") print n; else if (c == 1) print f }' "$work/pfk")"
    if [ -n "$v" ]; then
      kb="$(echo "$v" | cut -d'|' -f2)"
      if [ "$(echo "$v" | cut -d'|' -f6)" = "1" ]; then say ok "$n: its $kb block holds your current $(mshort "$m") key"
      else say fail "$n: its $kb block does not hold your current $(mshort "$m") key (step 5 of the project's release, or -putkey, writes it)"; psbad=1; fi
    fi
  fi
  if [ "$t" = "hash" ] && grep -q '^releasesigverify()' "$f" && ! checksupports "$f" "$m"; then
    say warn "$n: its update check (releasesigverify) can't verify $(mshort "$m") signatures"
    pswarn=1
  fi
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
# signone $1=source $2=output $3=label $4=method signs, verifies, tamper-tests and writes one file: 0 PASS, 1 FAIL

signone() {
  local src="$1" out="$2" n="$3" m="$4" t d tmp now v sl chk rc pass
  mkeypaths "$m"
  eval "pass=\${signpass_$m:-}"
  ftype "$src"; t="$ft"
  mkwork
  d="$work/s.$$"
  rm -rf "$d"; mkdir -p "$d"
  tmp="$d/signed"
  stripsig "$src" "$d/body"
  [ -s "$d/body" ] && [ -n "$(tail -c 1 "$d/body")" ] && echo "" >> "$d/body"
  now="$(date -u +'%Y-%m-%d %H:%M:%S')"
  v="$(fileversion "$src")"
  sl="$now UTC${v:+ (v$v)}"
  if [ "$t" = "html" ]; then echo "<!-- Signed: $sl -->" >> "$d/body"; else echo "#Signed: $sl" >> "$d/body"; fi
  if ! printf '%s\n' "$pass" | ossl dgst -sha256 -sign "$mk" -passin stdin $(msignargs "$m") -out "$d/sig" "$d/body" >/dev/null 2>&1; then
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
  verifyfile "$tmp" "$t" "$mp"
  rc=$?
  if [ "$rc" -eq 0 ]; then say ok "$n: verifies with the public key (key $(echo "$vfp" | cut -c1-16)...)"
  else say fail "$n: does not verify (code $rc)"; rm -rf "$d"; return 1; fi
  chk="$(syntaxcmd "$src")"
  if [ -n "$chk" ]; then
    if $chk "$tmp" >/dev/null 2>&1; then say ok "$n: signed copy passes $chk"; else say fail "$n: signed copy fails $chk"; rm -rf "$d"; return 1; fi
  fi
  if [ "$t" = "hash" ]; then
    if [ "$(tail -n 1 "$tmp")" = "$sigend" ]; then say ok "$n: the signature block is the last thing in the file, as checkers require"
    else say fail "$n: something follows the signature block"; rm -rf "$d"; return 1; fi
  fi
  tampercopy "$tmp" "$d/tampered"
  verifyfile "$d/tampered" "$t" "$mp"
  if [ "$?" -eq 1 ]; then say ok "$n: a copy with one character changed reads BAD, as it should"
  else say fail "$n: a tampered copy did not read BAD"; rm -rf "$d"; return 1; fi
  mkdir -p "$(dirname "$out")"
  if ! cp "$tmp" "$out.tmp" || ! mv -f "$out.tmp" "$out"; then
    say fail "$n: could not write $out"; rm -f "$out.tmp"; rm -rf "$d"; return 1
  fi
  if ! cmp -s "$tmp" "$out"; then say fail "$n: the written copy differs from the verified one"; rm -rf "$d"; return 1; fi
  say ok "$n: written to $out"
  rm -rf "$d"
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# signready $1=method checks that method's key exists and its folder is safe before any signing

signready() {
  needcfg || return 1
  mkeypaths "$1"
  if ! mhaskey "$1"; then say fail "No $(mshort "$1") key yet ($mk). Step 1 of a project's release makes it, or Tools, Make a key."; return 1; fi
  keydirsafe "$keydir"
}

# ----------------------------------------------------------------------------------------------------------------------------
# finishsign $1=failures $2=folder prints the summary line

finishsign() {
  if [ "$1" -eq 0 ]; then
    printf "  ${InvGreen} ALL PASSED ${CClear}  Signed copies are in %s. Publish those files.\n\n" "$2"
    return 0
  fi
  printf "  ${InvRed} %s FAILED ${CClear}  Do not publish; the folder keeps the last good copy of each failed file.\n\n" "$1"
  return 1
}

# ----------------------------------------------------------------------------------------------------------------------------
# signproject $@=files of the loaded project: the steps' state, pre-checks, the check command, passphrase, sign each, summary

signproject() {
  local f fails=0 out rc v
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
  signready "$p_method" || return 1
  heading "Checking the files, signing with $(mlabel "$p_method")"
  psbad=0; pswarn=0
  for f in "$@"; do
    presignfile "$p_sourcedir/$f" "$f" "$p_releasedir/$f" "$kb_name" "$p_method"
  done
  if [ -n "$p_checkcmd" ]; then
    out="$(cd "$p_sourcedir" && sh -c "$p_checkcmd" 2>&1)"
    rc=$?
    if [ "$rc" -eq 0 ]; then say ok "check command: ${out:-passed}"
    else say fail "check command failed (exit $rc): ${out:-no output}"; psbad=1; fi
  fi
  if [ "$psbad" -eq 1 ]; then echo ""; say fail "Fix the items above, then sign again. Nothing was written."; return 1; fi
  if [ "$pswarn" -eq 1 ] && ! askyn "  Sign anyway?"; then return 1; fi
  echo ""
  unlockkey "$p_method" || { say fail "Key not unlocked. Nothing was written."; return 1; }
  echo ""
  for f in "$@"; do
    signone "$p_sourcedir/$f" "$p_releasedir/$f" "$f" "$p_method" || fails=$((fails + 1))
    echo ""
  done
  finishsign "$fails" "$p_releasedir"
}

# ----------------------------------------------------------------------------------------------------------------------------
# signsingle $1=file $2=output folder $3=method signs one file outside any project

signsingle() {
  local f d out rc m="$3"
  f="$(normpath "$1")"
  [ -f "$f" ] || { say fail "$f not found."; return 1; }
  f="$(cd "$(dirname "$f")" && pwd)/$(basename "$f")"
  d="$2"; [ -n "$d" ] || d="$(dirname "$f")/release"
  d="$(normpath "$d")"
  mkdir -p "$d" 2>/dev/null || { say fail "Can't create $d."; return 1; }
  d="$(cd "$d" && pwd)"
  [ "$d" = "$(dirname "$f")" ] && { say fail "Pick an output folder other than the file's own, so the working copy stays unsigned."; return 1; }
  [ -n "$m" ] || m="$(methodswithkeys | cut -d' ' -f1)"
  [ -n "$m" ] || m="ecdsa"
  mvalid "$m" || { say fail "Unknown signing method $m (use: $methodlist)."; return 1; }
  signready "$m" || return 1
  out="$d/$(basename "$f")"
  heading "Checking $f, signing with $(mlabel "$m")"
  psbad=0; pswarn=0
  presignfile "$f" "$(basename "$f")" "$out" "" "$m"
  if [ "$psbad" -eq 1 ]; then echo ""; say fail "Fix the items above, then sign again. Nothing was written."; return 1; fi
  if [ "$pswarn" -eq 1 ] && ! askyn "  Sign anyway?"; then return 1; fi
  echo ""
  unlockkey "$m" || { say fail "Key not unlocked. Nothing was written."; return 1; }
  echo ""
  signone "$f" "$out" "$(basename "$f")" "$m"
  rc=$?
  echo ""
  finishsign "$rc" "$d"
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
  [ -f "$f" ] || { say fail "$f not found."; return 1; }
  keys="$(methodswithkeys)"
  case "$keys" in
    "") say fail "No key yet. Your first project makes one (n on the main menu), or Tools, Make a key."; return 1 ;;
    *" "*) m="$(askmethod "$(echo "$keys" | cut -d' ' -f1)")" || return 1 ;;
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
  local f t rc worst=0 keys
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
  keys="$work/vkeys.pem"
  everykey "$keys"
  for f in "$@"; do
    f="$(normpath "$f")"
    if [ ! -f "$f" ]; then say fail "$f not found."; worst=1; continue; fi
    ftype "$f"; t="$ft"
    if [ "$t" = "none" ]; then say fail "$f: not a format SIGMON signs"; worst=1; continue; fi
    verifyfile "$f" "$t" "$keys"
    rc=$?
    case "$rc" in
      0) say ok "$f: signature good ($(mshort "$vmethod") key $vfp)"; say info "Signed: $(signedline "$f")" ;;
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
# releasesigverify <file> sh|asp checks a downloaded copy: 0 genuine, 1 altered (refuse it), 2 no openssl, 3 unsigned, 4 no key

relsigopensslpaths="/usr/sbin/openssl /usr/bin/openssl /opt/bin/openssl"  # where to look for openssl (any version checks ECDSA and RSA-PSS)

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
# releasesigverify $1=file $2=sh|asp [$3=key file] returns 0 valid, 1 not valid, 2 no openssl, 3 no signature, 4 no key; RSA keys are checked as RSA-PSS (salt length 32)

releasesigverify()
{
  local f="$1" t="$2" keys="$3" o n start d="/tmp/relsig.$$" i rc=1 po
  relsigfp=""; relsigsigned=""; relsigerr=""
  rm -rf "$d"
  mkdir -p "$d" || { relsigerr="could not create $d"; return 1; }
  if [ -z "$keys" ]; then keys="$d/keys"; @KEYFN@ > "$keys"; fi
  grep -q '^-----BEGIN PUBLIC KEY-----$' "$keys" 2>/dev/null || { relsigerr="this copy holds no release key"; rm -rf "$d"; return 4; }
  n="$(grep -n '^#-----BEGIN SIGNATURE-----$' "$f" 2>/dev/null | head -n 1 | cut -d: -f1)"
  [ -n "$n" ] || { relsigerr="it has no release signature"; rm -rf "$d"; return 3; }
  o="$(relsigopenssl)" || { relsigerr="no openssl here can check it"; rm -rf "$d"; return 2; }
  start="$n"
  case "$t" in asp|htm|html) start=$((n - 1)) ;; esac
  relsigerr="its signature block is damaged or followed by other content"
  if [ "$start" -ge 1 ]; then
    head -n "$((start - 1))" "$f" > "$d/body"
    tail -n "+$start" "$f" > "$d/block"
    case "$t" in
      asp|htm|html) [ "$(head -n 1 "$d/block")" = "<!--" ] && [ "$(tail -n 1 "$d/block")" = "-->" ] && sed '1d;$d' "$d/block" > "$d/inner" ;;
      *) cp "$d/block" "$d/inner" ;;
    esac
    if [ -s "$d/inner" ] && ! grep -qv '^#' "$d/inner" && [ "$(tail -n 1 "$d/inner")" = "#-----END SIGNATURE-----" ] && cat "$d/body" "$d/block" | cmp -s - "$f"; then
      sed '1d;$d;s/^#//' "$d/inner" | "$o" base64 -d > "$d/sig" 2>/dev/null
      awk -v d="$d" '/^-----BEGIN PUBLIC KEY-----$/ { c++ } c { print > (d "/k" c) }' "$keys"
      relsigerr="its signature does not match: it was changed after signing, or was not signed with the release key"
      for i in 1 2 3 4 5 6; do
        [ -s "$d/k$i" ] || break
        po=""
        "$o" pkey -pubin -in "$d/k$i" -text -noout 2>/dev/null | grep -q '^Modulus' && po="-sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32"
        if [ -s "$d/sig" ] && "$o" dgst -sha256 -verify "$d/k$i" $po -signature "$d/sig" "$d/body" >/dev/null 2>&1; then
          rc=0
          relsigerr=""
          relsigfp="$("$o" pkey -pubin -in "$d/k$i" -outform DER 2>/dev/null | "$o" dgst -sha256 2>/dev/null | tr -d '\r' | sed 's/.*= *//')"
          relsigsigned="$(tail -n 1 "$d/body" | tr -d '\r' | sed -n 's/^#Signed: \(.*\)$/\1/p; s/^<!-- Signed: \(.*\) -->$/\1/p')"
          break
        fi
      done
    fi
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
  hl "  - back it up somewhere offline, such as a USB stick (Tools, Back up keys)."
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
  hl "A project's first release makes the key it needs (step 1). Use this to make a key for the other method in advance."
  hl "One key pair per signing method serves all of your projects."
  m="$(askmethod "$(for x in $methodlist; do mhaskey "$x" || { echo "$x"; break; }; done)")" || return 1
  mkeypaths "$m"
  if [ -f "$mk" ]; then
    say fail "You already have a $(mshort "$m") key ($mk). It is never overwritten here; use Change a key (k) to replace it."
    return 1
  fi
  echo ""
  genkeypair "$m" "$mk" "$mp" || return 1
  echo ""
  say ok "Private key: $mk (encrypted)"
  say ok "Public key:  $mp"
  printf "        Fingerprint: ${CGreen}%s${CClear}\n" "$(pubfingerprint "$mp")"
  echo ""
  hl "Next: back the key up (Tools, Back up keys) and write the fingerprint down."
  echo ""
  [ -n "$(projectnames)" ] && askyn "  Write the public key into the key block of every project signing with $(mshort "$m") now?" && putkeysall "$m"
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
# vbackup copies every key file (encrypted private keys, public keys, waiting next pairs) to a backup folder

vbackup() {
  local d m f n=0
  needcfg || return 1
  [ -n "$(methodswithkeys)" ] || { say fail "No key yet."; return 1; }
  heading "Back up keys"
  hl "Copies your key files to another folder, such as a USB stick. The private keys stay encrypted with your passphrase."
  hl "Losing them means you can't sign with them again; a new key makes users' update checks start over."
  d="$(askfolder "Backup folder" "" 0)" || return 1
  for m in $methodlist; do
    mkeypaths "$m"
    for f in "$mk" "$mp" "$mnk" "$mnp"; do
      [ -f "$f" ] || continue
      cp "$f" "$d/" && cmp -s "$f" "$d/$(basename "$f")" || { say fail "Copying $f failed."; return 1; }
      n=$((n + 1))
    done
  done
  say ok "$n key file(s) copied to $d."
  for m in $methodlist; do mhaskey "$m" && say info "Write down the $(mshort "$m") fingerprint too: $(pubfingerprint "$mp")"; done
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
  for n in $(projectnames); do
    loadproject "$n" >/dev/null || continue
    [ "$p_method" = "$m" ] || [ "$p_nextmethod" = "$m" ] || continue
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
  local m="$1" mark="$2" s stamp old
  mnames "$m"
  heading "Replace a lost $ms key"
  hl "Without the private key or its passphrase nothing can be signed with it any more, so the change can't go through a"
  hl "release signed with it. Copies of your scripts that hold only the lost key will refuse every release signed with a new"
  hl "one: their users have to reinstall your script by hand, once. Tell them, and publish the new key's fingerprint so they"
  hl "can check what they install."
  hl "If you still have the key but think it was stolen, don't use this: change it in the two releases, without waiting."
  blank
  askyn "  Replace the lost $ms key with a new one now?" || return 0
  mkeyinfo "$m"; old="$mfps"; s="$(msuffix "$m")"; stamp="$(date +%Y%m%d-%H%M%S)"
  mkdir -p "$keydir/retired" || { say fail "Can't create $keydir/retired."; return 1; }
  [ -f "$mk" ] && mv "$mk" "$keydir/retired/$keyname$s-lost-$stamp.key"
  [ -f "$mp" ] && mv "$mp" "$keydir/retired/$keyname$s-lost-$stamp.pub"
  echo ""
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
  local m keys sel stage mark kind when old s stamp nx d1 r2 r3 r4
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
        old="$mfps"; s="$(msuffix "$m")"; stamp="$(date +%Y%m%d-%H%M%S)"
        mkdir -p "$keydir/retired" || { say fail "Can't create $keydir/retired."; pausekey; continue; }
        if mv "$mk" "$keydir/retired/$keyname$s-$stamp.key" && mv "$mp" "$keydir/retired/$keyname$s-$stamp.pub" &&
           mv "$mnk" "$mk" && mv "$mnp" "$mp"; then
          keycachereset
          eval "signpass_$m="
          printf 'switched|%s|%s\n' "$(date +'%Y-%m-%d %H:%M')" "$old" > "$mark"
          mkeyinfo "$m"
          say ok "Switched. Your $ms signing key's fingerprint is now $mfp"
          say info "The old key is in $keydir/retired. Back up the new key (Tools, Back up keys)."
          putkeysall "$m"
        else
          say fail "The switch failed partway; check $keydir by hand."
        fi
        pausekey ;;
      ship:[Cc])
        askyn "  Cancel the change? The new key moves to the retired folder and comes out of your key blocks." || continue
        s="$(msuffix "$m")"; stamp="$(date +%Y%m%d-%H%M%S)"
        mkdir -p "$keydir/retired" && mv "$mnk" "$keydir/retired/$keyname$s-cancelled-$stamp.key" && mv "$mnp" "$keydir/retired/$keyname$s-cancelled-$stamp.pub" ||
          { say fail "Couldn't move the new key; check $keydir by hand."; pausekey; continue; }
        keycachereset
        say ok "Change cancelled; you keep signing with your current key."
        putkeysall "$m"
        pausekey ;;
      *:[Ee]) return 0 ;;
      *) say fail "Choose one of the numbers or letters shown." ;;
    esac
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# vsettings shows and changes the key folder, key name and openssl command

vsettings() {
  local sel v m have
  while true; do
    have=""
    for m in $methodlist; do mhaskey "$m" && have="${have:+$have, }$(basename "$mk")"; done
    cls
    heading "Settings"
    hl "Stored in $cfgfile."
    echo ""
    printf "    ${CGreen}(1)${CClear} Key folder      : %s\n" "${keydir:-not set}"
    printf "    ${CGreen}(2)${CClear} Key name        : %s (%s)\n" "$keyname" "${have:-no keys yet}"
    printf "    ${CGreen}(3)${CClear} openssl command : %s (%s)\n" "$opensslbin" "$("$opensslbin" version 2>/dev/null | tr -d '\r' | cut -d' ' -f1-2)"
    echo ""
    printf "  Select (1-3, e=Back): "
    read -r sel || return 0
    case "$sel" in [Ee]) ;; *) echo "" ;; esac
    case "$sel" in
      1) hl "The folder holding your key files. Moving it here doesn't move the files; copy them yourself first."
         choosekeydir
         pausekey ;;
      2) hl "The start of your key files' names: <name>.key for ECDSA, <name>-rsa.key for RSA-PSS."
         blank
         printf "  Key name: "; read -r v
         if checkname "$v"; then keyname="$v"; savecfg; else say fail "Use letters, digits, dot, dash and underscore only."; fi ;;
      3) hl "The openssl program SIGMON runs. Signing ECDSA needs OpenSSL 3.2 or later."
         blank
         printf "  openssl command: "; read -r v
         if [ -n "$v" ] && safetext "$v" && "$v" version >/dev/null 2>&1; then opensslbin="$v"; savecfg; else say fail "That command doesn't run openssl."; fi ;;
      [Ee]) return 0 ;;
      *) say fail "Choose 1, 2 or 3, or e to go back." ;;
    esac
  done
}

# ===== Menus =====

# ----------------------------------------------------------------------------------------------------------------------------
# vdelproject picks a project and deletes SIGMON's settings for it (its files, release folder and keys are kept)

vdelproject() {
  heading "Delete a project"
  hl "Removes SIGMON's settings for a project. Its files, its release folder and your keys are kept."
  pickproject "Delete which project" || return 0
  askyn "  Delete project $p_name?" && rm -f "$projdir/$p_name.cfg" && say ok "Project $p_name deleted."
  return 0
}

# ----------------------------------------------------------------------------------------------------------------------------
# vtools is the second menu: verifying, single files, keys, settings, deleting a project

vtools() {
  local sel
  while true; do
    cls
    heading "Tools"
    echo ""
    printf "    ${CGreen}(1)${CClear} Verify signed files            check signed copies the way your users' copies will\n"
    printf "    ${CGreen}(2)${CClear} Sign a single file             for a file that isn't part of a project\n"
    printf "    ${CGreen}(3)${CClear} Public keys and fingerprints   to publish, so users can check your signatures\n"
    printf "    ${CGreen}(4)${CClear} Back up keys                   copy your key files to a USB stick or another folder\n"
    printf "    ${CGreen}(5)${CClear} Make a key                     for a signing method you have no key for yet\n"
    printf "    ${CGreen}(6)${CClear} Delete a project               SIGMON's settings for it only; its files are kept\n"
    printf "    ${CGreen}(s)${CClear} Settings                       key folder, key name, openssl\n"
    blank
    printf "  Select (1-6, s=Settings, e=Back): "
    read -r sel || return 0
    case "$sel" in
      1) cls; vverify; pausekey ;;
      2) cls; vsignfile; pausekey ;;
      3) cls; vfingerprint; pausekey ;;
      4) cls; vbackup; pausekey ;;
      5) cls; vgenerate; pausekey ;;
      6) cls; vdelproject; pausekey ;;
      [Ss]) vsettings ;;
      [Ee]) return 0 ;;
      *) say fail "Choose 1-6, s for Settings, or e to go back." ;;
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
  [ -n "$kc" ] && printf "  ${CYellow}Key change under way (%s):${CClear} (k) shows where it is and what comes next.\n" "${kc#, }"
  if [ -z "$(projectnames)" ]; then
    printf "  ${CYellow}Next:${CClear} start your first project with (n). It walks you through the key, the files and the code, then signs.\n"
    return 0
  fi
  for n in $(projectnames); do
    i=$((i + 1))
    loadproject "$n" >/dev/null || continue
    projectcounts
    [ -n "$cl_stop" ] && hint="${hint:+$hint, }$p_name ($i): step $cl_stop"
  done
  if [ -n "$hint" ]; then printf "  ${CYellow}Next:${CClear} open %s.\n" "$hint"
  else printf "  ${CGreen}Ready:${CClear} open a project to sign a release.\n"; fi
}

# ----------------------------------------------------------------------------------------------------------------------------
# newproject clears the loaded project, so the release flow starts a new one

newproject() {
  p_name=""; p_sourcedir=""; p_files=""; p_releasedir=""; p_method=""; p_nextmethod=""; p_keyblock=""; p_checkcmd=""; p_checkcode=""
}

# ----------------------------------------------------------------------------------------------------------------------------
# vmenu is the main menu: the projects, what to do next, and the way into each project's release flow

vmenu() {
  local sel keystate m names cnt n
  while true; do
    keystate=""
    stcreset
    for m in $methodlist; do
      mkeyinfo "$m"
      if mhaskey "$m"; then keystate="$keystate$(mshort "$m") ${CGreen}$(printf '%.16s' "$mfp")...${CClear}"
      else keystate="$keystate$(mshort "$m") ${CDkGray}none${CClear}"; fi
      [ -f "$mnk" ] && keystate="$keystate ${CYellow}(new key waiting)${CClear}"
      keystate="$keystate   "
    done
    names="$(projectnames)"
    cnt=0; [ -n "$names" ] && cnt="$(printf '%s\n' "$names" | grep -c .)"
    cls
    echo ""
    printf "${InvGreen} ${CClear} ${CWhite}SIGMON v%s - Release Signing${CClear}   Key folder: %s\n" "$toolversion" "$keydir"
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
    printf "  ${CGreen}%-7s${CClear} Change a key, step by step\n" "(k)"
    printf "  ${CGreen}%-7s${CClear} Tools: verify, sign a single file, keys, settings, delete a project\n" "(t)"
    printf "  ${CGreen}%-7s${CClear} Exit\n" "(e)"
    blank
    printf "  Select: "
    read -r sel || exit 0
    case "$sel" in
      [Nn]) newproject; vflow ;;
      [Kk]) cls; vkeychange || pausekey ;;
      [Tt]) vtools ;;
      [Ee]) exit 0 ;;
      ''|*[!0-9]*) say fail "Choose a project's number, or n, k, t or e." ;;
      *) n="$(printf '%s\n' "$names" | sed -n "${sel}p")"
         if [ -n "$n" ]; then loadproject "$n" && vflow; else say fail "There is no project number $sel."; fi ;;
    esac
  done
}

# ----------------------------------------------------------------------------------------------------------------------------
# cliproject $1=name loads a project for a command-line switch, or explains why not

cliproject() {
  needcfg || return 1
  [ -n "$1" ] || { say fail "Name a project (sh signing/sigmon.sh -projects lists them)."; return 1; }
  loadproject "$1"
}

loadcfg
mkwork
methodhints="$(mhintsall)"
"$opensslbin" version >/dev/null 2>&1 || { echo "openssl not found ($opensslbin)."; exit 2; }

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
    heading "$p_name"
    flowshow status
    echo ""
    if [ "$fs_block" -gt 0 ]; then printf "  ${CRed}Not ready to sign: %s step(s) to do first.${CClear}\n" "$fs_block"; exit 1; fi
    if [ "$fs_warn" -gt 0 ] || [ -n "$fs_stop" ]; then printf "  ${CYellow}Ready to sign; read the steps marked above first.${CClear}\n"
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
