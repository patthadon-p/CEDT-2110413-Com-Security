#!/bin/sh
# Term Project Part C -- encrypt the student details to the instructor's
# GnuPG key: ASCII-armored, encrypt only (no signature).
#
# Usage: ./encrypt.sh [-f]     (-f = overwrite an existing submission.asc)
#
# Every step prints "$ <command>" followed by its output, and also saves it to
# logs/NN-step.txt so the LaTeX write-up can include the real output.
set -eu

cd "$(dirname "$0")"

EXPECTED_FPR=2EDCFD8CCAB4C80C7A6AC9335D799F734EFC0488
KEY_FILE=instructor-pubkey.asc
PLAIN=plaintext.txt
OUT=submission.asc

if [ -e "$OUT" ] && [ "${1:-}" != "-f" ]; then
	echo "error: $OUT already exists (every run gives a different ciphertext)." >&2
	echo "       Re-run with -f to replace it." >&2
	exit 1
fi

# Throwaway keyring: the real ~/.gnupg is never touched, and since it holds no
# secret key (and no gpg.conf with default-sign) gpg cannot sign by accident.
GNUPGHOME=$(mktemp -d)
export GNUPGHOME
chmod 700 "$GNUPGHOME"
trap 'gpgconf --kill all >/dev/null 2>&1 || true; rm -rf "$GNUPGHOME"' EXIT

mkdir -p logs
rm -f logs/*.txt

# run <log-name> <command...>: echo the command, run it, keep its output.
# The random temp-dir path is shown as $GNUPGHOME so the logs stay readable.
run() {
	log=logs/$1.txt
	shift
	cmd=
	for a in "$@"; do
		case $a in *' '*) a="'$a'" ;; esac
		cmd="$cmd $a"
	done
	{
		echo "\$$cmd"
		"$@" 2>&1 || true
	} | sed "s#$GNUPGHOME#\$GNUPGHOME#g" | tee -a "$log"
	echo | tee -a "$log" >/dev/null
}

# --- Step 1: import the public key and check its fingerprint -----------------
run 01-import gpg --import "$KEY_FILE"
run 01-import gpg --fingerprint --with-subkey-fingerprints krerk.p@chula.ac.th

FPR=$(gpg --with-colons --fingerprint "$EXPECTED_FPR" | awk -F: '$1=="fpr"{print $10; exit}')
if [ "$FPR" != "$EXPECTED_FPR" ]; then
	echo "error: fingerprint mismatch: got '$FPR', want '$EXPECTED_FPR'" >&2
	exit 1
fi
echo "Fingerprint OK: $FPR" | tee -a logs/01-import.txt

# --- Step 2: write the plaintext (exactly 3 lines, no separator lines) -------
printf 'COMPUTER SECURITY\nID: 6733172621\nNAME: PATTHADON PHENGPINIJ\n' >"$PLAIN"
run 02-plaintext cat -A "$PLAIN"
run 02-plaintext wc -l "$PLAIN"

# --- Step 3: encrypt -- armored, encrypt only (no --sign) --------------------
rm -f "$OUT"
run 03-encrypt gpg --batch --armor --encrypt --trust-model always \
	--recipient "$EXPECTED_FPR" --output "$OUT" "$PLAIN"
[ -s "$OUT" ] || { echo "error: $OUT was not created" >&2; exit 1; }

# --- Step 4: verify the result -----------------------------------------------
run 04-verify head -n 1 "$OUT"
run 04-verify tail -n 1 "$OUT"
run 04-verify grep -c 'BEGIN PGP MESSAGE' "$OUT"
run 04-verify file "$OUT"
run 04-verify gpg --list-packets "$OUT"

if grep -Eq ':(signature|onepass_sig) packet:' logs/04-verify.txt; then
	echo "error: the message contains a signature packet" >&2
	exit 1
fi
grep -q 'keyid 6BF63DD3BF33B1F3' logs/04-verify.txt ||
	{ echo "error: not encrypted to the instructor's subkey" >&2; exit 1; }
echo "Checks OK: armored, encrypted to 6BF63DD3BF33B1F3, no signature packet." |
	tee -a logs/04-verify.txt

# Squeeze runs of blank lines in the logs (gpg ends some output with one).
for f in logs/*.txt; do
	cat -s "$f" >"$f.tmp" && mv "$f.tmp" "$f"
done

echo
echo "Done. Upload $(pwd)/$OUT to classDeeDee."
