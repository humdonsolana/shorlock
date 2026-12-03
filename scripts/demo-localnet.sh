#!/usr/bin/env bash
# One command: build Shorlock, run it on a local validator, lock tokens in a vault, and
# watch the program refuse every way of taking them out without the vault key.
#
# Needs the Solana CLI (solana, solana-test-validator, cargo-build-sbf), spl-token and python3.
# Touches nothing outside a temporary directory; your own keypairs and config are never used.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
URL=http://127.0.0.1:8899
WORK=$(mktemp -d)
CONFIG=$WORK/solana.yml
SHORLOCK=$ROOT/target/release/shorlock
VALIDATOR=

cleanup() {
  if [ -n "$VALIDATOR" ]; then
    kill "$VALIDATOR" 2>/dev/null || true
    wait "$VALIDATOR" 2>/dev/null || true
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }
fail() {
  printf '\ndemo FAILED: %s\n' "$*" >&2
  exit 1
}

for tool in solana solana-keygen solana-test-validator spl-token cargo python3; do
  command -v "$tool" >/dev/null || fail "$tool is not installed"
done

# Each actor is the shorlock CLI with its own fee payer and its own vault-key directory.
owner() { "$SHORLOCK" -u "$URL" -k "$WORK/owner.json" --config-dir "$WORK/owner" "$@"; }
relayer() { "$SHORLOCK" -u "$URL" -k "$WORK/relayer.json" --config-dir "$WORK/relayer" "$@"; }
attacker() { "$SHORLOCK" -u "$URL" -k "$WORK/relayer.json" --config-dir "$WORK/attacker" "$@"; }
spl() { spl-token -C "$CONFIG" "$@"; }

# rejected NAME COMMAND...: COMMAND must fail, and the reason it prints must name NAME.
rejected() {
  local name=$1 out
  shift
  if out=$("$@" 2>&1); then
    printf '%s\n' "$out"
    fail "expected the program to refuse with $name, but it went through"
  fi
  if ! grep -qF -- "$name" <<<"$out"; then
    printf '%s\n' "$out"
    fail "expected $name"
  fi
  grep -m1 -E '^error:' <<<"$out" || true
  echo "   refused: $name"
}

# balance ACCOUNT EXPECTED LABEL: the token account must hold exactly EXPECTED tokens.
balance() {
  local got
  got=$(spl balance --address "$1")
  [ "$got" = "$2" ] || fail "$3 holds $got, expected $2"
  echo "   $3: $got"
}

counter() { owner status | awk '$1 == "counter" { print $2 }'; }

# edit IN OUT FIELD=VALUE...: copy an approval with some fields rewritten, as a relayer could.
edit() {
  python3 -I - "$@" <<'PY'
import json, sys
src, dst, *edits = sys.argv[1:]
with open(src) as f:
    approval = json.load(f)
for edit in edits:
    field, value = edit.split("=", 1)
    approval[field] = value
with open(dst, "x") as f:
    json.dump(approval, f, indent=2)
PY
}

field() { python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"; }

step "build the program and the CLI"
"$ROOT/scripts/build-program.sh"
cargo build --release -p shorlock --manifest-path "$ROOT/Cargo.toml"
# This validator gets a program ID of its own: a deployment's ID is never reused on another
# cluster, so approvals cannot cross between them. Every shorlock call below reads it.
solana-keygen new --no-bip39-passphrase --silent --outfile "$WORK/program.json"
PROGRAM_ID=$(solana-keygen pubkey "$WORK/program.json")
export SHORLOCK_PROGRAM_ID=$PROGRAM_ID

step "start a local validator with Shorlock at $PROGRAM_ID (no upgrade authority)"
if solana cluster-version -u "$URL" >/dev/null 2>&1; then
  fail "something already answers on $URL; stop that validator first"
fi
solana-test-validator --reset --quiet --ledger "$WORK/ledger" \
  --bpf-program "$PROGRAM_ID" "$ROOT/target/deploy/shorlock_vault.so" \
  >"$WORK/validator.log" 2>&1 &
VALIDATOR=$!
for _ in $(seq 1 120); do
  solana cluster-version -u "$URL" >/dev/null 2>&1 && break
  kill -0 "$VALIDATOR" 2>/dev/null || {
    tail -n 20 "$WORK/validator.log" >&2
    fail "the validator exited"
  }
  sleep 0.5
done
solana cluster-version -u "$URL" >/dev/null 2>&1 || fail "the validator did not start"

# Keypairs are written to disk before any SOL is sent to them.
for actor in owner relayer recipient; do
  solana-keygen new --no-bip39-passphrase --silent --outfile "$WORK/$actor.json"
done
solana config set -C "$CONFIG" --url "$URL" --keypair "$WORK/owner.json" >/dev/null
OWNER=$(solana-keygen pubkey "$WORK/owner.json")
RELAYER=$(solana-keygen pubkey "$WORK/relayer.json")
RECIPIENT=$(solana-keygen pubkey "$WORK/recipient.json")
for wallet in "$OWNER" "$RELAYER"; do
  for _ in $(seq 1 40); do
    solana airdrop -C "$CONFIG" 10 "$wallet" >/dev/null 2>&1 && break
    sleep 0.5
  done
  [ "$(solana balance -C "$CONFIG" "$wallet")" = "10 SOL" ] || fail "airdrop to $wallet failed"
done
echo "   owner $OWNER, relayer $RELAYER, recipient $RECIPIENT"

step "mint 1000 test tokens (6 decimals) to the owner"
MINT=$(spl create-token --decimals 6 --output json |
  python3 -I -c 'import json, sys; print(json.load(sys.stdin)["commandOutput"]["address"])')
spl create-account "$MINT" >/dev/null
spl mint "$MINT" 1000 >/dev/null
echo "   mint $MINT"

step "owner: generate a Falcon-512 key, create the vault, deposit all 1000"
owner keygen >/dev/null
VAULT=$(owner create)
owner deposit "$MINT" 1000 >/dev/null
VAULT_TOKENS=$(owner balance | awk -v mint="$MINT" '$1 == mint { print $3 }')
[ -n "$VAULT_TOKENS" ] || fail "the vault has no account for $MINT"
echo "   vault $VAULT"
balance "$VAULT_TOKENS" 1000 "vault"

step "ATTACK 1: the owner moves vault tokens with a plain token transfer"
rejected "owner does not match" \
  spl transfer --from "$VAULT_TOKENS" "$MINT" 1000 "$OWNER"
balance "$VAULT_TOKENS" 1000 "vault"

step "ATTACK 2: someone signs with their own Falcon key for this vault"
attacker keygen >/dev/null
attacker approve --vault "$VAULT" "$MINT" 1000 "$RELAYER" -o "$WORK/forged.json"
rejected InvalidSignature relayer submit "$WORK/forged.json"

step "owner: approve 100 tokens for the recipient"
owner approve "$MINT" 100 "$RECIPIENT" -o "$WORK/approval.json"
relayer status --approval "$WORK/approval.json" | grep -E '^status +ready' ||
  fail "the approval is not ready"

step "ATTACK 3: the relayer raises the amount to 1000"
edit "$WORK/approval.json" "$WORK/bigger.json" amount=1000000000
rejected InvalidSignature relayer submit "$WORK/bigger.json"

step "ATTACK 4: the relayer redirects the payment to itself"
RELAYER_TOKENS=$(spl address --token "$MINT" --owner "$RELAYER" --verbose |
  awk '/^Associated token address:/ { print $4 }')
[ -n "$RELAYER_TOKENS" ] || fail "could not derive the relayer's token account"
edit "$WORK/approval.json" "$WORK/redirected.json" \
  recipient="$RELAYER" destination="$RELAYER_TOKENS"
rejected InvalidSignature relayer submit "$WORK/redirected.json"

step "relayer: submit the genuine approval"
relayer submit "$WORK/approval.json" >/dev/null
RECIPIENT_TOKENS=$(field "$WORK/approval.json" destination)
balance "$VAULT_TOKENS" 900 "vault"
balance "$RECIPIENT_TOKENS" 100 "recipient"
[ "$(counter)" = 1 ] || fail "the counter is $(counter), expected 1"
echo "   counter: 1"

step "ATTACK 5: the relayer replays the same approval"
rejected InvalidSignature relayer submit "$WORK/approval.json"
relayer status --approval "$WORK/approval.json" | grep -E '^status +spent' ||
  fail "the used approval is not reported spent"

step "a withdrawal the vault cannot cover fails on chain and consumes nothing"
owner approve "$MINT" 5000 "$RECIPIENT" -o "$WORK/too-much.json"
rejected InsufficientFunds relayer submit --skip-preflight "$WORK/too-much.json"
balance "$VAULT_TOKENS" 900 "vault"
balance "$RECIPIENT_TOKENS" 100 "recipient"
[ "$(counter)" = 1 ] || fail "the failed withdrawal moved the counter to $(counter)"
echo "   counter: 1"

step "ATTACK 6: an approval used after it expires"
owner approve "$MINT" 1 "$RECIPIENT" --expires-in 1 -o "$WORK/expiring.json"
EXPIRY=$(field "$WORK/expiring.json" expiry_slot)
for _ in $(seq 1 100); do
  [ "$(solana slot -C "$CONFIG" --commitment confirmed)" -gt "$EXPIRY" ] && break
  sleep 0.2
done
rejected ApprovalExpired relayer submit "$WORK/expiring.json"

step "final balances"
balance "$VAULT_TOKENS" 900 "vault"
balance "$RECIPIENT_TOKENS" 100 "recipient"
[ "$(counter)" = 1 ] || fail "the counter is $(counter), expected 1"
echo "   counter: 1"
echo
echo "demo ok"
