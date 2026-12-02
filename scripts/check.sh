#!/usr/bin/env bash
# sigil-hourglass-time の検査を 1 本で行う（ローカルと CI で同じ）。
#   1. SIGIL_COMMIT（Sigil 処理系の固定先）が 40 桁の 16 進数であること。
#   2. 処理系を固定先のコミットで用意する（SIGIL_BIN があればそれを使う。なければ SIGIL_SRC のチェックアウトを検証してビルドする）。
#   3. 整形（sigil fmt --check）・検査（sigil check）。
#   4. 固定ベクタが、Python の独立した生成器（tools/gen_vectors.py）の出力と一致すること。
#   5. 第 1 段（hourtest/coretest.sigil）と第 2 段（hourtest/nettest.sigil）の試験を、評価器とネイティブ出力（Linux x86-64 で cc がある場合）の両方で実行し、どちらも 0（全部通った）であること。
#      第 2 段の状態表 10,000 件の境界（table_cap）は、評価器が遅いのでネイティブ出力だけで実行する。
#   5. 第 4 段（hourtest/hosttest.sigil・hourtest/ntsfixtest.sigil）も同様に実行する。
#   5d. ホスト時計の確認（tools/host_clock_check.py）。
#   5b. 第 2 段の相互運用試験（tests/interop.py。独立実装の ntplib 0.4.0 と Python のサーバーを相手に、127.0.0.1 の非特権ポートで双方向に確かめる。python3 と ntplib が要る。CHECK_INTEROP=0 で省く）。
#   6. 変異試験: 実装を意図的に壊したとき、試験が落ちること（試験の検出力の確認。tools/mutation_check.py）。
# 使い方: scripts/check.sh   （環境変数: SIGIL_BIN, SIGIL_SRC, CHECK_NATIVE=0 でネイティブを省く, CHECK_MUTATION=0 で変異試験を省く）
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$(pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

# 1. 固定先の検査
PIN=$(tr -d '[:space:]' < SIGIL_COMMIT)
[[ "$PIN" =~ ^[0-9a-f]{40}$ ]] || fail "SIGIL_COMMIT が 40 桁の 16 進数ではない: '$PIN'"
ok "SIGIL_COMMIT = $PIN"

# 2. 処理系
if [[ -n "${SIGIL_BIN:-}" ]]; then
  SIGIL="$SIGIL_BIN"
  echo "note: SIGIL_BIN を使う（固定先のコミットでのビルドは検証しない）" >&2
else
  SRC="${SIGIL_SRC:-$ROOT/../sigil}"
  [[ -d "$SRC/.git" || -f "$SRC/.git" ]] || fail "SIGIL_SRC ($SRC) に sigil のチェックアウトがない（git clone してから git checkout $PIN）"
  HEAD=$(git -C "$SRC" rev-parse HEAD)
  [[ "$HEAD" == "$PIN" ]] || fail "SIGIL_SRC の HEAD ($HEAD) が SIGIL_COMMIT ($PIN) と違う"
  [[ -z "$(git -C "$SRC" status --porcelain --untracked-files=no)" ]] || fail "SIGIL_SRC に未コミットの変更がある"
  (cd "$SRC" && cargo build --release --quiet) || fail "sigil のビルドに失敗した"
  SIGIL="$SRC/target/release/sigil"
fi
[[ -x "$SIGIL" ]] || fail "sigil の実行ファイルがない: $SIGIL"
ok "sigil: $SIGIL"

SIGIL_ROOT="$ROOT/sigil"
mapfile -t FILES < <(cd "$SIGIL_ROOT" && find . -name '*.sigil' | sed 's|^\./||' | sort)
[[ ${#FILES[@]} -gt 0 ]] || fail "sigil/ に .sigil がない"

# 3. 整形・検査
(cd "$SIGIL_ROOT" && "$SIGIL" fmt --check "${FILES[@]}" > "$TMP/fmt.log" 2>&1) || { cat "$TMP/fmt.log" >&2; fail "sigil fmt --check"; }
ok "fmt（${#FILES[@]} ファイル）"
(cd "$SIGIL_ROOT" && "$SIGIL" check --root . "${FILES[@]}" > "$TMP/check.log" 2>&1) || { cat "$TMP/check.log" >&2; fail "sigil check"; }
ok "check（${#FILES[@]} ファイル）"

# 4. 固定ベクタ
command -v python3 > /dev/null || fail "python3 がない（固定ベクタの検証に要る）"
python3 tools/gen_vectors.py --check > "$TMP/vec.log" 2>&1 || { cat "$TMP/vec.log" >&2; fail "固定ベクタが生成器の出力と違う（python3 tools/gen_vectors.py で作り直す）"; }
ok "固定ベクタは Python の生成器の出力と一致"

# 5. 試験
run_eval() { # $1=ファイル $2=関数
  local out
  out=$(cd "$SIGIL_ROOT" && timeout 600 "$SIGIL" run --root . "$1" "$2" 2>&1) || fail "$1 $2（評価器）が異常終了またはタイムアウト: $out"
  echo "$out"
}
expect_eq() { # $1=名前 $2=実際 $3=期待
  [[ "$2" == "$3" ]] || fail "$1: 実際 '$2'、期待 '$3'（0 以外は、最初に落ちた「グループ × 10000 + 行の番号」）"
  ok "$1 = $3"
}
expect_eq "第 1 段の試験（評価器）" "$(run_eval hourtest/coretest.sigil run)" 0
expect_eq "第 2 段の試験（評価器）" "$(run_eval hourtest/nettest.sigil run)" 0
expect_eq "第 3 段の試験（評価器）" "$(run_eval hourtest/ntstest.sigil run)" 0
expect_eq "第 4 段の試験（評価器）" "$(run_eval hourtest/hosttest.sigil run)" 0
expect_eq "第 4 段の P2 修正の試験（評価器）" "$(run_eval hourtest/ntsfixtest.sigil run)" 0
expect_eq "第 5 段の試験（評価器）" "$(run_eval hourtest/stage5test.sigil run)" 0

NATIVE=${CHECK_NATIVE:-auto}
if [[ "$NATIVE" == "auto" ]]; then
  if [[ "$(uname -s)" == "Linux" && "$(uname -m)" == "x86_64" ]] && command -v cc > /dev/null; then NATIVE=1; else NATIVE=0; fi
fi
if [[ "$NATIVE" == "1" ]]; then
  EXE="$TMP/native_coretest"
  (cd "$SIGIL_ROOT" && "$SIGIL" build --root . hourtest/coretest.sigil run -o "$EXE" > "$TMP/build.log" 2>&1) || { cat "$TMP/build.log" >&2; fail "ネイティブ出力のビルド"; }
  expect_eq "第 1 段の試験（ネイティブ）" "$(timeout 600 "$EXE" 2>&1)" 0
  EXE2="$TMP/native_nettest"
  (cd "$SIGIL_ROOT" && "$SIGIL" build --root . hourtest/nettest.sigil run -o "$EXE2" > "$TMP/build2.log" 2>&1) || { cat "$TMP/build2.log" >&2; fail "ネイティブ出力のビルド（第 2 段）"; }
  expect_eq "第 2 段の試験（ネイティブ）" "$(timeout 600 "$EXE2" 2>&1)" 0
  EXE3="$TMP/native_tablecap"
  (cd "$SIGIL_ROOT" && "$SIGIL" build --root . hourtest/nettest.sigil table_cap -o "$EXE3" > "$TMP/build3.log" 2>&1) || { cat "$TMP/build3.log" >&2; fail "ネイティブ出力のビルド（状態表）"; }
  expect_eq "状態表 10,000 件の境界（ネイティブ）" "$(timeout 600 "$EXE3" 2>&1)" 0
  EXE4="$TMP/native_ntstest"
  (cd "$SIGIL_ROOT" && "$SIGIL" build --root . hourtest/ntstest.sigil run -o "$EXE4" > "$TMP/build4.log" 2>&1) || { cat "$TMP/build4.log" >&2; fail "ネイティブ出力のビルド（第 3 段）"; }
  expect_eq "第 3 段の試験（ネイティブ）" "$(timeout 600 "$EXE4" 2>&1)" 0
  EXE5="$TMP/native_hosttest"
  (cd "$SIGIL_ROOT" && "$SIGIL" build --root . hourtest/hosttest.sigil run -o "$EXE5" > "$TMP/build5.log" 2>&1) || { cat "$TMP/build5.log" >&2; fail "ネイティブ出力のビルド（第 4 段）"; }
  expect_eq "第 4 段の試験（ネイティブ）" "$(timeout 600 "$EXE5" 2>&1)" 0
  EXE6="$TMP/native_ntsfixtest"
  (cd "$SIGIL_ROOT" && "$SIGIL" build --root . hourtest/ntsfixtest.sigil run -o "$EXE6" > "$TMP/build6.log" 2>&1) || { cat "$TMP/build6.log" >&2; fail "ネイティブ出力のビルド（P2 修正）"; }
  expect_eq "第 4 段の P2 修正の試験（ネイティブ）" "$(timeout 600 "$EXE6" 2>&1)" 0
  EXE7="$TMP/native_stage5test"
  (cd "$SIGIL_ROOT" && "$SIGIL" build --root . hourtest/stage5test.sigil run -o "$EXE7" > "$TMP/build7.log" 2>&1) || { cat "$TMP/build7.log" >&2; fail "ネイティブ出力のビルド（第 5 段）"; }
  expect_eq "第 5 段の試験（ネイティブ）" "$(timeout 600 "$EXE7" 2>&1)" 0
else
  echo "note: ネイティブ出力の試験は省略した（Linux x86-64 と cc が要る）" >&2
fi

# 5b. 相互運用試験（第 2 段）
if [[ "${CHECK_INTEROP:-1}" == "1" ]]; then
  python3 -c "import ntplib" 2> /dev/null || fail "ntplib がない（pip install ntplib==0.4.0。相互運用試験を省くなら CHECK_INTEROP=0）"
  python3 tests/interop.py "$SIGIL" > "$TMP/interop.log" 2>&1 || { cat "$TMP/interop.log" >&2; fail "相互運用試験（tests/interop.py）"; }
  tail -n 1 "$TMP/interop.log" | sed 's/^/ok: /'
fi

# 5c. 相互運用・否定試験（第 3 段: NTS-KE + NTS）
if [[ "${CHECK_NTS_INTEROP:-1}" == "1" ]]; then
  python3 -c "import cryptography, OpenSSL" 2> /dev/null || fail "cryptography / pyOpenSSL がない（pip install cryptography pyOpenSSL。省くなら CHECK_NTS_INTEROP=0）"
  python3 tests/nts_interop.py "$SIGIL" > "$TMP/nts_interop.log" 2>&1 || { cat "$TMP/nts_interop.log" >&2; fail "第 3 段相互運用試験（tests/nts_interop.py）"; }
  tail -n 1 "$TMP/nts_interop.log" | sed 's/^/ok: /'
fi

# 5e. 第 5 段の結合・負荷・鍵更新試験（P2-3 残り・P2-8）
if [[ "${CHECK_STAGE5_VERIFY:-1}" == "1" ]]; then
  python3 -c "import cryptography, OpenSSL" 2> /dev/null || fail "cryptography / pyOpenSSL がない（省くなら CHECK_STAGE5_VERIFY=0）"
  python3 tests/stage5_verify.py "$SIGIL" > "$TMP/stage5_verify.log" 2>&1 || { cat "$TMP/stage5_verify.log" >&2; fail "第 5 段結合・負荷・鍵更新試験（tests/stage5_verify.py）"; }
  tail -n 1 "$TMP/stage5_verify.log" | sed 's/^/ok: /'
fi

# 5d. ホスト時計の確認（第 4 段）: サブ秒の壁時計・単調時計が取れ、壁時計と単調時計の速さの差が 500 ppm 以内であること
python3 tools/host_clock_check.py 3 > "$TMP/host_clock.json" 2>&1 || { cat "$TMP/host_clock.json" >&2; fail "ホスト時計の確認（tools/host_clock_check.py）"; }
python3 - "$TMP/host_clock.json" << 'PYEOF' || fail "ホスト時計の確認の結果が基準を満たさない"
import json, sys
r = json.load(open(sys.argv[1]))
assert r["sub_second_wall_clock"] or r["realtime_resolution_ns"] <= 1000000, r
assert r["within_500ppm"], r
print("ok: ホスト時計（分解能 %d ns・ずれ %d ppb）" % (r["realtime_resolution_ns"], r["drift_ppb"]))
PYEOF

# 6. 変異試験
if [[ "${CHECK_MUTATION:-1}" == "1" ]]; then
  python3 tools/mutation_check.py "$SIGIL" > "$TMP/mut.log" 2>&1 || { cat "$TMP/mut.log" >&2; fail "変異試験（壊した実装で試験が落ちない）"; }
  tail -n 1 "$TMP/mut.log" | sed 's/^/ok: /'
fi

echo "ALL OK"
