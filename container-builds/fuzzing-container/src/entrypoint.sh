#!/usr/bin/env bash
# ContFuzzer v2 entrypoint for Barretenberg fuzzing container.
#
# Platform sets:
#   FUZZ_MODE       fuzz | coverage | minimize | reproduce
#   FUZZ_TARGET     target name (maps to /targets/<name>)
#   FUZZ_CORPUS_DIR /corpus
#   FUZZ_CRASH_DIR  /crashes
#   FUZZ_OUTPUT_DIR /output
#   FUZZ_TIMEOUT    wall-clock seconds (0 = unlimited)
#   FUZZ_JOBS       parallelism hint (total libfuzzer processes)
#   FUZZ_WORKERS    concurrent workers (defaults to FUZZ_JOBS)
#   FUZZ_VERBOSITY  libfuzzer verbosity level (default 0 = quiet)
#   FUZZ_CRASH_FILE specific crash file to reproduce (reproduce mode only)

set -uo pipefail
IFS=$'\n\t'
umask 000

: "${FUZZ_MODE:=fuzz}"
: "${FUZZ_TARGET:=}"
: "${FUZZ_CORPUS_DIR:=/corpus}"
: "${FUZZ_CRASH_DIR:=/crashes}"
: "${FUZZ_OUTPUT_DIR:=/output}"
: "${FUZZ_TIMEOUT:=0}"
: "${FUZZ_JOBS:=4}"
: "${FUZZ_WORKERS:=$FUZZ_JOBS}"
: "${FUZZ_VERBOSITY:=0}"
: "${FUZZ_CRASH_FILE:=}"
: "${FUZZ_RSS_LIMIT:=2048}"

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"; }

# ---------------------------------------------------------------------------
# Resolve binaries
# ---------------------------------------------------------------------------

if [ -z "$FUZZ_TARGET" ]; then
	log "ERROR: FUZZ_TARGET not set"
	exit 2
fi

BINARY="/targets/$FUZZ_TARGET"
if [ ! -x "$BINARY" ]; then
	log "ERROR: Binary not found: $BINARY"
	log "Available targets:"
	ls /targets/ 2>/dev/null
	exit 2
fi

# Derive base name (strip variant suffix) for companion binaries
BASE_NAME=$(echo "$FUZZ_TARGET" | sed -E 's/_(noasm|avm|asan|cov)$//')
ASAN_BINARY="/targets/${BASE_NAME}_asan"
COV_BINARY="/targets/${BASE_NAME}_cov"
[ ! -x "$ASAN_BINARY" ] && ASAN_BINARY="$BINARY"
[ ! -x "$COV_BINARY" ]  && COV_BINARY="$BINARY"

mkdir -p "$FUZZ_CORPUS_DIR" "$FUZZ_CRASH_DIR" "$FUZZ_OUTPUT_DIR" "$FUZZ_OUTPUT_DIR/coverage"

# ---------------------------------------------------------------------------
# Regression — run existing crash inputs before fuzzing
# ---------------------------------------------------------------------------
regress() {
	local src="$1"
	if ! compgen -G "$src/*" &>/dev/null; then return 0; fi
	log "Regression testing $src..."
	for x in "$src"/*; do
		"$BINARY" "$x" &>/dev/null
		local s=$?
		if [ "$s" -ne 0 ]; then
			"$ASAN_BINARY" "$x" &>"$FUZZ_OUTPUT_DIR/result.txt" || true
			cp "$x" "$FUZZ_OUTPUT_DIR/" 2>/dev/null || true
			cp "$x" "$FUZZ_CRASH_DIR/" 2>/dev/null || true
			log "Regression failure: $x (exit $s)"
			exit 1
		fi
	done
	log "Regression passed: $src"
}

# ---------------------------------------------------------------------------
# Mode: fuzz
# ---------------------------------------------------------------------------
do_fuzz() {
	regress "$FUZZ_CRASH_DIR"

	TMPOUT=$(mktemp -d)
	trap 'rm -rf "$TMPOUT" 2>/dev/null' EXIT

	ARGS=("-artifact_prefix=$TMPOUT/")
	ARGS+=("-jobs=$FUZZ_JOBS" "-workers=$FUZZ_WORKERS")
	ARGS+=("-verbosity=$FUZZ_VERBOSITY")
	ARGS+=("-rss_limit_mb=$FUZZ_RSS_LIMIT")
	ARGS+=("-entropic=1" "-shrink=1" "-use_value_profile=1" "-print_final_stats=1")
	[ "$FUZZ_TIMEOUT" -gt 0 ] 2>/dev/null && ARGS+=("-max_total_time=$FUZZ_TIMEOUT")
	ARGS+=("$FUZZ_CORPUS_DIR")

	log "Fuzzing: $BINARY ${ARGS[*]}"
	set +e
	"$BINARY" "${ARGS[@]}" &>"$TMPOUT/session.log"
	local status=$?
	set -e
	log "Fuzzer exited ($status)"

	# Process crashes
	local exit_code=0
	local crash_files=("$TMPOUT"/crash-*)
	if [ -e "${crash_files[0]:-}" ]; then
		log "Found ${#crash_files[@]} crash(es), minimizing..."
		for crash in "${crash_files[@]}"; do
			local cname=$(basename "$crash")
			log "  Minimizing $cname ($(wc -c <"$crash")B)"

			local mindir=$(mktemp -d)
			mv "$crash" "$mindir/"
			"$BINARY" -minimize_crash=1 -runs=10000 -rss_limit_mb="$FUZZ_RSS_LIMIT" \
				-artifact_prefix="$mindir/" "$mindir/$cname" &>>"$TMPOUT/minimize.log" || true

			local smallest=$(ls -S "$mindir/" | tail -n 1)
			log "  Minimized: $smallest ($(wc -c <"$mindir/$smallest")B)"

			cp "$mindir/$smallest" "$FUZZ_OUTPUT_DIR/"
			"$ASAN_BINARY" "$mindir/$smallest" &>"$FUZZ_OUTPUT_DIR/${smallest}_result.txt" || true
			mv "$mindir/"* "$FUZZ_CRASH_DIR/" 2>/dev/null || true
			rm -rf "$mindir"
		done
		exit_code=1
	elif [ "$status" -ne 0 ]; then
		local timeout_files=("$TMPOUT"/timeout-*)
		local oom_files=("$TMPOUT"/oom-*)
		if [ ! -e "${timeout_files[0]:-}" ] && [ ! -e "${oom_files[0]:-}" ]; then
			log "Non-fuzzing failure (exit $status)"
			exit_code=1
		fi
	fi

	# Corpus minimization
	local before=$(find "$FUZZ_CORPUS_DIR" -type f 2>/dev/null | wc -l)
	log "Minimizing corpus ($before entries)..."
	local mincorp="$TMPOUT/corpus"
	mkdir -p "$mincorp"
	"$BINARY" -merge=1 -jobs="$FUZZ_JOBS" -rss_limit_mb="$FUZZ_RSS_LIMIT" \
		-workers="$FUZZ_WORKERS" "$mincorp" "$FUZZ_CORPUS_DIR" 2>/dev/null || true
	rm -rf "${FUZZ_CORPUS_DIR:?}/"*
	mv "$mincorp/"* "$FUZZ_CORPUS_DIR/" 2>/dev/null || true
	local after=$(find "$FUZZ_CORPUS_DIR" -type f 2>/dev/null | wc -l)
	log "Corpus minimized: $before -> $after"

	cp "$TMPOUT/"*.log "$FUZZ_OUTPUT_DIR/" 2>/dev/null || true
	exit "$exit_code"
}

# ---------------------------------------------------------------------------
# Mode: coverage
# ---------------------------------------------------------------------------
do_coverage() {
	if ! compgen -G "$FUZZ_CORPUS_DIR/*" &>/dev/null; then
		log "Corpus is empty, nothing to collect coverage from."
		exit 0
	fi

	local covdir="$FUZZ_OUTPUT_DIR/coverage"
	local rawdir="$covdir/raw"
	mkdir -p "$rawdir"

	rm -f "$rawdir"/*.profraw "$covdir/fuzz.profdata" 2>/dev/null || true
	rm -rf "$covdir/cov-html" 2>/dev/null || true

	local tmpdir=$(mktemp -d)
	trap 'rm -rf "$tmpdir"' EXIT
	local ts=$(date +%Y%m%dT%H%M%S)

	log "Collecting coverage with $COV_BINARY..."
	LLVM_PROFILE_FILE="$rawdir/${ts}-%p.profraw" \
		"$COV_BINARY" -merge=1 -rss_limit_mb="$FUZZ_RSS_LIMIT" "$tmpdir" "$FUZZ_CORPUS_DIR/"

	log "Merging profile data..."
	llvm-profdata-18 merge -sparse "$rawdir/"*.profraw -o "$covdir/fuzz.profdata"

	log "Generating HTML report..."
	llvm-cov-18 show "$COV_BINARY" \
		-instr-profile="$covdir/fuzz.profdata" \
		-format=html \
		-output-dir="$covdir/cov-html" \
		-show-line-counts-or-regions \
		--show-branches=percent \
		--show-directory-coverage

	log "Coverage report written to $covdir/cov-html"
	exit 0
}

# ---------------------------------------------------------------------------
# Mode: minimize
# ---------------------------------------------------------------------------
do_minimize() {
	if ! compgen -G "$FUZZ_CORPUS_DIR/*" &>/dev/null; then
		log "Corpus is empty."
		exit 0
	fi

	local before=$(find "$FUZZ_CORPUS_DIR" -type f | wc -l)
	log "Minimizing corpus ($before entries)..."

	local mergedir=$(mktemp -d)
	"$BINARY" -merge=1 -jobs="$FUZZ_JOBS" -rss_limit_mb="$FUZZ_RSS_LIMIT" \
		-workers="$FUZZ_WORKERS" "$mergedir" "$FUZZ_CORPUS_DIR"

	rm -rf "${FUZZ_CORPUS_DIR:?}/"*
	mv "$mergedir/"* "$FUZZ_CORPUS_DIR/" 2>/dev/null || true
	rm -rf "$mergedir"

	local after=$(find "$FUZZ_CORPUS_DIR" -type f | wc -l)
	log "Corpus minimized: $before -> $after"
	exit 0
}

# ---------------------------------------------------------------------------
# Mode: reproduce
# ---------------------------------------------------------------------------
do_reproduce() {
	# FUZZ_CRASH_FILE targets a specific file; unset = iterate all crashes.
	local files=()
	if [ -n "${FUZZ_CRASH_FILE:-}" ]; then
		if [ ! -f "$FUZZ_CRASH_FILE" ]; then
			log "ERROR: Crash file not found: $FUZZ_CRASH_FILE"
			exit 2
		fi
		files=("$FUZZ_CRASH_FILE")
	else
		while IFS= read -r f; do files+=("$f"); done < <(find "$FUZZ_CRASH_DIR" -type f)
	fi

	if [ ${#files[@]} -eq 0 ]; then
		log "ERROR: No crash files in $FUZZ_CRASH_DIR"
		exit 2
	fi

	local failures=0
	for crash_file in "${files[@]}"; do
		local cname=$(basename "$crash_file")
		log "Reproducing $crash_file..."
		set +e
		"$BINARY" "$crash_file"
		local s=$?
		set -e

		"$ASAN_BINARY" "$crash_file" &>"$FUZZ_OUTPUT_DIR/${cname}_result.txt" || true

		if [ "$s" -ne 0 ]; then
			log "REPRODUCED (exit $s): $crash_file"
			cat "$FUZZ_OUTPUT_DIR/${cname}_result.txt"
			failures=$((failures + 1))
		else
			log "Did not reproduce: $crash_file"
		fi
	done

	log "Reproduce complete: ${#files[@]} file(s), $failures reproduced"
	[ "$failures" -gt 0 ] && exit 1
	exit 0
}

# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------
case "$FUZZ_MODE" in
	fuzz)      do_fuzz ;;
	coverage)  do_coverage ;;
	minimize)  do_minimize ;;
	reproduce) do_reproduce ;;
	*)         log "ERROR: Unknown FUZZ_MODE=$FUZZ_MODE"; exit 2 ;;
esac
