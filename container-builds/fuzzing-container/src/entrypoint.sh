#!/usr/bin/env bash
# ContFuzzer v2 entrypoint for Barretenberg fuzzing container.
#
# Platform sets:
#   FUZZ_MODE       fuzz | coverage | minimize | reproduce | regress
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
: "${FUZZ_REPRODUCE_DIR:=}"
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

	# Corpus minimization (backup original in case merge fails)
	local before=$(find "$FUZZ_CORPUS_DIR" -type f 2>/dev/null | wc -l)
	log "Minimizing corpus ($before entries)..."
	local mincorp="$TMPOUT/corpus"
	local backup="$TMPOUT/corpus-backup"
	mkdir -p "$mincorp"
	cp -r "$FUZZ_CORPUS_DIR" "$backup"
	if "$BINARY" -merge=1 -jobs="$FUZZ_JOBS" -rss_limit_mb="$FUZZ_RSS_LIMIT" \
		-workers="$FUZZ_WORKERS" "$mincorp" "$FUZZ_CORPUS_DIR" 2>/dev/null \
		&& [ "$(find "$mincorp" -type f 2>/dev/null | wc -l)" -gt 0 ]; then
		rm -rf "${FUZZ_CORPUS_DIR:?}/"*
		mv "$mincorp/"* "$FUZZ_CORPUS_DIR/" 2>/dev/null || true
	else
		log "Corpus merge failed or produced empty output, restoring backup"
		rm -rf "${FUZZ_CORPUS_DIR:?}/"*
		mv "$backup/"* "$FUZZ_CORPUS_DIR/" 2>/dev/null || true
	fi
	local after=$(find "$FUZZ_CORPUS_DIR" -type f 2>/dev/null | wc -l)
	log "Corpus minimized: $before -> $after"

	cp "$TMPOUT/"*.log "$FUZZ_OUTPUT_DIR/" 2>/dev/null || true
	cp fuzz-*.log "$FUZZ_OUTPUT_DIR/" 2>/dev/null || true

	# Translate libfuzzer exit codes to platform convention
	case $exit_code in
		0)  exit 0 ;;
		77) exit 137 ;;
		*)  exit $exit_code ;;
	esac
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
	local backup=$(mktemp -d)
	cp -r "$FUZZ_CORPUS_DIR/." "$backup/"

	if "$BINARY" -merge=1 -jobs="$FUZZ_JOBS" -rss_limit_mb="$FUZZ_RSS_LIMIT" \
		-workers="$FUZZ_WORKERS" "$mergedir" "$FUZZ_CORPUS_DIR" \
		&& [ "$(find "$mergedir" -type f 2>/dev/null | wc -l)" -gt 0 ]; then
		rm -rf "${FUZZ_CORPUS_DIR:?}/"*
		mv "$mergedir/"* "$FUZZ_CORPUS_DIR/" 2>/dev/null || true
	else
		log "Corpus merge failed or produced empty output, restoring backup"
		rm -rf "${FUZZ_CORPUS_DIR:?}/"*
		mv "$backup/"* "$FUZZ_CORPUS_DIR/" 2>/dev/null || true
	fi
	rm -rf "$mergedir" "$backup"

	local after=$(find "$FUZZ_CORPUS_DIR" -type f | wc -l)
	log "Corpus minimized: $before -> $after"
	exit 0
}

# ---------------------------------------------------------------------------
# Mode: reproduce
# ---------------------------------------------------------------------------
do_reproduce() {
	local last_exit=0

	if [ -n "${FUZZ_CRASH_FILE:-}" ]; then
		# Single-file reproduce (platform sets FUZZ_CRASH_FILE)
		if [ ! -f "$FUZZ_CRASH_FILE" ]; then
			log "ERROR: Crash file not found: $FUZZ_CRASH_FILE"
			exit 2
		fi
		local cname=$(basename "$FUZZ_CRASH_FILE")
		log "Reproducing $FUZZ_CRASH_FILE..."
		set +e
		"$BINARY" "$FUZZ_CRASH_FILE"
		last_exit=$?
		set -e
		if [ "$last_exit" -ne 0 ]; then
			cp "$FUZZ_CRASH_FILE" "$FUZZ_CRASH_DIR/$cname"
			"$ASAN_BINARY" "$FUZZ_CRASH_FILE" &>"$FUZZ_OUTPUT_DIR/${cname}_result.txt" || true
			log "REPRODUCED (exit $last_exit): $FUZZ_CRASH_FILE"
		else
			log "Did not reproduce: $FUZZ_CRASH_FILE"
		fi
	else
		# Batch: iterate inputs from FUZZ_REPRODUCE_DIR (or fall back to FUZZ_CRASH_DIR)
		local src_dir="${FUZZ_REPRODUCE_DIR:-$FUZZ_CRASH_DIR}"
		if ! compgen -G "$src_dir/*" &>/dev/null; then
			log "ERROR: No crash files in $src_dir"
			exit 2
		fi
		for input_file in "$src_dir"/*; do
			[ -f "$input_file" ] || continue
			local cname=$(basename "$input_file")
			log "Reproducing $input_file..."
			set +e
			"$BINARY" "$input_file"
			local s=$?
			set -e
			if [ "$s" -ne 0 ]; then
				cp "$input_file" "$FUZZ_CRASH_DIR/$cname"
				"$ASAN_BINARY" "$input_file" &>"$FUZZ_OUTPUT_DIR/${cname}_result.txt" || true
				log "REPRODUCED (exit $s): $input_file"
				last_exit=$s
			else
				log "Did not reproduce: $input_file"
			fi
		done
	fi

	# Translate libfuzzer exit codes to platform convention
	case $last_exit in
		0)  exit 0 ;;
		77) exit 137 ;;
		*)  exit $last_exit ;;
	esac
}

# ---------------------------------------------------------------------------
# Mode: regress
# ---------------------------------------------------------------------------
do_regress() {
	if ! compgen -G "$FUZZ_CORPUS_DIR/*" &>/dev/null; then
		log "Corpus is empty, nothing to regress."
		exit 0
	fi

	local failures=0
	local total=0

	log "Regressing $FUZZ_CORPUS_DIR..."
	for x in "$FUZZ_CORPUS_DIR"/*; do
		total=$((total + 1))
		set +e
		"$BINARY" "$x" &>/dev/null
		local s=$?
		set -e
		if [ "$s" -ne 0 ]; then
			"$ASAN_BINARY" "$x" &>"$FUZZ_OUTPUT_DIR/$(basename "$x")_result.txt" || true
			cp "$x" "$FUZZ_CRASH_DIR/" 2>/dev/null || true
			log "FAIL: $x (exit $s)"
			failures=$((failures + 1))
		fi
	done

	log "Regression complete: $total file(s) tested, $failures failure(s)"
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
	regress)   do_regress ;;
	*)         log "ERROR: Unknown FUZZ_MODE=$FUZZ_MODE"; exit 2 ;;
esac
