#!/bin/bash
# Runs every test scenario one after the other, optionally several times, and
# collects each run's logs into one batch directory so the runs can be compared.
#
# Run it from ~/group_8 inside the VM, next to setup_script.sh (copy_to_vm.sh and
# setup_vm.sh already copy every *.sh file there).
#
#   bash run_all_tests.sh                    # every suite once
#   bash run_all_tests.sh -n 5               # every suite 5 times
#   bash run_all_tests.sh -n 3 -s drop -t linear
#   bash run_all_tests.sh --dry-run -n 2     # only print what would run
#   REPO_DIR=~/group8_final bash run_all_tests.sh -s java   # the Java tests need the repository checkout
#
# Each repetition runs the whole list before the next one starts, so slow drift in the
# VM (disk, memory, ONOS) is spread over all tests instead of hitting one test's runs.
#
# Output layout, results/batch_<UTC timestamp>/:
#   run_<k>/<topology>/<timestamp>_<test>/   logs of one setup_script.sh run, plus run_info.txt
#   run_<k>/redirect/                        results of redirect_experiment.sh
#   java_tests.log                           output of the Java tests (run once per batch)
#   summary.tsv                              exit status and duration of every test
#   comparison/                              runs.csv, stats.csv and graphs from compare_runs.py
#
# run_<k> has the layout plot_results.py expects, so one repetition can be plotted with
#   .venv/bin/python plot_results.py results/batch_<...>/run_1

cd "$(dirname "$0")" || exit 1

############################################################################################
# Test definitions. Adjust the topology arguments here to match the report's setup.
############################################################################################

# Topologies for the packet-dropping tests: name -> setup_script.sh arguments.
# linear keeps its hosts on s0 and s2 only (the validated configuration), so the ping h0 -> h9 crosses s1.
# mesh keeps hosts on every switch, so that ping stays on s0 and never crosses the attacked s1.
declare -A TOPOLOGY_ARGS=(
    [mesh]="--topology_type mesh --switches 3 --hosts 10 --target s1 --ping_src h0 --ping_dst h9"
    [linear]="--topology_type linear --switches 3 --hosts 10 --host_switches s0,s2 --target s1 --ping_src h0 --ping_dst h9"
)
TOPOLOGY_ORDER=(mesh linear)

# Packet-dropping tests: name -> extra arguments (the baseline has no attack)
declare -A DROP_TESTS=(
    [baseline]="--baseline"
    [greyhole]="--attack greyhole --loss 50"
    [blackhole]="--attack blackhole"
    [random]="--attack random --random_interval 5"
)
DROP_ORDER=(baseline greyhole blackhole random)
DROP_ENV="AUTO_ISOLATE=true AUTO_ISOLATE_BABBLING=false"

# Babbling switch tests (README "Running the Scenario", without --cli so they run unattended)
BABBLING_BASE="--topology_type mesh --switches 3 --hosts 10 --host_switches s1,s2 --ping_src h0 --ping_dst h9"
declare -A BABBLING_TESTS=(
    [babbling_baseline]="--baseline --duration 60"
    [babbling]="--attack babbling_probe --target s0 --babbling_sustained --babbling_rate 100 --duration 30 --pre_attack 20"
)
declare -A BABBLING_ENVS=(
    [babbling_baseline]="AUTO_ISOLATE=false AUTO_ISOLATE_BABBLING=false"
    [babbling]="AUTO_ISOLATE=false AUTO_ISOLATE_BABBLING=true BABBLING_TARGET_DEVICE=of:000000000000000a"
)
BABBLING_ORDER=(babbling_baseline babbling)

ALL_SUITES="drop,babbling,redirect,java"

############################################################################################

usage() {
    cat <<EOF
Usage: bash $(basename "$0") [options]
  -n, --runs N          Repeat the whole test list N times (default 1)
  -s, --suites LIST     Comma separated suites: $ALL_SUITES (default all)
  -t, --topologies LIST Topologies for the drop suite: ${TOPOLOGY_ORDER[*]// /,} (default all)
  -p, --drop-pcap       Delete each run's sdn_capture.pcap afterwards to save disk space
  -w, --wait SECONDS    Pause between tests (default 10)
      --dry-run         Print the commands without running them
  -h, --help            Show this help
Environment:
  REPO_DIR              Repository checkout that contains java/tests (absolute path, default: the current directory)
EOF
}

RUNS=1
SUITES="$ALL_SUITES"
TOPOLOGIES="$(IFS=,; echo "${TOPOLOGY_ORDER[*]}")"
DROP_PCAP=false
WAIT=10
DRY_RUN=false
SUITES_EXPLICIT=false
JAVA_SKIPPED=false

while [ $# -gt 0 ]; do
    case "$1" in
        -n|--runs) RUNS="$2"; shift 2 ;;
        -s|--suites) SUITES="$2"; SUITES_EXPLICIT=true; shift 2 ;;
        -t|--topologies) TOPOLOGIES="$2"; shift 2 ;;
        -p|--drop-pcap) DROP_PCAP=true; shift ;;
        -w|--wait) WAIT="$2"; shift 2 ;;
        --dry-run) DRY_RUN=true; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
    esac
done

if [[ ! "$RUNS" =~ ^[1-9][0-9]*$ ]] || [[ ! "$WAIT" =~ ^[0-9]+$ ]]; then
    echo "ERROR: --runs must be a positive integer and --wait a non-negative integer." >&2
    exit 1
fi
for SUITE in ${SUITES//,/ }; do
    if [[ ",$ALL_SUITES," != *",$SUITE,"* ]]; then
        echo "ERROR: Unknown suite '$SUITE'. Choose from: $ALL_SUITES" >&2
        exit 1
    fi
done
for TOPO in ${TOPOLOGIES//,/ }; do
    if [ -z "${TOPOLOGY_ARGS[$TOPO]+x}" ]; then
        echo "ERROR: Unknown topology '$TOPO'. Choose from: ${TOPOLOGY_ORDER[*]}" >&2
        exit 1
    fi
done

has_suite() { [[ ",$SUITES," == *",$1,"* ]]; }

BATCH_DIR="results/batch_$(date -u +%Y-%m-%d_%H-%M-%S)"
SUMMARY="$BATCH_DIR/summary.tsv"
INTERRUPTED=false
trap 'INTERRUPTED=true; echo; echo "Interrupted, stopping after the current test"' INT TERM

if [ "$DRY_RUN" != "true" ]; then
    mkdir -p "$BATCH_DIR"
    printf "run\tsuite\ttopology\ttest\tstatus\tseconds\tdirectory\n" > "$SUMMARY"
fi
echo "Batch directory: $BATCH_DIR"
echo "Runs: $RUNS, suites: $SUITES, topologies: $TOPOLOGIES"

TOTAL_FAILED=0

record() {
    # run suite topology test status seconds directory
    [ "$DRY_RUN" = "true" ] && return
    printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\n" "$@" >> "$SUMMARY"
    if [ "$5" != "ok" ] && [ "$5" != "skipped" ]; then
        TOTAL_FAILED=$((TOTAL_FAILED + 1))
    fi
}

pause() {
    if [ "$DRY_RUN" != "true" ] && [ "$WAIT" -gt 0 ] && [ "$INTERRUPTED" != "true" ]; then
        sleep "$WAIT"
    fi
}

# run_setup <run> <suite> <topology> <test> <env> <args>
# Runs setup_script.sh once and moves its output directory into the batch.
run_setup() {
    local run="$1" suite="$2" topo="$3" test="$4" env="$5" args="$6"
    echo
    echo "=================================================================="
    echo "Run $run/$RUNS | $suite | $topo | $test"
    echo "  env $env bash setup_script.sh $args"
    echo "=================================================================="
    if [ "$DRY_RUN" = "true" ]; then
        return
    fi

    local dest_parent="$BATCH_DIR/run_$run/$topo"
    local console_log
    console_log="$(mktemp)"
    local started=$SECONDS
    # shellcheck disable=SC2086 # env and args are intentionally word-split
    env $env bash setup_script.sh $args 2>&1 | tee "$console_log"
    local status=${PIPESTATUS[0]}
    local took=$((SECONDS - started))

    # setup_script.sh prints its run directory, take it from there
    local run_dir
    run_dir="$(grep -oE 'Run output directory: output/[0-9_-]+' "$console_log" | tail -n 1 | awk '{print $NF}')"
    local result="ok"
    if [ "$status" -ne 0 ]; then
        result="failed($status)"
    fi

    if [ -n "$run_dir" ] && [ -d "$run_dir" ]; then
        mkdir -p "$dest_parent"
        local dest="$dest_parent/$(basename "$run_dir")_$test"
        mv "$run_dir" "$dest"
        mv "$console_log" "$dest/console.log"
        {
            echo "run=$run"
            echo "suite=$suite"
            echo "topology=$topo"
            echo "test=$test"
            echo "env=$env"
            echo "args=$args"
            echo "status=$status"
            echo "seconds=$took"
        } > "$dest/run_info.txt"
        if [ "$DROP_PCAP" = "true" ]; then
            sudo rm -f "$dest/sdn_capture.pcap"
        fi
        # tshark and main.py run as root, hand the files back to the user
        sudo chown -R "$(id -u):$(id -g)" "$dest" 2>/dev/null || true
        if [ ! -f "$dest/ping.log" ] && [ "$result" = "ok" ]; then
            result="no_ping_log"
        fi
        record "$run" "$suite" "$topo" "$test" "$result" "$took" "$dest"
    else
        echo "WARNING: No output directory found for this test" >&2
        mkdir -p "$BATCH_DIR/failed"
        mv "$console_log" "$BATCH_DIR/failed/run_${run}_${topo}_${test}.log"
        record "$run" "$suite" "$topo" "$test" "no_output" "$took" "-"
    fi
}

run_redirect() {
    local run="$1"
    echo
    echo "=================================================================="
    echo "Run $run/$RUNS | redirect | baseline + attack"
    echo "  bash redirect_experiment.sh"
    echo "=================================================================="
    if [ "$DRY_RUN" = "true" ]; then
        return
    fi

    # redirect_experiment.sh always writes into results/redirect, keep an older one safe
    if [ -e results/redirect ]; then
        local backup="results/redirect.before_$(basename "$BATCH_DIR")"
        echo "Moving the existing results/redirect to $backup"
        mv results/redirect "$backup"
    fi

    local dest="$BATCH_DIR/run_$run/redirect"
    mkdir -p "$dest"
    local started=$SECONDS
    bash redirect_experiment.sh 2>&1 | tee "$dest/console.log"
    local status=${PIPESTATUS[0]}
    local took=$((SECONDS - started))

    local result="ok"
    if [ "$status" -ne 0 ]; then
        result="failed($status)"
    fi
    if [ -d results/redirect ]; then
        sudo chown -R "$(id -u):$(id -g)" results/redirect 2>/dev/null || true
        mv results/redirect/* "$dest/" 2>/dev/null
        rmdir results/redirect 2>/dev/null
    fi
    if [ -f pcap/redirect_capture.pcap ]; then
        if [ "$DROP_PCAP" = "true" ]; then
            sudo rm -f pcap/redirect_capture.pcap
        else
            sudo mv pcap/redirect_capture.pcap "$dest/"
        fi
    fi
    if [ ! -f "$dest/attack/metrics.csv" ] && [ "$result" = "ok" ]; then
        result="no_metrics"
    fi
    record "$run" "redirect" "redirect" "redirect" "$result" "$took" "$dest"
}

run_java() {
    echo
    echo "=================================================================="
    echo "Java tests (once per batch)"
    echo "=================================================================="
    # The Java sources are in the repository, not in ~/group_8: REPO_DIR points to the checkout (absolute path)
    local tests="${REPO_DIR:-.}/java/tests/run_babbling_test.sh"
    if [ ! -f "$tests" ]; then
        if [ "$SUITES_EXPLICIT" = "true" ]; then
            # The suites were chosen with -s, so not running the Java tests is a failure
            echo "ERROR: $tests not found, no Java tests were run (set REPO_DIR to the repository checkout)" >&2
            if [ "$DRY_RUN" = "true" ]; then
                TOTAL_FAILED=$((TOTAL_FAILED + 1))
            else
                record "-" "java" "-" "java" "no_tests" "0" "-"
            fi
        else
            echo "SKIPPED: $tests not found (set REPO_DIR to the repository checkout to run the Java tests)"
            JAVA_SKIPPED=true
            [ "$DRY_RUN" != "true" ] && record "-" "java" "-" "java" "skipped" "0" "-"
        fi
        return
    fi
    if [ "$DRY_RUN" = "true" ]; then
        echo "  bash $tests"
        return
    fi
    local started=$SECONDS
    bash "$tests" 2>&1 | tee "$BATCH_DIR/java_tests.log"
    local status=${PIPESTATUS[0]}
    local result="ok"
    [ "$status" -ne 0 ] && result="failed($status)"
    record "-" "java" "-" "java" "$result" "$((SECONDS - started))" "$BATCH_DIR/java_tests.log"
}

#Java tests are deterministic, so once is enough
if has_suite java; then
    run_java
fi

for run in $(seq 1 "$RUNS"); do
    if has_suite drop; then
        for topo in "${TOPOLOGY_ORDER[@]}"; do
            [[ ",$TOPOLOGIES," == *",$topo,"* ]] || continue
            for test in "${DROP_ORDER[@]}"; do
                [ "$INTERRUPTED" = "true" ] && break 3
                run_setup "$run" drop "$topo" "$test" "$DROP_ENV" \
                    "${TOPOLOGY_ARGS[$topo]} ${DROP_TESTS[$test]}"
                pause
            done
        done
    fi

    if has_suite babbling; then
        for test in "${BABBLING_ORDER[@]}"; do
            [ "$INTERRUPTED" = "true" ] && break 2
            run_setup "$run" babbling babbling "$test" "${BABBLING_ENVS[$test]}" \
                "$BABBLING_BASE ${BABBLING_TESTS[$test]}"
            pause
        done
    fi

    if has_suite redirect; then
        [ "$INTERRUPTED" = "true" ] && break
        run_redirect "$run"
        pause
    fi
done

if [ "$DRY_RUN" = "true" ]; then
    exit $((TOTAL_FAILED > 0))
fi

#Leave ONOS stopped so nothing keeps running in the background
docker rm -f onos >/dev/null 2>&1 || true
sudo mn -c >/dev/null 2>&1 || true

echo
echo "=================================================================="
echo "Summary ($SUMMARY)"
echo "=================================================================="
column -t -s $'\t' "$SUMMARY" 2>/dev/null || cat "$SUMMARY"
if [ "$JAVA_SKIPPED" = "true" ]; then
    echo
    echo "NOTE: the Java tests were SKIPPED because java/tests was not found; set REPO_DIR to the repository checkout to run them."
fi

if [ -x .venv/bin/python ] && [ -f compare_runs.py ]; then
    echo
    .venv/bin/python compare_runs.py "$BATCH_DIR"
else
    echo "Run 'uv sync' and then '.venv/bin/python compare_runs.py $BATCH_DIR' to compare the runs"
fi

echo
echo "Batch saved in: $BATCH_DIR"
[ "$TOTAL_FAILED" -eq 0 ]
