#!/usr/bin/env bash
set -euo pipefail

server_dir=${1:?usage: run-ack-availability.sh SERVER_DIR ATTACKER_DIR OUTPUT_DIR}
attacker_dir=${2:?}
output_dir=${3:?}

memory_limit=${MSQUIC_RESEARCH_MEMORY_LIMIT:-80m}
client_count=${MSQUIC_RESEARCH_CLIENTS:-20}
duration=${MSQUIC_RESEARCH_DURATION:-75}
health_interval=${MSQUIC_RESEARCH_HEALTH_INTERVAL:-5}
openssl_root=${MSQUIC_RESEARCH_OPENSSL_ROOT:-}

server_bin_dir="$server_dir/build-release/bin/Release"
attacker_bin_dir="$attacker_dir/build-release/bin/Release"
server_bin="$server_bin_dir/quicsample"
attacker_bin="$attacker_bin_dir/quicsample"

mkdir -p "$output_dir"
output_dir=$(cd "$output_dir" && pwd)

for path in "$server_bin" "$attacker_bin"; do
    test -x "$path" || { echo "missing executable: $path" >&2; exit 1; }
done

openssl_lib_dir=""
if [[ -n "$openssl_root" ]]; then
    for candidate in "$openssl_root/lib64" "$openssl_root/lib"; do
        if [[ -d "$candidate" ]]; then
            openssl_lib_dir=$candidate
            break
        fi
    done
    test -n "$openssl_lib_dir" || {
        echo "could not locate OpenSSL runtime libraries below $openssl_root" >&2
        exit 1
    }
fi

server_ld_library_path="$server_bin_dir"
attacker_ld_library_path="$attacker_bin_dir"
docker_openssl_args=()
docker_ld_library_path=/app
if [[ -n "$openssl_lib_dir" ]]; then
    server_ld_library_path="$server_ld_library_path:$openssl_lib_dir"
    attacker_ld_library_path="$attacker_ld_library_path:$openssl_lib_dir"
    docker_openssl_args=(-v "$openssl_lib_dir:/openssl-lib:ro")
    docker_ld_library_path=/app:/openssl-lib
fi

LD_LIBRARY_PATH="$server_ld_library_path" openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$output_dir/server.key" \
    -out "$output_dir/server.crt" \
    -days 1 -subj '/CN=localhost' \
    -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
    >"$output_dir/openssl.log" 2>&1

cat >"$output_dir/Dockerfile.runtime" <<'DOCKER'
FROM ubuntu:24.04
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       ca-certificates libatomic1 \
    && rm -rf /var/lib/apt/lists/*
DOCKER

docker build -t msquic-ack-runtime:20261210 \
    -f "$output_dir/Dockerfile.runtime" "$output_dir" \
    >"$output_dir/docker-build.log" 2>&1

cleanup_all() {
    set +e
    for pid in ${all_client_pids:-}; do
        kill "$pid" 2>/dev/null || true
    done
    docker rm -f msquic-ack-control msquic-ack-attack >/dev/null 2>&1 || true
}
trap cleanup_all EXIT INT TERM

legitimate_check() {
    local phase=$1
    local sequence=$2
    local log="$output_dir/${phase}-legitimate-${sequence}.log"
    set +e
    timeout 8s env LD_LIBRARY_PATH="$server_ld_library_path" \
        "$server_bin" -client -unsecure -target:localhost \
        >"$log" 2>&1
    local rc=$?
    set -e
    local connected=0
    grep -Fq 'Connected' "$log" && connected=1
    printf '%s\t%s\t%s\n' "$sequence" "$rc" "$connected"
}

run_phase() {
    local phase=$1
    local suppress=$2
    local container="msquic-ack-${phase}"
    local server_log="$output_dir/${phase}-server.log"
    local health_tsv="$output_dir/${phase}-legitimate-health.tsv"
    local memory_tsv="$output_dir/${phase}-memory.tsv"
    local clients_file="$output_dir/${phase}-clients.txt"

    : >"$server_log"
    printf 'sequence\texit_code\tconnected\n' >"$health_tsv"
    printf 'elapsed_s\trunning\toom_killed\texit_code\tmemory_usage\n' >"$memory_tsv"
    : >"$clients_file"

    docker run -d --name "$container" \
        --network host \
        --memory "$memory_limit" \
        --memory-swap "$memory_limit" \
        --pids-limit 128 \
        -e LD_LIBRARY_PATH="$docker_ld_library_path" \
        -v "$server_bin_dir:/app:ro" \
        "${docker_openssl_args[@]}" \
        -v "$output_dir:/evidence" \
        msquic-ack-runtime:20261210 \
        bash -lc "set -o pipefail; tail -f /dev/null | /app/quicsample -server -cert_file:/evidence/server.crt -key_file:/evidence/server.key" \
        >"$output_dir/${phase}-container-id.txt"

    for _ in $(seq 1 60); do
        docker logs "$container" >"$server_log" 2>&1 || true
        if grep -Fq 'Press Enter to exit' "$server_log"; then
            break
        fi
        if [[ "$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null || echo false)" != "true" ]]; then
            break
        fi
        sleep 1
    done

    local baseline
    baseline=$(legitimate_check "$phase" 0)
    printf '%s\n' "$baseline" >>"$health_tsv"
    test "$(printf '%s' "$baseline" | cut -f3)" = "1" || {
        docker logs "$container" >"$server_log" 2>&1 || true
        echo "$phase server failed baseline legitimate check" >&2
        return 1
    }

    local phase_client_pids=""
    for client_index in $(seq 1 "$client_count"); do
        local client_log=/dev/null
        if [[ "$client_index" -eq 1 ]]; then
            client_log="$output_dir/${phase}-client-1.log"
        fi
        if [[ "$suppress" = "1" ]]; then
            env LD_LIBRARY_PATH="$attacker_ld_library_path" MSQUIC_RESEARCH_SUPPRESS_ACKS=1 \
                timeout "${duration}s" \
                "$attacker_bin" -client -unsecure -target:localhost -keep_alive_ms:1 \
                >"$client_log" 2>&1 &
        else
            env LD_LIBRARY_PATH="$attacker_ld_library_path" \
                timeout "${duration}s" \
                "$attacker_bin" -client -unsecure -target:localhost -keep_alive_ms:1 \
                >"$client_log" 2>&1 &
        fi
        phase_client_pids="$phase_client_pids $!"
        all_client_pids="${all_client_pids:-} $!"
        printf '%s\n' "$!" >>"$clients_file"
    done

    local start now elapsed sequence=1
    start=$(date +%s)
    while true; do
        now=$(date +%s)
        elapsed=$((now - start))
        local running oom exit_code usage
        running=$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null || echo false)
        oom=$(docker inspect -f '{{.State.OOMKilled}}' "$container" 2>/dev/null || echo unknown)
        exit_code=$(docker inspect -f '{{.State.ExitCode}}' "$container" 2>/dev/null || echo unknown)
        usage=$(docker stats --no-stream --format '{{.MemUsage}}' "$container" 2>/dev/null || echo unavailable)
        printf '%s\t%s\t%s\t%s\t%s\n' "$elapsed" "$running" "$oom" "$exit_code" "$usage" \
            >>"$memory_tsv"

        if [[ "$running" = "true" ]]; then
            legitimate_check "$phase" "$sequence" >>"$health_tsv"
        else
            printf '%s\t125\t0\n' "$sequence" >>"$health_tsv"
        fi
        sequence=$((sequence + 1))

        if [[ "$running" != "true" || "$elapsed" -ge "$duration" ]]; then
            break
        fi
        sleep "$health_interval"
    done

    for pid in $phase_client_pids; do
        wait "$pid" 2>/dev/null || true
    done

    docker logs "$container" >"$server_log" 2>&1 || true
    docker inspect "$container" >"$output_dir/${phase}-docker-inspect.json"
    docker inspect -f 'running={{.State.Running}} oom_killed={{.State.OOMKilled}} exit_code={{.State.ExitCode}} error={{.State.Error}}' \
        "$container" >"$output_dir/${phase}-result.txt"
    docker rm -f "$container" >/dev/null 2>&1 || true
}

printf 'memory_limit=%s\nclients=%s\nduration=%s\nhealth_interval=%s\nopenssl_root=%s\nopenssl_lib_dir=%s\n' \
    "$memory_limit" "$client_count" "$duration" "$health_interval" "$openssl_root" "$openssl_lib_dir" \
    >"$output_dir/configuration.txt"
LD_LIBRARY_PATH="$server_ld_library_path" ldd "$server_bin" >"$output_dir/server-ldd.txt"

run_phase control 0
sleep 3
run_phase attack 1

python3 - "$output_dir" <<'PY'
from pathlib import Path
import json
import sys

root = Path(sys.argv[1])

def inspect(name):
    return json.loads((root / f"{name}-docker-inspect.json").read_text())[0]["State"]

def health(name):
    rows=[]
    for line in (root / f"{name}-legitimate-health.tsv").read_text().splitlines()[1:]:
        seq, rc, connected = line.split("\t")
        rows.append((int(seq), int(rc), int(connected)))
    return rows

control_state = inspect("control")
attack_state = inspect("attack")
control_health = health("control")
attack_health = health("attack")

control_ok = (
    not control_state["OOMKilled"]
    and control_state["ExitCode"] in (0, 137, 143)
    and all(row[2] == 1 for row in control_health)
)
attack_had_success = any(row[2] == 1 for row in attack_health)
attack_had_failure = any(row[2] == 0 for row in attack_health[1:])
attack_oom = bool(attack_state["OOMKilled"])
attack_service_loss = attack_oom and attack_had_success and attack_had_failure

verdict = {
    "control_ok": control_ok,
    "control_state": control_state,
    "control_health": control_health,
    "attack_state": attack_state,
    "attack_health": attack_health,
    "attack_oom": attack_oom,
    "attack_service_loss": attack_service_loss,
    "supports_A_H": control_ok and attack_service_loss,
}
(root / "verdict.json").write_text(json.dumps(verdict, indent=2, sort_keys=True) + "\n")
(root / "verdict.txt").write_text(
    "CONTROL_OK=%s\nATTACK_OOM=%s\nATTACK_SERVICE_LOSS=%s\nSUPPORTS_A_H=%s\n"
    % tuple(str(verdict[k]).lower() for k in (
        "control_ok", "attack_oom", "attack_service_loss", "supports_A_H")))
print((root / "verdict.txt").read_text())
PY

sha256sum "$output_dir"/* 2>/dev/null | sort >"$output_dir/SHA256SUMS" || true
trap - EXIT INT TERM
cleanup_all
