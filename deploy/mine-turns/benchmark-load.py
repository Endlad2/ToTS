"""Time exactly 50 same-size TCP transfers, always bound to the client TUN."""
import concurrent.futures
import subprocess
import sys
import threading
import time

STREAMS = 50
SIZE = 1024 * 1024
TARGET = "http://10.77.0.1:18080"
CURL = ["curl", "--silent", "--fail", "--noproxy", "*", "--interface", "if!totsbench0",
        "--connect-timeout", "12"]


def run(workers):
    if workers not in (1, 10, 27, 50):
        raise SystemExit("invalid benchmark worker count")
    for _ in range(10):
        warmup = subprocess.run([*CURL, "--max-time", "3", TARGET + "/ready"], capture_output=True)
        if warmup.returncode == 0 and warmup.stdout == b"ToTS fixture\n":
            break
        time.sleep(1)
    else:
        raise SystemExit("ToTS benchmark failed: isolated fixture is not reachable on the TUN")

    launch = threading.Barrier(STREAMS + 1)

    def transfer():
        launch.wait(timeout=15)
        result = subprocess.run([*CURL, "--max-time", "360", "--max-filesize", str(SIZE),
                                 "--output", "/dev/null", "--write-out", "%{size_download}",
                                 TARGET + "/download"], capture_output=True)
        return result.returncode == 0 and result.stdout == str(SIZE).encode()

    with concurrent.futures.ThreadPoolExecutor(max_workers=STREAMS) as pool:
        jobs = [pool.submit(transfer) for _ in range(STREAMS)]
        start = time.monotonic()
        launch.wait(timeout=15)
        completed = sum(job.result() for job in concurrent.futures.as_completed(jobs))
        elapsed = time.monotonic() - start
    if completed != STREAMS:
        raise SystemExit(f"ToTS benchmark failed: only {completed}/{STREAMS} complete TCP streams")
    total = SIZE * STREAMS
    print(f"ToTS DTLS: {workers:2} workers, {STREAMS} TCP streams, {total} bytes in "
          f"{elapsed:.2f} s, {8 * total / elapsed / 1e6:.2f} Mbit/s")


if __name__ == "__main__":
    run(int(sys.argv[1]))
