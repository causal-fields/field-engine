"""Local two-node recovery and three-node capacity observations."""
from contextlib import contextmanager, ExitStack
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time

BUILD = Path(sys.argv[1]).resolve()
NODE = BUILD / "field_engine_node"


def query(addr, msg):
    host, port = addr.split(":")
    with socket.create_connection((host, int(port)), timeout=3) as conn:
        conn.sendall((msg + "\n").encode())
        with conn.makefile("r") as stream:
            return stream.readline().strip()


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()


@contextmanager
def cluster(size):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        ctrl = root / "sink.addr"
        sink = sp.Popen([NODE, "--mode", "sink", "--bind", "127.0.0.1:0",
                         "--control-file", ctrl, "--duration-sec", "24"],
                        cwd=root, stdout=sp.DEVNULL)
        stack.callback(stop, sink)
        deadline = time.monotonic() + 5
        while not ctrl.exists():
            if sink.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("sink unavailable")
            time.sleep(.01)
        addr = ctrl.read_text().split()[1]
        sockets = {}
        endpoints = {}
        for i in range(1, size + 1):
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind(("127.0.0.1", 0))
            sockets[i] = sock
            endpoints[i] = "127.0.0.1:" + str(sock.getsockname()[1])

        def start(i, *extra):
            peers = []
            for j, endpoint in endpoints.items():
                if i != j:
                    peers.extend(["--peer", str(j) + ":" + endpoint])
            sockets[i].close()
            child = sp.Popen([NODE, "--mode", "node", "--node-id", str(i),
                              "--bind", endpoints[i], *peers, "--sink", addr,
                              "--storage", root / str(i), "--stats-out", root / f"{i}.stats",
                              *extra], cwd=root, stdout=sp.DEVNULL)
            stack.callback(stop, child)
            return child

        yield root, addr, start


def stats(root, i):
    return dict(line.split("=", 1) for line in (root / f"{i}.stats").read_text().splitlines())


def observer():
    with cluster(2) as (root, addr, start):
        for i in (1, 2):
            sp.run([BUILD / "data", root / str(i), str(i)], check=True)
        reply = query(addr, "REVOKE 7 1 701 20 1000 1 2 65538 20 20000")
        if not reply.startswith("OK 0 ") or query(addr, "ADVANCE_GC 30 65538") != "OK 0":
            raise RuntimeError("failed to seed the sink")
        peer = start(2, "--duration-sec", "3")
        time.sleep(.1)
        local = start(1, "--duration-sec", "2")
        print("observer local_exit=", local.wait(timeout=7), "peer_exit=", peer.wait(timeout=6),
              "keys=", query(addr, "SETTLED_KEYS"), flush=True)
        if (root / "1.stats").exists():
            fields = stats(root, 1)
            print({k: fields[k] for k in ("started_as_cold_observer", "observer_bootstrap_completed",
                                         "observer_writes_blocked", "local_executed")}, flush=True)


def quota(limit):
    with cluster(3) as (root, addr, start):
        begin = time.monotonic()
        nodes = [start(i, "--c-max", str(limit), "--delay-ms", "400", "--bucket-ms", "120",
                       "--tasks", "6", "--entities", "6", "--revoke-pct", "0",
                       "--duration-sec", "10", "--bootstrap-initial") for i in (1, 2, 3)]
        samples = []
        for sec in (2, 5, 9):
            time.sleep(max(0, begin + sec - time.monotonic()))
            st = dict(entry.split("=", 1) for entry in query(addr, "STATS").split()[1:])
            samples.append((sec, int(st["unique_settled"]), int(st["gc_watermark"])))
        for node in nodes:
            if node.wait(timeout=7) != 0:
                raise RuntimeError("node failed, rerun this observation")
        results = [stats(root, i) for i in (1, 2, 3)]
        keys = ("tasks_injected", "local_executed", "unsettled_tasks", "udp_rx_frames",
                "udp_dropped_sim", "udp_auth_failures", "peers_fenced", "permits_conserved_total")
        print("quota", limit, samples, {k: [int(s[k]) for s in results] for k in keys}, flush=True)


if __name__ == "__main__":
    observer()
    for capacity in (1, 2, 3, 16):
        quota(capacity)
