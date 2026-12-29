"""Local, short-lived pairs of the unmodified example binary. Only child processes use loopback."""
from pathlib import Path
import subprocess as sp, tempfile, time, socket, sys, concurrent.futures, contextlib
exe = Path(sys.argv[1]).resolve()

def q(addr, cmd='STATS'):
    h, p = addr.split(':')
    with socket.create_connection((h, int(p)), timeout=4) as sock:
        sock.sendall((cmd + '\n').encode())
        data = sock.makefile('rb').readline().decode().split()
        if cmd == 'STATS':
            return {k: int(v) for k, v in (item.split('=') for item in data[1:])}
        return data

def run(spec):
    mode, transport, mtu, count = spec
    with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as stack:
        w = Path(d)

        def start(*args):
            p = sp.Popen([exe, *map(str, args)], cwd=w, stdout=sp.PIPE, stderr=sp.PIPE, text=True)

            def end():
                if p.poll() is None:
                    p.terminate()
                p.wait(5)
            stack.callback(end)
            return p

        def finish(p):
            if p.poll() is None:
                p.terminate()
            o, e = p.communicate(timeout=8)
            if p.returncode != 0:
                return dict(rc=p.returncode, error=e[-200:])
            stats = dict((l.split('=') for l in o.splitlines() if '=' in l))
            return {k: int(stats[k]) for k in 'tasks_injected local_executed unsettled_tasks active_cursors peers_fenced observer_bootstrap_completed observer_bootstrap_ms recovery_sync_req_tx recovery_sync_snap_rx udp_rx_frames udp_replays udp_auth_failures'.split()}
        sink = start('--mode', 'sink', '--bind', '127.0.0.1:0', '--control-file', 'addr', '--duration-sec', 32)
        for _ in range(200):
            if (w / 'addr').exists():
                break
            time.sleep(0.01)
        addr = (w / 'addr').read_text().split()[1]
        ports = [socket.socket(socket.AF_INET, socket.SOCK_STREAM if transport == 'tcp' else socket.SOCK_DGRAM) for _ in (1, 2)]
        for sock in ports:
            sock.bind(('127.0.0.1', 0))
        eps = ['127.0.0.1:' + str(sock.getsockname()[1]) for sock in ports]
        for sock in ports:
            sock.close()

        def node(idx, tasks, delay, boot=True, offset=0):
            return start('--mode', 'node', '--node-id', idx, '--bind', eps[idx - 1], '--peer', str(3 - idx) + ':' + eps[2 - idx], '--sink', addr, '--c-max', 2, '--transport', transport, '--mtu', mtu, '--in-memory', '--tasks', tasks, '--entities', tasks or 1, '--entity-offset', offset, '--delay-ms', delay, '--duration-sec', 26, *(['--bootstrap-initial'] if boot else []))
        if mode == 'cold':
            a = node(1, count, 60000)
            time.sleep(0.46)
            b = node(2, 0, 400, False)
            time.sleep(3.4)
            return (spec, finish(b), finish(a))
        if mode == 'restart':
            a = node(1, count, 1200)
            b = node(2, count, 1200)
            time.sleep(0.82)
            b.kill()
            b.wait()
            time.sleep(4.9)
            intermediate = q(addr)['unique_settled']
            b2 = node(2, 12, 400, False, 1)
            time.sleep(3.1)
            final = q(addr)
            keys = q(addr, 'SETTLED_KEYS')
            expected = {str(i * 1000000 + j) + ':1' for i in (1, 2) for j in range(1, count + 1)} | {str(2010000 + j) + ':1' for j in range(1, 13)}
            return (spec, intermediate, final, set(keys[2:]) == expected, finish(b2), finish(a))
if __name__ == '__main__':
    specs = [('restart', t, 1200, 28) for t in ('tcp', 'udp')] + [('cold', t, mtu, 1500) for mtu in [216, 1200, 65536, 60000] for t in ['tcp', 'udp']]
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for z in pool.map(run, specs):
            print(z, flush=True)
