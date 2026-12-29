from mesh import exe, tempfile, sp, Path, socket, contextlib, time

def sample(p):
    proc = Path('/proc') / str(p.pid)
    return [len(list((proc / 'fd').iterdir())), int((proc / 'status').read_text().split('VmRSS:')[1].split()[0])]
with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as stack:
    w = Path(d)

    def start(*args):
        p = sp.Popen([exe, *map(str, args)], cwd=w, stdout=sp.PIPE, stderr=sp.PIPE, text=True)

        def end():
            if p.poll() is None:
                p.terminate()
            p.wait(3)
        stack.callback(end)
        return p
    sink = start('--mode', 'sink', '--bind', '127.0.0.1:0', '--control-file', 'addr', '--duration-sec', 45)
    for _ in range(250):
        if (w / 'addr').exists():
            break
        time.sleep(0.01)
    addr = (w / 'addr').read_text().split()[1]
    ports = [socket.socket() for i in range(2)]
    for s in ports:
        s.bind(('127.0.0.1', 0))
    eps = ['127.0.0.1:' + str(s.getsockname()[1]) for s in ports]
    for s in ports:
        s.close()

    def node(i):
        return start('--mode', 'node', '--node-id', i, '--bind', eps[i - 1], '--peer', str(3 - i) + ':' + eps[2 - i], '--sink', addr, '--transport', 'tcp', '--in-memory', '--duration-sec', 40, '--delay-ms', 60000, *(['--tasks', 1500, '--entities', 1500, '--bootstrap-initial'] if i == 1 else []))
    a = node(1)
    time.sleep(0.3)
    for k in range(10):
        b = node(2)
        time.sleep(1.04)
        print('cycle', k + 1, 'survivor [fd,rss_KiB]', sample(a), 'peer', sample(b), flush=True)
        if k == 9:
            b.terminate()
            msg, err = b.communicate(timeout=4)
            print('peer exit', b.returncode, *(x for x in msg.splitlines() if x.split('=')[0] in {'unsettled_tasks', 'observer_bootstrap_completed', 'udp_replays', 'udp_auth_failures'}), err)
        else:
            b.kill()
            b.wait()
            time.sleep(0.07)
    a.terminate()
    msg, err = a.communicate(timeout=4)
    print('node exit', a.returncode, *(x for x in msg.splitlines() if x.split('=')[0] in {'udp_replays', 'udp_auth_failures', 'recovery_sync_req_rx', 'peers_fenced'}), err)
