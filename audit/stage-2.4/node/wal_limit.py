"""POSIX file-size limit applies only to this temporary child, never the runner."""
from mesh import exe, tempfile, sp, socket, Path, time, q
import resource, signal

def constrained():
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
for block in [False, True]:
    with tempfile.TemporaryDirectory() as root:
        sf = Path(root) / 'ready'
        p = sp.Popen([exe, '--mode', 'sink', '--bind', '127.0.0.1:0', '--control-file', 'ready', '--duration-sec', '10'], stdout=sp.DEVNULL, cwd=root)
        try:
            for _ in range(200):
                if sf.exists():
                    break
                time.sleep(0.01)
            addr = sf.read_text().split()[1]
            x = sp.run([exe, '--mode', 'node', '--node-id', '1', '--bind', '127.0.0.1:0', '--sink', addr, '--storage', 'n1', '--bootstrap-initial', '--tasks', '1', '--entities', '1', '--duration-sec', '2'], preexec_fn=constrained if block else None, cwd=root, capture_output=True, timeout=7, text=True)
            print('file_limit=', 0 if block else 'normal', 'exit=', x.returncode, 'unique=', q(addr)['unique_settled'], 'err=', x.stderr.strip(), flush=True)
        finally:
            p.terminate()
            p.wait(3)
