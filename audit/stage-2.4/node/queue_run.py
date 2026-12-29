import socket, subprocess, sys
socks = [socket.socket() for _ in range(2)]
for s in socks:
    s.bind(('127.0.0.1', 0))
eps = ['127.0.0.1:' + str(s.getsockname()[1]) for s in socks]
for s in socks:
    s.close()
subprocess.run([sys.argv[1], *eps], check=True, timeout=25)
