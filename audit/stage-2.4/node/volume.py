from mesh import run, concurrent
specs = [('cold', t, mtu, n) for t, mtu, n in [('tcp', 1200, 32000), ('tcp', 216, 32000), ('udp', 65507, 1500), ('udp', 65508, 1500)]]
with concurrent.futures.ThreadPoolExecutor(4) as pool:
    for z in pool.map(run, specs):
        print(z, flush=True)
