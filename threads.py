from concurrent.futures import ThreadPoolExecutor


def run_in_parallel(scan_function, target, ports, max_workers=20):
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        results = executor.map(lambda port: scan_function(target, port), ports)
        return list(zip(ports, results))
