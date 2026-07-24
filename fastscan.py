import argparse
import asyncio
import ipaddress
import socket
import sys
import time
from dataclasses import dataclass, field
from typing import Optional

COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 443: "https", 445: "microsoft-ds", 993: "imaps", 995: "pop3s",
    1723: "pptp", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 8080: "http-proxy", 8443: "https-alt",
    27017: "mongodb",
}


@dataclass
class ScanResult:
    host: str
    port: int
    open: bool
    banner: Optional[str] = None
    latency_ms: float = 0.0
    
    
def parse_ports(port_spec: str) -> list[int]:
    """Parse '80', '1-1000', '22,80,443', or '1-100,443,8080' into a sorted list."""
    ports: set[int] = set()
    for chunk in port_spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start, end = chunk.split("-", 1)
            start_i, end_i = int(start), int(end)
            if start_i > end_i:
                start_i, end_i = end_i, start_i
            ports.update(range(start_i, end_i + 1))
        else:
            ports.add(int(chunk))
    return sorted(p for p in ports if 0 < p <=65535)

def expand_targets(target_spec: str) -> list[str]:
    """Expand a single host, IP, or CIDR range into a list of host strings."""
    try:
       network = ipaddress.ip_network(target_spec, strict=False)
       if network.num_addresses > 1:
            return [str(ip) for ip in network.hosts()]
       return [str(network.network_address)]
    except ValueError:
        # Not an IP/CIDR - treat as hostname
        return [target_spec]


async def grab_banner(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                       port: int, timeout: float) -> Optional[str]:
    """Best-effort banner grab. Sends a minimal probe for known text protocols."""
    try:
        if port in (80, 8080, 8000, 8888):
            writer.write(b"HEAD / HTTP/1.0\r\n\r\n")
            await writer.drain()
        data = await asyncio.wait_for(reader.read(256), timeout=timeout)
        if data:
            return data.decode(errors="replace").strip().replace("\r\n", " | ")[:200]
    except (asyncio.TimeoutError, ConnectionError, OSError):
        pass
    return None


async def scan_port(host: str, port: int, timeout: float, want_banner: bool,
                     sem: asyncio.Semaphore) -> ScanResult:
    async with sem:
        start = time.monotonic()
        try:
            conn = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(conn, timeout=timeout)
            latency = (time.monotonic() - start) * 1000
            banner = None
            if want_banner:
                banner = await grab_banner(reader, writer, port, timeout)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return ScanResult(host, port, True, banner, latency)
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            return ScanResult(host, port, False)


async def scan_host(host: str, ports: list[int], timeout: float, concurrency: int,
                     want_banner: bool) -> list[ScanResult]:
    sem = asyncio.Semaphore(concurrency)
    tasks = [scan_port(host, p, timeout, want_banner, sem) for p in ports]
    results = []
    for coro in asyncio.as_completed(tasks):
        results.append(await coro)
    return sorted(results, key=lambda r: r.port)


async def main_async(args) -> int:
    ports = parse_ports(args.ports)
    hosts = []
    for spec in args.targets:
        hosts.extend(expand_targets(spec))

    print(f"Starting fastscan on {len(hosts)} host(s), {len(ports)} port(s), "
          f"concurrency={args.concurrency}, timeout={args.timeout}s\n")

    total_start = time.monotonic()
    any_open = False

    for host in hosts:
        try:
            resolved = socket.gethostbyname(host)
        except socket.gaierror:
            print(f"[!] Could not resolve {host}, skipping")
            continue

        host_start = time.monotonic()
        results = await scan_host(host, ports, args.timeout, args.concurrency, args.banners)
        elapsed = time.monotonic() - host_start

        open_results = [r for r in results if r.open]
        print(f"=== {host} ({resolved}) — {len(open_results)} open / {len(ports)} scanned "
              f"in {elapsed:.2f}s ===")

        if open_results:
            any_open = True
            for r in open_results:
                service = COMMON_PORTS.get(r.port, "unknown")
                line = f"  {r.port:>6}/tcp  open  {service:<15} ({r.latency_ms:.1f} ms)"
                if r.banner:
                    line += f"  banner: {r.banner}"
                print(line)
        else:
            print("  (no open ports found)")
        print()

    total_elapsed = time.monotonic() - total_start
    print(f"Scan completed in {total_elapsed:.2f}s")
    return 0 if any_open else 1


def main():
    parser = argparse.ArgumentParser(
        description="fastscan.py — async TCP port scanner (authorized testing only)"
    )
    parser.add_argument("targets", nargs="+",
                         help="Host(s), IP(s), or CIDR range(s), e.g. 192.168.1.1 or 10.0.0.0/24")
    parser.add_argument("--ports", default="1-1024",
                         help="Ports to scan, e.g. '80', '1-1000', '22,80,443' (default: 1-1024)")
    parser.add_argument("--timeout", type=float, default=1.5,
                         help="Per-connection timeout in seconds (default: 1.5)")
    parser.add_argument("--concurrency", type=int, default=500,
                         help="Max concurrent connection attempts (default: 500)")
    parser.add_argument("--banners", action="store_true",
                         help="Attempt to grab service banners on open ports")
    args = parser.parse_args()

    try:
        return asyncio.run(main_async(args))
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130


if __name__ == "__main__":
    sys.exit(main())