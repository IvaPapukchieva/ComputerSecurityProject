"""
Run a small malformed-SSH-input and recovery check against a local target.
Start the target using its README first, then run:
    python tests/p1/robustness_check.py --host 127.0.0.1 --port 2222
"""

import argparse
import socket

LEAK_MARKERS = (
    b"traceback", b"exception", b"c:\\", b"/home/", b"/users/",
    b"password=", b"private key", b"secret",
)


def read_banner(connection: socket.socket, timeout: float) -> bool:
    connection.settimeout(timeout)
    banner = bytearray()
    try:
        while len(banner) < 256:
            chunk = connection.recv(1)
            if not chunk:
                return False
            if chunk == b"\n":
                break
            if chunk != b"\r":
                banner.extend(chunk)
    except OSError:
        return False
    return banner.startswith((b"SSH-2.0-", b"SSH-1.99-"))


def probe(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout) as connection:
            return read_banner(connection, timeout)
    except OSError:
        return False


def malformed_connection(host: str, port: int, timeout: float) -> tuple[bool, bytes]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as connection:
            if not read_banner(connection, timeout):
                return False, b""
            connection.sendall(b"SSH-9.9-malformed\r\n")
            connection.settimeout(timeout)
            response = bytearray()
            while len(response) < 256:
                chunk = connection.recv(256 - len(response))
                if not chunk:
                    return True, bytes(response)
                response.extend(chunk)
            return False, bytes(response)
    except (ConnectionError, OSError, TimeoutError):
        # Closing the malformed session is acceptable; a timeout is not.
        return False, b""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", help="host where the target is listening")
    parser.add_argument("--port", type=int, default=2222, help="target SSH port")
    parser.add_argument("--timeout", type=float, default=3.0, help="connection/read timeout in seconds")
    parser.add_argument("--attempts", type=int, default=3, choices=range(1, 6),
                        help="number of bounded malformed-input/recovery rounds (1-5)")
    args = parser.parse_args()

    for attempt in range(1, args.attempts + 1):
        rejected, response = malformed_connection(args.host, args.port, args.timeout)
        possible_leak = any(marker in response.lower() for marker in LEAK_MARKERS)
        recovered = probe(args.host, args.port, args.timeout)
        print(f"Round {attempt}: malformed session closed={rejected}; response bytes={len(response)}; "
              f"verbose-path/error markers={possible_leak}; service recovered={recovered}")
        if not rejected or possible_leak or not recovered:
            return 1
    print("PASS: bounded malformed-input checks completed and the service remained reachable.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
