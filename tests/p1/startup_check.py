"""
Check that a running SFTP submission accepts SSH and identifies its protocol.
Start the target using its README first, then run:
    python tests/p1/startup_check.py --host 127.0.0.1 --port 2222
"""

import argparse
import socket


def check_ssh_banner(host: str, port: int, timeout: float) -> bool:
    """Return true when the endpoint returns a valid SSH protocol banner."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as connection:
            connection.settimeout(timeout)
            banner = bytearray()
            while len(banner) < 256:
                chunk = connection.recv(1)
                if not chunk:
                    break
                if chunk == b"\n":
                    break
                if chunk != b"\r":
                    banner.extend(chunk)
            return banner.startswith((b"SSH-2.0-", b"SSH-1.99-"))
    except OSError:
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", help="host where the target is listening")
    parser.add_argument("--port", type=int, default=2222, help="target SSH port")
    parser.add_argument("--timeout", type=float, default=3.0, help="connection/read timeout in seconds")
    args = parser.parse_args()

    if check_ssh_banner(args.host, args.port, args.timeout):
        print(f"PASS: SSH service responded at {args.host}:{args.port}.")
        return 0
    print(f"FAIL: no valid SSH banner at {args.host}:{args.port}.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
