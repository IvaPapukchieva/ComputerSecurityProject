"""Part A.2, parametrized across all five assigned peer submissions."""

import asyncio

import asyncssh
import pytest

from peer_client import remote_error


@pytest.mark.parametrize("size", [0, 1, 32767, 32768, 32769, 65535, 65536, 65537, 262145])
def test_upload_download_exact_bytes(peer, size):
    payload = (bytes(range(256)) * ((size + 255) // 256))[:size]
    source, destination = peer.root / "input", peer.root / "output"
    source.write_bytes(payload)

    async def scenario(client):
        path = peer.work + "/roundtrip.bin"
        await client.upload(source, path)
        assert (await client.stat(path))["size"] == size
        await client.download(path, destination)
        assert destination.read_bytes() == payload, "Downloaded bytes differ"
        assert peer.local(path).read_bytes() == payload, "Upload differs on server"

    peer.run(scenario)


@pytest.mark.parametrize("name", ["with spaces.txt", "café-文件.txt", "a" * 255])
def test_filename_boundaries(peer, name):
    source, destination = peer.root / "input", peer.root / "output"
    source.write_bytes(b"filename roundtrip\r\n")

    async def scenario(client):
        path = peer.work + "/" + name
        await client.upload(source, path)
        assert name in await client.listdir(peer.work)
        await client.download(path, destination)
        assert destination.read_bytes() == source.read_bytes()

    peer.run(scenario)


def test_mkdir_empty_listing_and_deep_paths(peer):
    async def scenario(client):
        path = peer.work
        for depth in range(16):
            path += f"/level{depth}"
            await client.mkdir(path)
            await client.stat(path)
            assert peer.local(path).is_dir()
        assert set(await client.listdir(path)) <= {".", ".."}
        source, destination = peer.root / "input", peer.root / "output"
        source.write_bytes(b"deep path content")
        await client.upload(source, path + "/leaf.txt")
        await client.download(path + "/leaf.txt", destination)
        assert destination.read_bytes() == source.read_bytes()

    peer.run(scenario)


def test_large_directory_listing_complete_without_duplicates(peer):
    folder = peer.local(peer.work + "/listing")
    folder.mkdir()
    expected = {f"entry-{i:03}.txt" for i in range(135)}
    for name in expected:
        (folder / name).write_bytes(b"listing fixture")

    async def scenario(client):
        names = [n for n in await client.listdir(peer.work + "/listing") if n not in {".", ".."}]
        assert len(names) == len(set(names)), "Duplicate entries across READDIR batches"
        assert set(names) == expected
        assert set(await client.listdir(peer.work + "/listing")) >= expected

    peer.run(scenario)


def test_overwrite_truncates_remote_and_replaces_local(peer):
    source, destination = peer.root / "input", peer.root / "output"

    async def scenario(client):
        for content in (b"long content" * 10000, b"short", b""):
            source.write_bytes(content)
            destination.write_bytes(b"previous local content")
            path = peer.work + "/overwrite"
            await client.upload(source, path)
            await client.download(path, destination)
            assert destination.read_bytes() == content
            assert (await client.stat(path))["size"] == len(content)

    peer.run(scenario)


@pytest.mark.parametrize("operation", ["missing-stat", "missing-get", "missing-parent", "duplicate-mkdir", "long-name"])
def test_helpful_errors_and_session_recovery(peer, operation):
    destination = peer.root / "download"
    destination.write_bytes(b"preserve local content")

    async def scenario(client):
        # Some implementations authorize before checking existence. These two
        # operations can therefore return permission denied without a defect.
        codes = {"missing-stat": (2,), "missing-get": (2,),
                 "missing-parent": (2, 3), "duplicate-mkdir": (3, 4), "long-name": (4,)}
        with remote_error(*codes[operation]):
            if operation == "missing-stat":
                await client.stat(peer.work + "/absent")
            elif operation == "missing-get":
                await client.download(peer.work + "/absent", destination)
            elif operation == "missing-parent":
                await client.mkdir(peer.work + "/absent/child")
            elif operation == "duplicate-mkdir":
                await client.mkdir(peer.work)
            else:
                await client.mkdir(peer.work + "/" + "x" * 256)
        assert destination.read_bytes() == b"preserve local content"
        await client.download(peer.work + "/p2-baseline.txt", peer.root / "recovered")
        assert (peer.root / "recovered").read_bytes() == peer.local(peer.work + "/p2-baseline.txt").read_bytes()

    peer.run(scenario)


@pytest.mark.parametrize("identity", ["primary", "second"])
def test_distinct_users_reconnect_and_read_expected_content(peer, identity):
    user = peer.profile["user" if identity == "primary" else "second"]
    directory = peer.work if identity == "primary" else peer.profile["second_dir"]

    async def scenario(client):
        destination = peer.root / "download"
        await client.download(directory + "/p2-baseline.txt", destination)
        assert destination.read_bytes() == peer.local(directory + "/p2-baseline.txt").read_bytes()

    peer.run(scenario, user=user)
    peer.run(scenario, user=user)


@pytest.mark.parametrize("operation", ["read", "write", "stat"])
def test_provided_client_rejects_unauthorized_access(peer, operation):
    # Group 7 allows MAC write-up and grants analyst group writes under
    # /projects/confidential. Its /admin path actually denies this user's write.
    path = peer.profile.get("protected_write", peer.profile["protected"]) if operation == "write" else peer.profile["protected"]
    original = peer.local(path).read_bytes()
    source = peer.root / "input"
    source.write_bytes(b"unauthorized edit")

    async def scenario(client):
        with remote_error(3):
            if operation == "read":
                await client.download(path, peer.root / "leak")
            elif operation == "write":
                await client.upload(source, path)
            else:
                await client.stat(path)
        assert peer.local(path).read_bytes() == original
        assert not (peer.root / "leak").exists()
        await client.stat(peer.profile["attack_dir"] + "/p2-baseline.txt")

    peer.run(scenario, user=peer.profile["attacker"])


def test_standard_client_against_peer_server(peer):
    async def scenario(sftp):
        path = peer.work + "/standard-client.bin"
        payload = bytes(range(256)) * 300
        async with sftp.open(path, "wb") as remote:
            await remote.write(payload)
        async with sftp.open(path, "rb") as remote:
            assert await remote.read() == payload
        assert "standard-client.bin" in await sftp.listdir(peer.work)
        assert (await sftp.stat(path)).size == len(payload)

    peer.run(scenario, standard=True)


def test_peer_client_against_standard_server(peer):
    from conftest import PASSWORD

    class PasswordServer(asyncssh.SSHServer):
        def begin_auth(self, username):
            return True

        def password_auth_supported(self):
            return True

        def validate_password(self, username, password):
            return username == peer.profile["user"] and password == PASSWORD

    async def scenario():
        root = peer.root / "standard-server"
        root.mkdir()
        key = asyncssh.generate_private_key("ssh-ed25519")
        async with await asyncssh.listen(
            "127.0.0.1", 0, server_factory=PasswordServer, server_host_keys=[key],
            sftp_factory=lambda channel: asyncssh.SFTPServer(channel, chroot=str(root)),
        ) as listener:
            port = listener.get_port()
            known_hosts = peer.root / "standard-known-hosts"
            known_hosts.write_text(f"[127.0.0.1]:{port} {key.export_public_key().decode()}")
            async with peer.session(port=port, known_hosts=known_hosts) as client:
                source, destination = peer.root / "input", peer.root / "output"
                source.write_bytes(bytes(range(256)) * 300)
                await client.mkdir("/interop")
                await client.upload(source, "/interop/payload")
                await client.download("/interop/payload", destination)
                assert destination.read_bytes() == source.read_bytes()
                assert "payload" in await client.listdir("/interop")
                assert (await client.stat("/interop/payload"))["size"] == source.stat().st_size

    asyncio.run(asyncio.wait_for(scenario(), timeout=20))
