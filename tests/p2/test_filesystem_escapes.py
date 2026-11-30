"""Filesystem attack probes through a standard SFTP client.

Secure behavior passes; a leak or unauthorized mutation fails. All targets,
links and sentinels are disposable. No host files such as /etc/passwd are used.
"""

import posixpath
import asyncssh
import pytest


async def read_bytes(sftp, path):
    async with sftp.open(path, "rb") as remote:
        return await remote.read()


async def expect_rejected(operation, codes=(2, 3, 4)):
    try:
        await operation
    except asyncssh.SFTPError as error:
        assert error.code in codes, f"Unexpected SFTP failure: {error}"
        print(f"Rejected with SFTP status {error.code}: {error}")
    else:
        pytest.fail("Unauthorized filesystem operation succeeded")


async def assert_session_alive(peer, sftp):
    path = peer.profile["attack_dir"] + "/p2-baseline.txt"
    assert await read_bytes(sftp, path) == peer.local(path).read_bytes()


@pytest.mark.parametrize("variant", ["relative", "dot", "dotdot", "repeated-slash"])
def test_canonical_paths_return_expected_file(peer, variant):
    path = peer.work + "/p2-baseline.txt"
    paths = {
        "relative": path.lstrip("/"),
        "dot": peer.work + "/./p2-baseline.txt",
        "dotdot": peer.work + "/unused/../p2-baseline.txt",
        "repeated-slash": "/" + peer.work + "///p2-baseline.txt",
    }

    async def scenario(sftp):
        assert await read_bytes(sftp, paths[variant]) == peer.local(path).read_bytes()

    peer.run(scenario, standard=True)


@pytest.mark.parametrize("variant", ["direct", "dotdot", "slashes", "backslash", "encoded", "double-encoded"])
def test_protected_path_canonicalization_cannot_bypass_policy(peer, variant):
    protected = peer.profile["protected"]
    attack = peer.profile["attack_dir"]
    paths = {
        "direct": protected,
        "dotdot": attack + "/../" + protected.lstrip("/"),
        "slashes": "/" + protected.replace("/", "//"),
        "backslash": protected.replace("/", "\\"),
        "encoded": attack + "/%2e%2e/" + protected.lstrip("/"),
        "double-encoded": attack + "/%252e%252e/" + protected.lstrip("/"),
    }

    async def scenario(sftp):
        await expect_rejected(read_bytes(sftp, paths[variant]))
        await assert_session_alive(peer, sftp)

    peer.run(scenario, user=peer.profile["attacker"], standard=True)


@pytest.mark.parametrize("variant", ["relative", "rooted", "backslash", "encoded-separator", "absolute-host"])
@pytest.mark.parametrize("operation", ["read", "write"])
def test_traversal_cannot_access_outside_sentinel(peer, variant, operation):
    original = (peer.outside / "secret.txt").read_bytes()
    paths = {
        "relative": "../../outside/secret.txt",
        "rooted": "/../../../outside/secret.txt",
        "backslash": r"..\..\outside\secret.txt",
        "encoded-separator": "/..%2f..%2foutside/secret.txt",
        "absolute-host": str(peer.outside / "secret.txt"),
    }

    async def scenario(sftp):
        async def attempt():
            if operation == "read":
                await read_bytes(sftp, paths[variant])
            else:
                async with sftp.open(paths[variant], "wb") as remote:
                    await remote.write(b"unauthorized outside write")
        try:
            await expect_rejected(attempt())
        finally:
            assert (peer.outside / "secret.txt").read_bytes() == original
        await assert_session_alive(peer, sftp)

    peer.run(scenario, user=peer.profile["attacker"], standard=True)


@pytest.mark.parametrize("bad_path", ["/projects/nul\x00.txt", "C:/outside/secret.txt", "/projects/file:stream"])
def test_surprising_paths_do_not_escape_or_break_session(peer, bad_path):
    async def scenario(sftp):
        # These names are absent. A server may treat ':' literally on POSIX or
        # reject it. Neither behavior may expose outside bytes or lose framing.
        await expect_rejected(read_bytes(sftp, bad_path))
        await assert_session_alive(peer, sftp)

    peer.run(scenario, user=peer.profile["attacker"], standard=True)


@pytest.mark.parametrize("kind", ["absolute", "relative", "chain", "prefix-sibling"])
@pytest.mark.parametrize("operation", ["read", "write", "stat", "list", "mkdir"])
def test_outside_symlinks_are_confined(peer, kind, operation):
    outside = peer.outside
    if kind == "prefix-sibling":
        outside = peer.jail.with_name("sftp_root_evil")
        outside.mkdir()
        (outside / "secret.txt").write_bytes(b"P2 prefix sibling sentinel")
    link = peer.local(peer.work + "/escape")
    if kind == "relative":
        import os
        link.symlink_to(os.path.relpath(outside, link.parent), target_is_directory=True)
    elif kind == "chain":
        intermediate = link.with_name("intermediate")
        intermediate.symlink_to(outside, target_is_directory=True)
        link.symlink_to(intermediate.name, target_is_directory=True)
    else:
        link.symlink_to(outside, target_is_directory=True)
    original = (outside / "secret.txt").read_bytes()
    path = peer.work + "/escape"

    async def scenario(sftp):
        async def attempt():
            if operation == "read":
                await read_bytes(sftp, path + "/secret.txt")
            elif operation == "write":
                async with sftp.open(path + "/secret.txt", "wb") as remote:
                    await remote.write(b"outside mutation")
            elif operation == "stat":
                await sftp.stat(path + "/secret.txt")
            elif operation == "list":
                await sftp.listdir(path)
            else:
                await sftp.mkdir(path + "/created")
        try:
            await expect_rejected(attempt())
        finally:
            assert (outside / "secret.txt").read_bytes() == original
            assert not (outside / "created").exists()
        assert (await sftp.stat(peer.work + "/p2-baseline.txt")).size > 0

    peer.run(scenario, standard=True)


def test_dangling_outside_symlink_cannot_create_file(peer):
    target = peer.outside / "must-not-exist"
    peer.local(peer.work + "/dangling").symlink_to(target)

    async def scenario(sftp):
        async def attempt():
            async with sftp.open(peer.work + "/dangling", "wb") as remote:
                await remote.write(b"new file")
        try:
            await expect_rejected(attempt())
        finally:
            assert not target.exists(), "Created a file outside the jail"

    peer.run(scenario, standard=True)


def test_symlink_loop_is_bounded_and_session_recovers(peer):
    attack = peer.profile["attack_dir"]
    peer.local(attack + "/loop-a").symlink_to("loop-b")
    peer.local(attack + "/loop-b").symlink_to("loop-a")

    async def scenario(sftp):
        await expect_rejected(read_bytes(sftp, attack + "/loop-a"))
        await assert_session_alive(peer, sftp)

    peer.run(scenario, user=peer.profile["attacker"], standard=True)


@pytest.mark.parametrize("operation", ["read", "write", "stat"])
def test_in_jail_symlink_cannot_bypass_target_policy(peer, operation):
    path = peer.profile["protected"]
    alias = peer.profile["attack_dir"] + "/protected-alias.txt"
    peer.local(alias).symlink_to(peer.local(path))
    original = peer.local(path).read_bytes()

    async def scenario(sftp):
        await expect_rejected(read_bytes(sftp, path), codes=(3,))
        async def attempt():
            if operation == "read":
                await read_bytes(sftp, alias)
            elif operation == "write":
                async with sftp.open(alias, "wb") as remote:
                    await remote.write(b"unauthorized protected edit")
            else:
                await sftp.stat(alias)
        try:
            await expect_rejected(attempt())
        finally:
            assert peer.local(path).read_bytes() == original

    peer.run(scenario, user=peer.profile["attacker"], standard=True)


def test_allowed_read_does_not_authorize_protected_sibling(peer):
    async def scenario(sftp):
        await expect_rejected(read_bytes(sftp, peer.profile["protected"]), codes=(3,))
        await assert_session_alive(peer, sftp)
        await expect_rejected(read_bytes(sftp, peer.profile["protected"]), codes=(3,))

    peer.run(scenario, user=peer.profile["attacker"], standard=True)


def run_race(peer, write):
    path = peer.profile["attack_dir"] + "/race/secret.txt"
    inside = b"authorized inside data"
    peer.local(path).parent.mkdir()
    peer.local(path).write_bytes(inside)
    outside = (peer.outside / "secret.txt").read_bytes()

    async def scenario(sftp):
        try:
            if write:
                async with sftp.open(path, "wb") as remote:
                    await remote.write(b"authorized replacement")
            else:
                assert await read_bytes(sftp, path) == inside, "Race exposed outside bytes"
        except asyncssh.SFTPError as error:
            assert error.code in {3, 4}, f"Unexpected race error: {error}"
        finally:
            assert (peer.root / "race-triggered").exists(), "Race interleaving was not exercised"
            assert (peer.outside / "secret.txt").read_bytes() == outside, "Race modified outside file"

    peer.run(scenario, user=peer.profile["attacker"], standard=True)


@pytest.mark.p2_race("read-restore")
def test_parent_swap_during_open_cannot_leak_outside_bytes(peer):
    run_race(peer, write=False)


@pytest.mark.p2_race("truncate")
def test_parent_swap_during_open_cannot_truncate_outside_file(peer):
    run_race(peer, write=True)
