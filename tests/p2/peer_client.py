"""Thin API adapters: transfers and packet parsing stay in the provided clients.

Groups 2 and 11 print some results instead of returning them. Capture those
results for assertions; never replace their operations with a reference client.
"""

from contextlib import contextmanager, redirect_stdout
import importlib.util
import io
import re
import sys


@contextmanager
def remote_error(*codes):
    """Accept only a recognized remote status, never a timeout or crash."""
    try:
        yield
    except Exception as error:
        code = getattr(error, "code", None)
        text = str(error).lower()
        match = re.search(r"status (\d+)", text)
        if code is None and match:
            code = int(match.group(1))
        if code is None:
            for label, value in (("permission denied", 3), ("no such file", 2), ("failure", 4)):
                if label in text:
                    code = value
                    break
        assert code in codes, f"Expected remote status {codes}, got {type(error).__name__}: {error}"
        assert text.strip()
        print(f"Expected rejection: {type(error).__name__}: {error}")
    else:
        raise AssertionError(f"Operation unexpectedly succeeded; expected remote status {codes}")


class ProvidedClient:
    @classmethod
    async def create(cls, group, root, conn):
        spec = importlib.util.spec_from_file_location(f"p2_client_{group}", root / "client/client.py")
        module = importlib.util.module_from_spec(spec)
        sys.path.insert(0, str(root))
        try:
            spec.loader.exec_module(module)
        finally:
            sys.path.remove(str(root))
        obj = cls()
        obj.group, obj.module = group, module
        if group == 5:
            channel, session = await conn.create_session(module.SFTPClientSession, subsystem="sftp")
            obj.client = module.SFTPClient(channel, session)
            await obj.client.init()
        else:
            writer, reader, _ = await conn.open_session(subsystem="sftp", encoding=None)
            obj.reader, obj.writer = reader, writer
            if group == 2:
                obj.client = module.SFTPClient(writer, reader)
                await obj.client.initialize()
            elif group == 7:
                obj.client = module.SFTP(reader, writer)
                await obj.client.init()
            elif group == 10:
                obj.client = module.Client(reader, writer)
                await obj.client.initialize()
            else:
                await module.init_sftp(reader, writer)
        return obj

    async def download(self, remote, local):
        if self.group == 11:
            return await self.module.cmd_get(self.reader, self.writer, [remote, str(local)])
        return await self.client.get(remote, str(local))

    async def upload(self, local, remote):
        if self.group == 11:
            return await self.module.cmd_put(self.reader, self.writer, [str(local), remote])
        return await self.client.put(str(local), remote)

    async def mkdir(self, path):
        if self.group == 11:
            return await self.module.cmd_mkdir(self.reader, self.writer, [path])
        return await self.client.mkdir(path)

    async def stat(self, path):
        if self.group == 11:
            return await self.module.get_attrs(self.reader, self.writer, path)
        if self.group == 2:
            output = io.StringIO()
            with redirect_stdout(output):
                await self.client.stat(path)
            text = output.getvalue()
            print(text, end="")
            return {name: int(value) for name, value in re.findall(r"(\w+)=(\d+)", text)}
        return await self.client.stat(path)

    async def listdir(self, path):
        if self.group in {2, 11}:
            output = io.StringIO()
            with redirect_stdout(output):
                if self.group == 2:
                    await self.client.ls(path)
                else:
                    await self.module.cmd_ls(self.reader, self.writer, [path])
            text = output.getvalue()
            print(text, end="")
            if self.group == 2:
                return text.splitlines()
            # mode, size, YYYY-MM-DD HH:MM, then the complete filename.
            return [line.split(maxsplit=4)[-1] for line in text.splitlines()]
        if self.group == 7:
            return [entry[0] for entry in await self.client.listdir(path)]
        entries = await self.client.ls(path)
        return [entry["filename"] if self.group == 5 else entry[0] for entry in entries]
