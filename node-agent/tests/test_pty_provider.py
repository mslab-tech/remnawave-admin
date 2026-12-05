"""PTY SIGCHLD handling must not reap asyncio-managed subprocesses."""
import subprocess
import sys
from pathlib import Path


def test_pty_sigchld_handler_does_not_reap_asyncio_children():
    script = """
import asyncio
from src import pty_provider

async def main():
    for _ in range(10):
        proc = await asyncio.create_subprocess_shell(
            "printf probe",
            stdout=asyncio.subprocess.PIPE,
        )
        output, _ = await proc.communicate()
        assert output == b"probe"
        assert proc.returncode == 0, proc.returncode

asyncio.run(main())
"""
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )

    assert result.returncode == 0, result.stderr