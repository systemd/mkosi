# SPDX-License-Identifier: LGPL-2.1-or-later

import os
import subprocess
from pathlib import Path

from mkosi.log import ANSI_ESCAPE_RE, tee_output


def test_ansi_escape_re() -> None:
    assert ANSI_ESCAPE_RE.sub(b"", b"\x1b[0;1;39mbold\x1b[0m plain") == b"bold plain"
    assert ANSI_ESCAPE_RE.sub(b"", b"\x1b]0;mkosi: title\x1b\\text") == b"text"


def test_tee_output(tmp_path: Path, capfd) -> None:  # type: ignore[no-untyped-def]
    log = tmp_path / "sub" / "mkosi.log"

    with tee_output(log):
        # pytest replaces sys.stdout and sys.stderr, so write to the file descriptors directly.
        os.write(2, b"from python\n")
        os.write(1, b"\x1b[31mcolored\x1b[0m\n")
        subprocess.run(["sh", "-c", "echo from child; echo child stderr >&2"], check=True)

    # Output written after the context manager exits must not end up in the log.
    os.write(2, b"after\n")

    content = log.read_text()
    assert "from python\n" in content
    assert "colored\n" in content
    assert "\x1b" not in content
    assert "from child\n" in content
    assert "child stderr\n" in content
    assert "after" not in content

    # Everything is still shown on the terminal.
    captured = capfd.readouterr()
    assert "from python" in captured.err
    assert "from child" in captured.err
    assert "after" in captured.err
