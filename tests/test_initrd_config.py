# SPDX-License-Identifier: LGPL-2.1-or-later

from pathlib import Path

import pytest

import mkosi.resources
from mkosi.config import OutputFormat, parse_config
from mkosi.context import Context
from mkosi.initrd import initrd_finalize, populate_sandbox_tree, strip_extension
from mkosi.installer.dnf import Dnf
from mkosi.util import chdir, resource_path

FEDORA_REPO = """\
[fedora]
name=vendor
"""

OVERRIDE_VENDOR_REPO = """\
[override]
name=vendor
"""

OVERRIDE_DISTRO_REPO = """\
[override]
name=distro
"""

LOCAL_REPO = """\
[local]
name=local
"""

DNF_CONF = """\
[main]
"""


def test_populate_sandbox_tree(tmp_path: Path) -> None:
    root = tmp_path / "root"
    sandbox = tmp_path / "sandbox"

    for rel, content in (
        ("usr/share/dnf5/repos.d/fedora.repo", FEDORA_REPO),
        ("usr/share/dnf5/repos.d/override.repo", OVERRIDE_VENDOR_REPO),
        ("etc/distro.repos.d/override.repo", OVERRIDE_DISTRO_REPO),
        ("etc/yum.repos.d/local.repo", LOCAL_REPO),
        ("usr/share/dnf5/vars.d/v1", "vendor1\n"),
        ("usr/share/dnf5/vars.d/v2", "vendor2\n"),
        ("etc/dnf/vars/v1", "etc1\n"),
        ("etc/dnf/dnf.conf", DNF_CONF),
    ):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)

    populate_sandbox_tree(sandbox, root=root)

    # Default mkosi repo stubs are created empty so mkosi doesn't generate its own repos.
    assert (sandbox / "etc/yum.repos.d/mkosi.repo").read_text() == ""
    assert (sandbox / "etc/apt/sources.list.d/mkosi.sources").read_text() == ""
    assert (sandbox / "etc/zypp/repos.d/mkosi.repo").read_text() == ""
    assert (sandbox / "etc/pacman.conf").read_text() == ""

    # Vendor dnf5 repos are copied into etc/distro.repos.d and overridden by /etc/distro.repos.d,
    # leaving /etc/yum.repos.d unmerged and /usr/share/dnf5 untouched in the sandbox tree.
    assert (sandbox / "etc/distro.repos.d/fedora.repo").read_text() == FEDORA_REPO
    assert (sandbox / "etc/distro.repos.d/override.repo").read_text() == OVERRIDE_DISTRO_REPO
    assert (sandbox / "etc/yum.repos.d/local.repo").read_text() == LOCAL_REPO
    assert not (sandbox / "etc/yum.repos.d/fedora.repo").exists()
    assert not (sandbox / "usr/share/dnf5/repos.d").exists()

    # Vendor dnf5 vars are copied into etc/dnf/vars and overridden by /etc/dnf/vars.
    assert (sandbox / "etc/dnf/vars/v1").read_text() == "etc1\n"
    assert (sandbox / "etc/dnf/vars/v2").read_text() == "vendor2\n"
    assert not (sandbox / "usr/share/dnf5/vars.d").exists()
    assert (sandbox / "etc/dnf/dnf.conf").read_text() == DNF_CONF


@pytest.mark.parametrize("dnf", ["dnf5", "dnf"])
def test_dnf_cmd_reposdir_varsdir(tmp_path: Path, dnf: str) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    with chdir(tmp_path), resource_path(mkosi.resources) as resources:
        args, _, [config] = parse_config(
            ["--distribution=centos", "--release=10", f"--environment=MKOSI_DNF={dnf}"],
            resources=resources,
        )
        context = Context(
            args,
            config,
            workspace=workspace,
            resources=resources,
            keyring_dir=tmp_path / "keyring",
            metadata_dir=tmp_path / "metadata",
        )
        cmd = Dnf.cmd(context)

    assert cmd[0] == dnf
    assert ("--use-host-config" if dnf == "dnf5" else "--config=/etc/dnf/dnf.conf") in cmd
    assert "--setopt=reposdir=/etc/yum.repos.d,/etc/distro.repos.d" in cmd
    assert "--setopt=varsdir=/etc/dnf/vars" in cmd


@pytest.mark.parametrize(
    ("output", "fmt", "expected"),
    [
        ("uki.efi", OutputFormat.uki, "uki"),
        ("uki", OutputFormat.uki, "uki"),
        (".efi", OutputFormat.uki, ".efi"),
        ("mkosi-local.addon.efi", OutputFormat.addon, "mkosi-local.addon"),
        ("initrd.cpio", OutputFormat.cpio, "initrd"),
        ("initrd", OutputFormat.cpio, "initrd"),
        ("initrd", OutputFormat.directory, "initrd"),
    ],
)
def test_strip_extension(output: str, fmt: OutputFormat, expected: str) -> None:
    assert strip_extension(output, fmt) == expected


@pytest.mark.parametrize(
    ("staged_name", "src", "dst"),
    [
        ("uki.efi", "uki", "uki.efi"),
        ("mkosi-local.addon.efi", "mkosi-local.addon", "mkosi-local.addon.efi"),
        ("initrd.cpio", "initrd", "initrd"),
    ],
)
def test_initrd_finalize(tmp_path: Path, staged_name: str, src: str, dst: str) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / staged_name).write_bytes(b"payload")
    (staging / src).symlink_to(staged_name)

    out = tmp_path / "out"
    out.mkdir()
    (out / dst).write_bytes(b"stale")

    initrd_finalize(staging, src, dst, out)

    result = out / dst
    assert result.exists()
    assert not result.is_symlink()
    assert result.read_bytes() == b"payload"
    assert not (out / f"{dst}.new").exists()
    if src != dst:
        assert not (out / src).exists()
