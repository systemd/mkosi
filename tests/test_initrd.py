# SPDX-License-Identifier: LGPL-2.1-or-later

import contextlib
import os
import subprocess
import tempfile
import textwrap
from collections.abc import Iterator
from pathlib import Path

import pytest

from mkosi.distribution import Distribution
from mkosi.run import run
from mkosi.sandbox import umask
from mkosi.tree import copy_tree
from mkosi.util import PathString

from . import Image, ImageConfig

pytestmark = pytest.mark.integration


@contextlib.contextmanager
def mount(what: PathString, where: PathString) -> Iterator[Path]:
    where = Path(where)

    if not where.exists():
        with umask(~0o755):
            where.mkdir(parents=True)

    run(["mount", "--no-mtab", what, where])
    try:
        yield where
    finally:
        run(["umount", "--no-mtab", where])


@pytest.fixture(scope="module")
def passphrase() -> Iterator[Path]:
    # We can't use tmp_path fixture because pytest creates it in a nested directory we can't access using our
    # unprivileged user.
    # TODO: Use delete_on_close=False and close() instead of flush() when we require Python 3.12 or newer.
    with tempfile.NamedTemporaryFile(prefix="mkosi.passphrase", mode="w") as passphrase:
        passphrase.write("mkosi")
        passphrase.flush()
        st = Path.cwd().stat()
        os.fchown(passphrase.fileno(), st.st_uid, st.st_gid)
        os.fchmod(passphrase.fileno(), 0o600)
        yield Path(passphrase.name)


def test_initrd(config: ImageConfig) -> None:
    with Image(config) as image:
        image.build(options=["--format=disk"])
        image.vm()


@pytest.mark.skipif(os.getuid() != 0, reason="mkosi-initrd LVM test can only be executed as root")
def test_initrd_lvm(config: ImageConfig) -> None:
    if config.distribution == Distribution.buildstream:
        pytest.skip("Not supported with the BuildStream test image")

    with Image(config) as image, contextlib.ExitStack() as stack:
        image.build(["--format=disk"])

        lvm = Path(image.output_dir) / "lvm.raw"
        lvm.touch()
        os.truncate(lvm, 5000 * 1024**2)

        lodev = run(
            ["losetup", "--show", "--find", "--partscan", lvm], stdout=subprocess.PIPE
        ).stdout.strip()
        stack.callback(run, ["losetup", "--detach", lodev])
        run(["sfdisk", "--label", "gpt", lodev], input="type=E6D6D379-F507-44C2-A23C-238F2A3DF928 bootable")
        run(["lvm", "pvcreate", "--devicesfile", "", f"{lodev}p1"])
        run(["lvm", "pvs", "--devicesfile", ""])
        run(["lvm", "vgcreate", "--devicesfile", "", "-An", "vg_mkosi", f"{lodev}p1"])
        run(["lvm", "vgchange", "--devicesfile", "", "-ay", "vg_mkosi"])
        run(["lvm", "vgs", "--devicesfile", ""])
        stack.callback(run, ["lvm", "vgchange", "--devicesfile", "", "-an", "vg_mkosi"])
        run(["lvm", "lvcreate", "--devicesfile", "", "-An", "-l", "100%FREE", "-n", "lv0", "vg_mkosi"])
        run(["lvm", "lvs", "--devicesfile", ""])
        run(["udevadm", "wait", "--timeout=30", "/dev/vg_mkosi/lv0"])
        run([f"mkfs.{image.config.distribution.installer.filesystem()}", "-L", "root", "/dev/vg_mkosi/lv0"])

        src = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        run(["systemd-dissect", "--mount", "--mkdir", Path(image.output_dir) / "image.raw", src])
        stack.callback(run, ["systemd-dissect", "--umount", "--rmdir", src])

        dst = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(mount(Path("/dev/vg_mkosi/lv0"), dst))

        copy_tree(src, dst)

        stack.close()

        lvm.rename(Path(image.output_dir) / "image.raw")

        image.vm(
            [
                "--firmware=linux",
                # LVM confuses systemd-repart so we mask it for this test.
                "--kernel-command-line-extra=systemd.mask=systemd-repart.service",
                "--kernel-command-line-extra=root=LABEL=root",
            ]
        )


def test_initrd_luks(config: ImageConfig, passphrase: Path) -> None:
    if config.distribution == Distribution.buildstream:
        pytest.skip("Not supported with the BuildStream test image")

    with tempfile.TemporaryDirectory() as repartd:
        st = Path.cwd().stat()
        os.chown(repartd, st.st_uid, st.st_gid)

        (Path(repartd) / "00-esp.conf").write_text(
            textwrap.dedent(
                """\
                [Partition]
                Type=esp
                Format=vfat
                CopyFiles=/boot:/
                CopyFiles=/efi:/
                SizeMinBytes=1G
                SizeMaxBytes=1G
                """
            )
        )

        (Path(repartd) / "05-bios.conf").write_text(
            textwrap.dedent(
                """\
                [Partition]
                # UUID of the grub BIOS boot partition which grubs needs on GPT to
                # embed itself into.
                Type=21686148-6449-6e6f-744e-656564454649
                SizeMinBytes=1M
                SizeMaxBytes=1M
                """
            )
        )

        (Path(repartd) / "10-root.conf").write_text(
            textwrap.dedent(
                f"""\
                [Partition]
                Type=root
                Format={config.distribution.installer.filesystem()}
                Minimize=guess
                Encrypt=key-file
                CopyFiles=/
                """
            )
        )

        with Image(config) as image:
            image.build(["--repart-directory", repartd, "--passphrase", passphrase, "--format=disk"])
            # repart's default LUKS2 KDF (Argon2id) is memory-hard and needs ~1 GiB of RAM just to derive
            # the key, so the default VM RAM isn't enough to unlock the root.
            image.vm(["--credential=cryptsetup.passphrase=mkosi"], ram="2G")


@pytest.mark.skipif(os.getuid() != 0, reason="mkosi-initrd LUKS+LVM test can only be executed as root")
def test_initrd_luks_lvm(config: ImageConfig, passphrase: Path) -> None:
    if config.distribution == Distribution.buildstream:
        pytest.skip("Not supported with the BuildStream test image")

    with Image(config) as image, contextlib.ExitStack() as stack:
        image.build(["--format=disk"])

        lvm = Path(image.output_dir) / "lvm.raw"
        lvm.touch()
        os.truncate(lvm, 5000 * 1024**2)

        lodev = run(
            ["losetup", "--show", "--find", "--partscan", lvm], stdout=subprocess.PIPE
        ).stdout.strip()
        stack.callback(run, ["losetup", "--detach", lodev])
        run(["sfdisk", "--label", "gpt", lodev], input="type=E6D6D379-F507-44C2-A23C-238F2A3DF928 bootable")
        run(
            [
                "cryptsetup",
                "--key-file", passphrase,
                "--use-random",
                "--pbkdf", "pbkdf2",
                "--pbkdf-force-iterations", "1000",
                "luksFormat",
                f"{lodev}p1",
            ]
        )  # fmt: skip
        run(["cryptsetup", "--key-file", passphrase, "luksOpen", f"{lodev}p1", "lvm_root"])
        stack.callback(run, ["cryptsetup", "close", "lvm_root"])
        luks_uuid = run(["cryptsetup", "luksUUID", f"{lodev}p1"], stdout=subprocess.PIPE).stdout.strip()
        run(["lvm", "pvcreate", "--devicesfile", "", "/dev/mapper/lvm_root"])
        run(["lvm", "pvs", "--devicesfile", ""])
        run(["lvm", "vgcreate", "--devicesfile", "", "-An", "vg_mkosi", "/dev/mapper/lvm_root"])
        run(["lvm", "vgchange", "--devicesfile", "", "-ay", "vg_mkosi"])
        run(["lvm", "vgs", "--devicesfile", ""])
        stack.callback(run, ["lvm", "vgchange", "--devicesfile", "", "-an", "vg_mkosi"])
        run(["lvm", "lvcreate", "--devicesfile", "", "-An", "-l", "100%FREE", "-n", "lv0", "vg_mkosi"])
        run(["lvm", "lvs", "--devicesfile", ""])
        run(["udevadm", "wait", "--timeout=30", "/dev/vg_mkosi/lv0"])
        run([f"mkfs.{image.config.distribution.installer.filesystem()}", "-L", "root", "/dev/vg_mkosi/lv0"])

        src = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        run(["systemd-dissect", "--mount", "--mkdir", Path(image.output_dir) / "image.raw", src])
        stack.callback(run, ["systemd-dissect", "--umount", "--rmdir", src])

        dst = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(mount(Path("/dev/vg_mkosi/lv0"), dst))

        copy_tree(src, dst)

        stack.close()

        lvm.rename(Path(image.output_dir) / "image.raw")

        image.vm(
            [
                "--format=disk",
                "--credential=cryptsetup.passphrase=mkosi",
                "--firmware=linux",
                "--kernel-command-line-extra=root=LABEL=root",
                f"--kernel-command-line-extra=rd.luks.uuid={luks_uuid}",
            ]
        )


def test_initrd_size(config: ImageConfig) -> None:
    with Image(config) as image:
        image.build()

        # Set a reasonably high limit to avoid having to bump it every single time by
        # small amounts. 100M should do.
        maxsize = 1024**2 * 100

        assert (Path(image.output_dir) / "image.initrd").stat().st_size <= maxsize


def test_mkosi_initrd(config: ImageConfig) -> None:
    # Only test distros whose freshly built images contain working package manager repository configs and
    # keyrings out of the box (Fedora/CentOS ship repo files in packages; Debian/Ubuntu write apt sources).
    # Arch images have all mirrors commented out in /etc/pacman.d/mirrorlist and an uninitialized pacman
    # keyring, openSUSE images have no /etc/zypp/repos.d/*.repo configured, and BuildStream/Nura are not
    # wired up in mkosi-initrd's sandbox tree.
    if config.distribution not in (
        Distribution.fedora,
        Distribution.centos,
        Distribution.debian,
        Distribution.ubuntu,
    ):
        pytest.skip(f"mkosi-initrd test is not supported for {config.distribution}")

    packages = ["ca-certificates", "cpio", "python3", "tar", "zstd"]
    extra_opts: list[PathString] = []
    if config.distribution == Distribution.fedora:
        packages += ["distribution-gpg-keys", "dnf5"]
    elif config.distribution == Distribution.centos:
        packages += ["distribution-gpg-keys", "dnf"]
        extra_opts += ["--repositories=epel"]
    elif config.distribution == Distribution.debian:
        packages += ["apt", "debian-archive-keyring"]
    elif config.distribution == Distribution.ubuntu:
        packages += ["apt", "ubuntu-keyring"]

    repo_root = Path(__file__).parent.parent

    with Image(config) as image:
        image.build(
            [
                "--format=directory",
                "--incremental=no",
                "--cache-key=&d~&r~&a~&I~mkosi-initrd",
                "--clean-package-metadata=no",
                *(f"--package={p}" for p in packages),
                *extra_opts,
                "--output=image",
            ]
        )

        tree = image.output_dir / "image"
        out = image.output_dir / "initrd-out"
        out.mkdir()
        (tree / "usr/lib/firmware").mkdir(parents=True, exist_ok=True)
        kver = next((tree / "usr/lib/modules").iterdir()).name

        sandbox_args: list[PathString] = [
            "--bind", tree, "/",
            "--ro-bind", repo_root, "/work/mkosi",
            "--bind", out, "/work/out",
            "--bind", "/proc", "/proc",
            "--dev", "/dev",
            "--tmpfs", "/tmp",
            "--tmpfs", "/run",
            "--ro-bind-try", "/etc/resolv.conf", "/etc/resolv.conf",
            "--ro-bind-try", "/run/systemd/resolve", "/run/systemd/resolve",
            "--ro-bind-try", "/run/NetworkManager", "/run/NetworkManager",
            "--setenv", "PATH", "/work/mkosi/bin:/usr/sbin:/sbin:/usr/bin:/bin",
            "--setenv", "HOME", "/tmp",
        ]  # fmt: skip

        # When running as root, mkosi-initrd passes --package-cache-dir=/var --cache-only=metadata, so
        # populate the tree's package manager metadata cache first just like on a live system.
        if os.getuid() == 0:
            if config.distribution in (Distribution.fedora, Distribution.centos):
                run(["dnf", "makecache"], sandbox=contextlib.nullcontext(sandbox_args))
            else:
                run(
                    ["apt-get", "-o", "APT::Sandbox::User=root", "update"],
                    sandbox=contextlib.nullcontext(sandbox_args),
                )

        run(
            [
                "mkosi-initrd",
                "--debug",
                "--kernel-version", kver,
                "--output", "initrd",
                "--output-dir", "/work/out",
                "--generic",
            ],
            sandbox=contextlib.nullcontext(sandbox_args),
        )  # fmt: skip

        assert (out / "initrd").stat().st_size > 0
