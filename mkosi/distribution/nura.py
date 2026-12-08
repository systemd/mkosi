# SPDX-License-Identifier: LGPL-2.1-or-later

import configparser
from collections.abc import Iterable
from typing import Optional

from mkosi.config import Architecture, Config
from mkosi.context import Context
from mkosi.curl import curl
from mkosi.distribution import Distribution, DistributionInstaller, PackageType
from mkosi.installer import PackageManager
from mkosi.installer.apk import Apk, ApkRepository
from mkosi.log import complete_step, die
from mkosi.tree import rmtree
from mkosi.util import copyfile

CHANNELS_URL = "https://gitlab.nura.eco/nura/pmaports/-/raw/main/channels.cfg"


class Installer(DistributionInstaller, distribution=Distribution.nura):
    channels: Optional[configparser.ConfigParser] = None

    @classmethod
    def pretty_name(cls) -> str:
        return "Nura"

    @classmethod
    def filesystem(cls) -> str:
        return "ext4"

    @classmethod
    def package_type(cls) -> PackageType:
        return PackageType.apk

    @classmethod
    def default_release(cls) -> str:
        return "edge"

    @classmethod
    def default_tools_tree_distribution(cls) -> Distribution:
        return Distribution.nura

    @classmethod
    def package_manager(cls, config: Config) -> type[PackageManager]:
        return Apk

    @classmethod
    def keyring(cls, context: Context) -> None:
        if not context.config.repository_key_fetch:
            return

        with complete_step(f"Downloading {cls.pretty_name()} keyring"):
            download = context.workspace / "apk-keyring-download"
            download.mkdir(exist_ok=True)
            Apk.fetch(context, ["alpine-keys", "postmarketos-keys"], download)
            Apk.extract(context, sorted(download.glob("*.apk")), context.keyring_dir)
            rmtree(download)

    @classmethod
    def setup(cls, context: Context) -> None:
        with complete_step("Setting up Nura keyring"):
            keys = context.sandbox_tree / "etc/apk/keys"
            keys.mkdir(parents=True, exist_ok=True)
            arch = Apk.architecture(context)

            # The alpine-keys/postmarketos-keys packages ship the trusted keys under
            # /usr/share/apk/keys/, with alpine-keys also keeping arch-specific extras in
            # /usr/share/apk/keys/<arch>/. Their post-install scripts copy the arch-specific subset
            # into /etc/apk/keys/. We do the same copy ourselves since post-install scripts don't
            # run for extracted (uninstalled) packages. iterdir() skips the arch subdirectories
            # because is_dir() entries are filtered below.
            for d in [
                context.config.tools() / "usr/share/apk/keys" / arch,
                context.config.tools() / "usr/share/apk/keys",
                context.config.tools() / "usr/share/distribution-gpg-keys/alpine-linux",
                context.config.tools() / "usr/share/distribution-gpg-keys/postmarketos",
                context.keyring_dir / "usr/share/apk/keys" / arch,
                context.keyring_dir / "usr/share/apk/keys",
            ]:
                if not d.exists():
                    continue

                # Do not overwrite keys in /etc/apk/keys to make sure that user provided keys take priority.
                for key in d.iterdir():
                    if key.is_dir():
                        continue

                    dest = keys / key.name
                    if dest.exists():
                        continue

                    copyfile(key, dest)

        Apk.setup(context, list(cls.repositories(context)))

    @classmethod
    def install(cls, context: Context) -> None:
        cls.install_packages(
            context,
            [
                "postmarketos-base-core",
                "postmarketos-baselayout",
                "postmarketos-release",
            ],
            apivfs=False,
        )

    @classmethod
    def alpine_release(cls, context: Context) -> str:
        """Return the Alpine Linux release that the configured Nura release is based on."""
        release = context.config.release

        if release == "edge":
            return "edge"

        if cls.channels is None:
            channels = configparser.ConfigParser()
            try:
                channels.read_string(curl(context.config, CHANNELS_URL))
            except configparser.Error as e:
                die(f"Failed to parse {CHANNELS_URL}: {e}")
            cls.channels = channels

        alpine_release = cls.channels.get(release, "mirrordir_alpine", fallback=None)
        if not alpine_release:
            die(f"No Alpine release found for Nura release '{release}' in {CHANNELS_URL}")

        return alpine_release

    @classmethod
    def repositories(cls, context: Context) -> Iterable[ApkRepository]:
        if context.config.local_mirror:
            yield ApkRepository(url=context.config.local_mirror)
            return

        # Alpine repos
        alpine_release = cls.alpine_release(context)
        repos = ["main", "community"]
        # Note: "testing" is enabled here because it's also enabled by default when pmbootstrap builds Nura
        # images, sometimes Nura pkgs temporarily depend on things in testing. It only exists for edge.
        if context.config.release == "edge":
            repos += ["testing"]

        for repo_name in repos:
            yield ApkRepository(url=f"https://cdn.alpinelinux.org/{alpine_release}/{repo_name}")

        # nura repos
        mirror = context.config.mirror or "https://mirror.nura.eco/postmarketos"
        subdir = "main" if context.config.release == "edge" else context.config.release

        yield ApkRepository(url=f"{mirror}/extra-repos/systemd/{subdir}")
        yield ApkRepository(url=f"{mirror}/{subdir}")

    @classmethod
    def architecture(cls, arch: Architecture) -> str:
        a = {
            Architecture.arm64:       "aarch64",
            Architecture.arm:         "armv7",
            Architecture.loongarch64: "loongarch64",
            Architecture.ppc64_le:    "ppc64le",
            Architecture.riscv64:     "riscv64",
            Architecture.x86_64:      "x86_64",
        }.get(arch)  # fmt: skip

        if not a:
            die(f"Architecture {arch} is not supported by Nura")

        return a

    @classmethod
    def is_kernel_package(cls, package: str) -> bool:
        if not package.startswith("linux-"):
            return False

        if package.endswith(("-doc", "-dev", "-manual")):
            return False

        # These pkgs end with many different things
        if package.startswith(("linux-tools-", "linux-firmware-")):
            return False

        if package in {
            "linux-timemachine",
            "linux-headers",
            "linux-apfs-rw-src",
        }:
            return False

        return True
