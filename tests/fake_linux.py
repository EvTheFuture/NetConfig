#!/usr/bin/env python3
"""A stand-in for a Linux host with nftables, and for the ssh that goes to it.

It is a directory with the few files that are read, like that of OpenWrt. The
scripts run in the shell of this computer, with the paths moved into it.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.realpath(__file__))
PATHS = r"(?<![\w/.}])/(run/netconfig|run/systemd|etc/netconfig.d|etc/network|etc/wireguard|etc/NetworkManager|etc/init\.d|etc/runlevels|etc/systemd|etc/os-release|proc/(?:sys|net|uptime|device-tree|\[0-9\])|sys/class|sbin/openrc-run(?=[ \]]))"


class FakeLinux:
    """One host. Its address is the directory it lives in."""

    def __init__(self, name):
        self.name = name
        self.top = tempfile.mkdtemp(prefix=f"nc-{name}-")
        self.root = os.path.join(self.top, "root")
        self.write("etc/os-release", 'NAME="Alpine Linux"\nVERSION_ID=3.25.0\nPRETTY_NAME="Alpine Linux v3.25"\n')
        self.write("proc/sys/kernel/hostname", name)
        self.write("proc/uptime", "90061.5 1.0")
        self.write("proc/sys/net/ipv4/ip_forward", "1")
        self.write("sbin/openrc-run", "")
        os.chmod(self.path("sbin/openrc-run"), 0o755)
        self.write("etc/init.d/README", "")
        self.write("etc/network/interfaces", "auto eth0\niface eth0 inet static\n\taddress 10.0.20.7/24\n\tgateway 10.0.20.1\n\nauto eth1\niface eth1 inet static\n\taddress 198.51.100.7/24\n")

        for index, port in enumerate(("lo", "eth0", "eth1", "docker0")):
            self.card(port, index, {"lo": "", "docker0": "bridge"}.get(port, "card"))

        with open(os.path.join(self.top, "ssh.json"), "w", encoding="utf-8") as handle:
            json.dump({"linux": True}, handle)

    def card(self, name, index=9, kind="card"):
        """Give the host an interface."""
        for file, text in (("ifindex", str(index)), ("uevent", f"DEVTYPE={kind}\n" if kind not in ("", "card") else ""), ("flags", "0x1003"), ("mtu", "1500")):
            self.write(f"sys/class/net/{name}/{file}", text)

        if kind == "card":
            self.write(f"sys/class/net/{name}/device/vendor", "")
        elif kind == "bridge":
            self.write(f"sys/class/net/{name}/bridge/stp_state", "0")

    def path(self, name):
        """Return the path of a file of the host."""
        return os.path.join(self.root, name)

    def write(self, name, text):
        """Write a file of the host."""
        os.makedirs(os.path.dirname(self.path(name)), exist_ok=True)

        with open(self.path(name), "w", encoding="utf-8") as handle:
            handle.write(text)

    def read(self, name):
        """Return a file of the host, empty when it is not there."""
        if not os.path.exists(self.path(name)):
            return ""

        with open(self.path(name), encoding="utf-8") as handle:
            return handle.read()

    @property
    def address(self):
        """Return what goes into switches.conf."""
        return "@" + self.top.replace("/", "%")

    def close(self):
        """Remove the directory."""
        shutil.rmtree(self.top, ignore_errors=True)


def ssh(words):
    """Be ssh: the last two words are the address and the command."""
    root = os.path.join(words[-2].lstrip("@").replace("%", "/"), "root")
    loaded = os.path.join(root, "run/netconfig/firewall.nft")

    # A rule with the name "shut" keeps netconfig out
    if os.path.exists(loaded):
        with open(loaded, encoding="utf-8") as handle:
            if "rule/shut" in handle.read():
                print("ssh: connect to host: Connection timed out", file=sys.stderr)
                return 255

    script = re.sub(PATHS, lambda match: f"{root}/{match.group(1)}", sys.stdin.read())
    path = os.path.join(HERE, "linux-bin") + ":" + os.environ["PATH"]
    environment = dict(os.environ, FAKE_ROOT=root, PATH=path)
    done = subprocess.run(["sh", "-s"], input=script, text=True, env=environment, stdout=subprocess.PIPE, check=False)

    # What it says about its files is without the directory it lives in
    print(done.stdout.replace(f"{root}/", "/"), end="", flush=True)
    return done.returncode


if __name__ == "__main__":
    sys.exit(ssh(sys.argv[1:]))
