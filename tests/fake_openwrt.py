#!/usr/bin/env python3
"""A stand-in for an OpenWrt device, and for the ssh that goes to it.

It is a directory with the few files that are read. The scripts run in the
shell of this computer, with the paths moved into that directory and with
tools from openwrt-bin/ in place of those of OpenWrt.
"""

import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.realpath(__file__))

BOARD = {"model": "Example Router AX", "hostname": "ap1", "release": {"version": "25.12.7"}}

NETWORK = """\
config interface 'loopback'
	option device 'lo'
	option proto 'static'
	option ipaddr '127.0.0.1'
	option netmask '255.0.0.0'

config globals 'globals'
	option ula_prefix 'fd00:1:2::/48'

config device
	option name 'br-lan'
	option type 'bridge'
	list ports 'lan1'
	list ports 'lan2'
	list ports 'lan3'

config interface 'lan'
	option device 'br-lan'
	option proto 'static'
	option ipaddr '10.0.20.1'
	option netmask '255.255.255.0'
	option ip6assign '60'

config interface 'wan'
	option device 'wan'
	option proto 'dhcp'
"""

WIRELESS = """\
config wifi-device 'radio0'
	option type 'mac80211'
	option path 'platform/soc/18000000.wifi'
	option band '2g'
	option channel '1'
	option htmode 'HE20'

config wifi-iface 'default_radio0'
	option device 'radio0'
	option network 'lan'
	option mode 'ap'
	option ssid 'OpenWrt'
	option encryption 'none'
	option disabled '1'

config wifi-device 'radio1'
	option type 'mac80211'
	option path 'platform/soc/18000000.wifi+1'
	option band '5g'
	option channel '36'
	option htmode 'HE80'
	option country 'SE'
	option disabled '1'

config wifi-iface 'default_radio1'
	option device 'radio1'
	option network 'lan'
	option mode 'ap'
	option ssid 'OpenWrt'
	option encryption 'none'
"""

DHCP = """\
config dnsmasq
	option domainneeded '1'

config dhcp 'lan'
	option interface 'lan'
	option start '100'
	option limit '150'
	option leasetime '12h'

config dhcp 'wan'
	option interface 'wan'
	option ignore '1'
"""

FIREWALL = """\
config defaults
	option syn_flood '1'
	option input 'REJECT'
	option output 'ACCEPT'
	option forward 'REJECT'

config zone
	option name 'lan'
	list network 'lan'
	option input 'ACCEPT'
	option output 'ACCEPT'
	option forward 'ACCEPT'

config zone
	option name 'wan'
	list network 'wan'
	option input 'REJECT'
	option output 'ACCEPT'
	option forward 'DROP'
	option masq '1'
	option mtu_fix '1'

config forwarding
	option src 'lan'
	option dest 'wan'

config rule
	option name 'Allow-DHCP-Renew'
	option src 'wan'
	option proto 'udp'
	option dest_port '68'
	option target 'ACCEPT'
	option family 'ipv4'

config rule
	option name 'Allow-Ping'
	option src 'wan'
	option proto 'icmp'
	option icmp_type 'echo-request'
	option family 'ipv4'
	option target 'ACCEPT'

config rule
	option name 'Allow-MLD'
	option src 'wan'
	option proto 'icmp'
	option src_ip 'fe80::/10'
	list icmp_type '130/0'
	list icmp_type '131/0'
	option family 'ipv6'
	option target 'ACCEPT'
"""

FILES = {"network": NETWORK, "wireless": WIRELESS, "dhcp": DHCP, "firewall": FIREWALL}


class FakeOpenWrt:
    """One device. Its address is the directory it lives in."""

    def __init__(self, name, files=None, server="10.0.20.1", password=None):
        self.name = name
        self.top = tempfile.mkdtemp(prefix=f"nc-{name}-")
        self.root = os.path.join(self.top, "root")
        self.server = server
        self.password = password

        for path in ("etc/config", "proc", "sys/class/net", "tmp"):
            os.makedirs(os.path.join(self.root, path))

        self.write("proc/mounts", "")
        self.write("etc/os-release", 'NAME="OpenWrt"\nID="openwrt"\nID_LIKE="lede openwrt"\nPRETTY_NAME="OpenWrt 25.12.7"\n')
        self.write("proc/sys/kernel/random/boot_id", "first")
        self.write("board.json", json.dumps(dict(BOARD, hostname=name)))

        for package, text in {**FILES, **(files or {})}.items():
            self.write(f"etc/config/{package}", text)

        for index, port in enumerate(("lan1", "lan2", "lan3", "lan4", "wan", "eth0", "phy0-ap0")):
            self.write(f"sys/class/net/{port}/ifindex", str(index))
            self.write(f"sys/class/net/{port}/carrier", "1" if port == "lan1" else "0")
            self.write(f"sys/class/net/{port}/speed", "1000" if port == "lan1" else "-1")
            os.makedirs(os.path.join(self.root, f"sys/class/net/{port}", "phy80211" if port.startswith("phy") else "device"))

        os.makedirs(os.path.join(self.root, "sys/class/net/eth0/dsa"))
        self.settings(server=server, password=password, down=False)

    def write(self, path, text):
        """Write a file of the device."""
        path = os.path.join(self.root, path)
        os.makedirs(os.path.dirname(path), exist_ok=True)

        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)

    def read(self, path):
        """Return a file of the device."""
        with open(os.path.join(self.root, path), encoding="utf-8") as handle:
            return handle.read()

    def settings(self, **values):
        """Change how ssh finds it."""
        path = os.path.join(self.top, "ssh.json")
        now = {}

        if os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                now = json.load(handle)

        with open(path, "w", encoding="utf-8") as handle:
            json.dump({**now, **values}, handle)

    @property
    def address(self):
        """Return what goes into switches.conf."""
        return "@" + self.top.replace("/", "%")

    @property
    def saved(self):
        """Return the directory with the settings on the flash."""
        under = os.path.join(self.root, "etc/config.under")
        return under if os.path.isdir(under) else os.path.join(self.root, "etc/config")

    def flash(self, package):
        """Return a package as it is on the flash."""
        path = os.path.join(self.saved, package)

        if not os.path.exists(path):
            return ""

        with open(path, encoding="utf-8") as handle:
            return handle.read()

    def log(self):
        """Return what was reloaded and started again."""
        return self.read("log").split("\n") if os.path.exists(os.path.join(self.root, "log")) else []

    def close(self):
        """Remove the directory."""
        shutil.rmtree(self.top, ignore_errors=True)


def ssh(words):
    """Be ssh: the last two words are the address and the command."""
    top = words[-2].lstrip("@").replace("%", "/")

    with open(os.path.join(top, "ssh.json"), encoding="utf-8") as handle:
        how = json.load(handle)

    if how["down"] or os.path.exists(os.path.join(top, "root/unreachable")):
        print("ssh: connect to host: No route to host", file=sys.stderr)
        return 255

    if how["password"] is not None:
        helper = os.environ.get("SSH_ASKPASS")
        typed = subprocess.run([helper], capture_output=True, text=True, check=True).stdout.rstrip("\n") if helper else None

        if typed != how["password"]:
            print("root@ap1: Permission denied (publickey,password).", file=sys.stderr)
            return 255

    root = os.path.join(top, "root")

    if words[-1].startswith("sysupgrade"):
        packed = io.BytesIO()

        with tarfile.open(fileobj=packed, mode="w:gz") as archive:
            for package in sorted(os.listdir(os.path.join(root, "etc/config"))):
                archive.add(os.path.join(root, "etc/config", package), f"etc/config/{package}")

        sys.stdout.buffer.write(packed.getvalue())
        return 0

    if "restore.tgz" in words[-1]:
        os.makedirs(os.path.join(root, "tmp/netconfig"), exist_ok=True)

        with open(os.path.join(root, "tmp/netconfig/restore.tgz"), "wb") as handle:
            handle.write(sys.stdin.buffer.read())

        return 0

    # The paths of the device become those of the directory. A path inside of
    # another one, like flash/etc/config, is not touched
    script = sys.stdin.read()
    script = re.sub(r"(?<![\w/.}])/(etc/config|etc/board.json|etc/os-release|tmp/netconfig|proc/mounts|proc/sys|sys/class/net)", root + r"/\1", script)
    script = script.replace("mount --bind / ", f"mount --bind {root}/ ")
    path = os.path.join(HERE, "openwrt-bin") + ":" + os.environ["PATH"]
    environment = dict(os.environ, FAKE_ROOT=root, PATH=path, SSH_CONNECTION=f"10.0.20.9 50000 {how['server']} 22")
    return subprocess.run(["sh", "-s"], input=script, text=True, env=environment, check=False).returncode


if __name__ == "__main__":
    sys.exit(ssh(sys.argv[1:]))
