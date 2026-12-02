# SPDX-License-Identifier: GPL-2.0-or-later

import json
import os
import shutil
import tempfile

import pytest

ENTRY_COUNT = 2500
SET_NAME = "gh1573"


def _private_netns():
    if os.geteuid() != 0:
        return False
    try:
        if os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net"):
            return True
    except OSError:
        pass
    # sysfs keeps the host's view of /sys/class/net until it is remounted.
    # Netlink reports the interfaces in this network namespace.
    try:
        import subprocess

        output = subprocess.check_output(["ip", "-o", "link"], text=True)
    except (OSError, subprocess.CalledProcessError):
        return False
    names = []
    for line in output.splitlines():
        parts = line.split(": ", 2)
        if len(parts) >= 2:
            names.append(parts[1].split("@", 1)[0])
    return names == ["lo"]


pytestmark = pytest.mark.skipif(
    not _private_netns(),
    reason="runs Firewall.start() and must not touch the host network namespace",
)


def _repo_config():
    return os.path.join(
        os.path.dirname(__file__), os.pardir, os.pardir, os.pardir, "config"
    )


def _write_config(path, entries):
    os.makedirs(os.path.join(path, "ipsets"))
    os.makedirs(os.path.join(path, "zones"))
    with open(os.path.join(path, "firewalld.conf"), "w", encoding="utf-8") as fh:
        fh.write(
            "\n".join(
                [
                    "DefaultZone=public",
                    "FirewallBackend=nftables",
                    "FlushAllOnReload=yes",
                    "IndividualCalls=no",
                    "IPv6_rpfilter=no",
                    "ReloadPolicy=DROP",
                    "NftablesTableOwner=no",
                    "CleanupOnExit=yes",
                    "",
                ]
            )
        )
    body = [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<ipset type="hash:ip">',
        "  <short>gh1573</short>",
        '  <option name="family" value="inet"/>',
    ]
    body.extend("  <entry>%s</entry>" % entry for entry in entries)
    body.extend(["</ipset>", ""])
    ipset_path = os.path.join(path, "ipsets", SET_NAME + ".xml")
    with open(ipset_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(body))
    with open(os.path.join(path, "zones", "public.xml"), "w", encoding="utf-8") as fh:
        fh.write(
            "\n".join(
                [
                    '<?xml version="1.0" encoding="utf-8"?>',
                    "<zone>",
                    "  <short>Public</short>",
                    '  <rule family="ipv4">',
                    '    <source ipset="%s"/>' % SET_NAME,
                    "    <drop/>",
                    "  </rule>",
                    "</zone>",
                    "",
                ]
            )
        )


def _addresses(count):
    return ["198.18.%d.%d" % (i // 256, i % 256) for i in range(count)]


def _nft_json(cmd):
    import nftables

    nft = nftables.Nftables()
    nft.set_json_output(True)
    rc, output, error = nft.cmd(cmd)
    if isinstance(output, str) and output.strip():
        output = json.loads(output)
    return rc, output, error


def _element_count():
    rc, output, _error = _nft_json("list set inet firewalld %s" % SET_NAME)
    if rc != 0 or not isinstance(output, dict):
        return None
    for item in output.get("nftables", []):
        if "set" in item and "elem" in item["set"]:
            return len(item["set"]["elem"])
    return 0


def _policy_table_present():
    try:
        rc, _output, _error = _nft_json("list table inet firewalld_policy_drop")
    except Exception:
        return False
    return rc == 0


def _drain_idles():
    from gi.repository import GLib

    loop = GLib.MainLoop()

    def _stop():
        loop.quit()
        return False

    GLib.idle_add(_stop)
    loop.run()


def _start_firewall(entries):
    from firewall.config import set_default_config_paths, set_system_config_paths
    from firewall.core.fw import Firewall
    import firewall.functions as functions

    tmp = tempfile.mkdtemp(prefix="fw1573-")
    run_dir = os.path.join(tmp, "run")
    os.mkdir(run_dir, 0o750)
    functions.FIREWALLD_TEMPDIR = run_dir
    _write_config(tmp, entries)
    set_default_config_paths(os.path.abspath(_repo_config()))
    set_system_config_paths(tmp)
    return Firewall(), tmp


def test_accept_waits_for_deferred_ipset_entries():
    fw, tmp = _start_firewall(_addresses(ENTRY_COUNT))
    try:
        fw.start()
        assert len(fw.ipset.get_entries(SET_NAME)) == ENTRY_COUNT
        assert fw.get_state() == "INIT"
        assert _element_count() == 0

        _drain_idles()
        assert fw.get_state() == "RUNNING"
        assert _element_count() == ENTRY_COUNT
        assert not _policy_table_present()

        fw.reload()
        assert fw.nftables_backend._ipset_pending > 0
        assert _policy_table_present()
        assert _element_count() == 0

        _drain_idles()
        assert fw.get_state() == "RUNNING"
        assert not fw.nftables_backend._ipset_pending
        assert _element_count() == ENTRY_COUNT
        assert not _policy_table_present()
    finally:
        try:
            fw.stop()
        except Exception:
            pass
        shutil.rmtree(tmp, ignore_errors=True)


def test_no_ipset_entries_publishes_running_immediately():
    fw, tmp = _start_firewall([])
    try:
        fw.start()
        assert fw.get_state() == "RUNNING"
        assert not _policy_table_present()
    finally:
        try:
            fw.stop()
        except Exception:
            pass
        shutil.rmtree(tmp, ignore_errors=True)
