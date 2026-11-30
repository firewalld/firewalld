# SPDX-License-Identifier: GPL-2.0-or-later

import pytest

from firewall.core.ipset import check_entry_overlaps_existing
from firewall.errors import FirewallError


def test_range_and_cidr_that_do_not_overlap_are_accepted():
    check_entry_overlaps_existing("192.168.1.0/24", ["192.168.0.0-192.168.0.255"])


def test_cidr_inside_an_existing_range_is_rejected():
    with pytest.raises(FirewallError):
        check_entry_overlaps_existing("192.168.0.128/25", ["192.168.0.0-192.168.0.255"])


def test_slash_network_inside_an_existing_network_is_rejected():
    with pytest.raises(FirewallError):
        check_entry_overlaps_existing("192.168.0.0/24", ["192.168.0.0/16"])
