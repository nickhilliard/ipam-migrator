#
# IPAM database migration script
# tests/db/test_models.py - tests for the database object types
#
# Copyright (c) 2026 Nick Hilliard
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
#


'''
Tests for the database object types in ipam_migrator.db.
'''


import ipaddress
import json

import pytest

from ipam_migrator.db.database import Database
from ipam_migrator.db.ip_address import IPAddress
from ipam_migrator.db.prefix import Prefix
from ipam_migrator.db.vlan import VLAN
from ipam_migrator.db.vlan_group import VLANGroup
from ipam_migrator.db.vrf import VRF


#
# Model constructors
#


def test_ids_and_numbers_are_coerced_to_int():
    '''
    phpIPAM sends IDs and numbers as strings.
    '''

    vlan = VLAN("5", "100", name="servers")
    assert vlan.id_get() == 5
    assert vlan.vid == 100

    prefix = Prefix("7", "10.0.0.0/24", vlan_id="5", vrf_id="2")
    assert (prefix.id_get(), prefix.vlan_id, prefix.vrf_id) == (7, 5, 2)

    address = IPAddress("9", "10.0.0.1", vrf_id="2")
    assert (address.id_get(), address.vrf_id) == (9, 2)


def test_optional_references_default_to_none():
    # pylint: disable=missing-function-docstring
    prefix = Prefix(1, "10.0.0.0/24")
    assert prefix.vlan_id is None
    assert prefix.vrf_id is None
    assert IPAddress(1, "10.0.0.1").vrf_id is None


@pytest.mark.parametrize("address, family", [
    ("192.0.2.1", 4),
    ("2001:db8::1", 6),
])
def test_ip_address_family(address, family):
    # pylint: disable=missing-function-docstring
    ip_address = IPAddress(1, address)
    assert ip_address.family == family
    assert ip_address.address == ipaddress.ip_address(address)


@pytest.mark.parametrize("address, prefix_length, text", [
    ("192.0.2.1/24", None, "192.0.2.1/24"),
    ("192.0.2.1", 24, "192.0.2.1/24"),
    ("192.0.2.1", "24", "192.0.2.1/24"),
    ("192.0.2.1/24", 24, "192.0.2.1/24"),
    ("2001:db8::1/64", None, "2001:db8::1/64"),
    ("192.0.2.1", None, "192.0.2.1"),
])
def test_ip_address_prefix_length(address, prefix_length, text):
    # pylint: disable=missing-function-docstring
    ip_address = IPAddress(1, address, prefix_length=prefix_length)

    assert ip_address.address == ipaddress.ip_address(text.split("/")[0])
    assert ip_address.with_prefix_length() == text
    assert str(ip_address) == "IP address {}".format(text)
    assert ip_address.as_dict()["prefix_length"] == \
        (int(text.split("/")[1]) if "/" in text else None)


@pytest.mark.parametrize("address, prefix_length", [
    ("192.0.2.1", 33),
    ("2001:db8::1", 129),
    ("192.0.2.1", -1),
    ("192.0.2.1/24", 25),
    ("192.0.2.1/33", None),
])
def test_invalid_ip_address_prefix_length(address, prefix_length):
    # pylint: disable=missing-function-docstring
    with pytest.raises(ValueError):
        IPAddress(1, address, prefix_length=prefix_length)


@pytest.mark.parametrize("prefix, family", [
    ("192.0.2.0/24", 4),
    ("2001:db8::/32", 6),
])
def test_prefix_family(prefix, family):
    # pylint: disable=missing-function-docstring
    obj = Prefix(1, prefix)
    assert obj.family == family
    assert obj.prefix == ipaddress.ip_network(prefix)


@pytest.mark.parametrize("address", ["not-an-ip", "10.0.0.256", ""])
def test_invalid_ip_address_is_rejected(address):
    # pylint: disable=missing-function-docstring
    with pytest.raises(ValueError):
        IPAddress(1, address)


@pytest.mark.parametrize("prefix", ["not-a-prefix", "10.0.0.0/33", "10.0.0.1/24"])
def test_invalid_prefix_is_rejected(prefix):
    '''
    A prefix with host bits set is rejected as well as a malformed one.
    '''

    with pytest.raises(ValueError):
        Prefix(1, prefix)


def test_as_dict_contents():
    # pylint: disable=missing-function-docstring
    # Subset check, so that new VLAN fields don't break this test.
    assert VLAN(1, 100, name="n", description="d").as_dict().items() >= {
        "id": 1, "vid": 100, "name": "n", "description": "d",
    }.items()
    assert VRF(2, "65000:1", enforce_unique=True, name="n", description="d").as_dict() == {
        "id": 2, "rd": "65000:1", "enforce_unique": True, "name": "n", "description": "d",
    }
    assert Prefix(3, "10.0.0.0/24", is_pool=True, description="d",
                  vlan_id=1, vrf_id=2, section_id=4, section_name="s", master_id=5,
                  is_full=True).as_dict() == {
                      "id": 3, "prefix": "10.0.0.0/24", "family": 4, "is_pool": True,
                      "is_full": True, "description": "d", "vlan_id": 1, "vrf_id": 2,
                      "section_id": 4, "section_name": "s", "master_id": 5,
                  }
    assert IPAddress(4, "2001:db8::1", description="d", custom_fields={"a": 1},
                     hostname="h", note="n", vrf_id=2, tag="Reserved", mac="00:00:5e:00:53:01",
                     owner="ops", is_gateway=True).as_dict() == {
                         "id": 4, "address": "2001:db8::1", "prefix_length": None,
                         "family": 6, "description": "d",
                         "custom_fields": {"a": 1}, "hostname": "h", "note": "n", "vrf_id": 2,
                         "prefix_id": None, "tag": "Reserved", "mac": "00:00:5e:00:53:01",
                         "owner": "ops", "is_gateway": True,
                     }


def test_prefix_master_id_zero_is_none():
    # pylint: disable=missing-function-docstring
    assert Prefix(1, "10.0.0.0/24", master_id=0).master_id is None
    assert Prefix(1, "10.0.0.0/24", master_id="7").master_id == 7


def test_custom_fields_are_copied():
    # pylint: disable=missing-function-docstring
    fields = {"a": 1}
    ip_address = IPAddress(1, "10.0.0.1", custom_fields=fields)
    fields["a"] = 2
    assert ip_address.custom_fields == {"a": 1}


def test_objects_compare_by_id():
    # pylint: disable=missing-function-docstring
    low, high = VLAN(1, 200), VLAN(2, 100)
    assert low < high <= VLAN(2, 300)
    assert high > low >= VLAN(1, 999)
    assert low == VLAN(1, 999)
    assert low != high
    assert hash(low) == hash(VLAN(1, 999))
    assert sorted([high, low]) == [low, high]


#
# Dry-run JSON dump
#


def test_database_defaults_to_empty():
    # pylint: disable=missing-function-docstring
    database = Database("input")
    assert (database.ip_addresses, database.prefixes, database.vlans, database.vrfs) == \
        ({}, {}, {}, {})


def test_database_copies_its_input():
    # pylint: disable=missing-function-docstring
    vlans = {1: VLAN(1, 100)}
    database = Database("input", vlans=vlans)
    vlans[2] = VLAN(2, 200)
    vlans[1].vid = 999
    assert list(database.vlans) == [1]
    assert database.vlans[1].vid == 100


def test_database_str_is_valid_json():
    '''
    An input-only run logs str(database); it has to be valid JSON with
    every object in it.
    '''

    database = Database(
        "input",
        ip_addresses={1: IPAddress(1, "10.0.0.1"), 2: IPAddress(2, "2001:db8::1")},
        prefixes={1: Prefix(1, "10.0.0.0/24", vlan_id=1, vrf_id=1)},
        vlans={1: VLAN(1, 100, name="servers")},
        vrfs={1: VRF(1, "65000:1", name="customer")},
    )

    dump = json.loads(str(database))

    assert dump["name"] == "input"
    assert sorted(ip["address"] for ip in dump["ip_addresses"]) == ["10.0.0.1", "2001:db8::1"]
    assert [prefix["prefix"] for prefix in dump["prefixes"]] == ["10.0.0.0/24"]
    assert [vlan["vid"] for vlan in dump["vlans"]] == [100]
    assert [vrf["rd"] for vrf in dump["vrfs"]] == ["65000:1"]


def test_empty_database_str_is_valid_json():
    # pylint: disable=missing-function-docstring
    dump = json.loads(str(Database("input")))
    assert dump["prefixes"] == [] and dump["vlans"] == []


#
# VRFs without a route distinguisher
#


@pytest.mark.parametrize("rd", [None, "", "  "])
def test_vrf_without_rd(rd):
    # pylint: disable=missing-function-docstring
    vrf = VRF(1, rd, name="no-rd")

    assert vrf.rd is None
    assert vrf.as_dict()["rd"] is None
    assert str(vrf) == "VRF 1 with no rd name 'no-rd'"


def test_vrf_rd_is_stripped():
    # pylint: disable=missing-function-docstring
    assert VRF(1, " 65000:1 ").rd == "65000:1"


#
# Objects that would be merged
#


def test_no_conflicts():
    # pylint: disable=missing-function-docstring
    database = Database(
        "input",
        vrfs={1: VRF(1, "65000:1", name="red")},
        prefixes={1: Prefix(1, "10.0.0.0/24"), 2: Prefix(2, "10.0.0.0/24", vrf_id=1),
                  3: Prefix(3, "10.0.0.0/25")},
        ip_addresses={1: IPAddress(1, "10.0.0.5/24"), 2: IPAddress(2, "10.0.0.5/24", vrf_id=1),
                      3: IPAddress(3, "10.0.0.6/24")},
    )

    assert not database.conflicts()


def test_prefix_conflict():
    '''
    The same prefix outside a VRF in different sections. VRF ID 0 is
    phpIPAM's "no VRF".
    '''

    database = Database("input", prefixes={
        10: Prefix(10, "10.0.0.0/24", description="Customer A LAN", section_id=1),
        20: Prefix(20, "10.0.0.0/24", description="Customer B LAN", section_id=2, vrf_id=0),
    })

    assert database.conflicts() == [
        "prefix 10.0.0.0/24 in the global table: 2 input prefixes: "
        "ID 10 (section 1) 'Customer A LAN'; ID 20 (section 2) 'Customer B LAN'",
    ]


def test_ip_address_conflict_ignores_prefix_length():
    # pylint: disable=missing-function-docstring
    database = Database(
        "input",
        vrfs={1: VRF(1, "65000:1", name="red")},
        ip_addresses={1: IPAddress(1, "10.0.0.5/16", vrf_id=1, prefix_id=7),
                      2: IPAddress(2, "10.0.0.5/24", vrf_id=1, prefix_id=8, description="web")},
    )

    assert database.conflicts() == [
        "IP address 10.0.0.5 in VRF 'red' (RD 65000:1): 2 input addresses: "
        "ID 1 (prefix 7); ID 2 (prefix 8) 'web'",
    ]


def test_vrf_rd_conflict():
    '''
    phpIPAM doesn't require VRF RDs to be unique, but NetBox does.
    '''

    database = Database("input", vrfs={
        1: VRF(1, "65000:1", name="red", description="Customer A"),
        2: VRF(2, " 65000:1 ", name="blue"),
        3: VRF(3, "65000:2", name="green"),
        4: VRF(4, None, name="none-1"),
        5: VRF(5, "", name="none-2"),
    })

    assert database.conflicts() == [
        "VRF RD 65000:1: 2 input VRFs: ID 1 'red' (Customer A); ID 2 'blue'",
    ]


def test_vlan_conflict():
    '''
    phpIPAM can have the same VID twice in an L2 domain ("VLAN duplicate"
    setting, or the API), NetBox matches VLANs on VID and group.
    '''

    database = Database(
        "input",
        vlan_groups={2: VLANGroup(2, "Site B")},
        vlans={
            1: VLAN(1, 100, name="servers"),
            2: VLAN(2, 100, name="old servers", description="unused"),
            3: VLAN(3, 100, name="servers", group_id=2),
            4: VLAN(4, 100, name="more servers", group_id=2),
            5: VLAN(5, 101, name="servers", group_id=2),
            6: VLAN(6, 200, group_id=7),
            7: VLAN(7, 200, group_id=7),
        },
    )

    assert database.conflicts() == [
        "VLAN 100 in no VLAN group (the default L2 domain): 2 input VLANs: "
        "ID 1 'servers'; ID 2 'old servers' (unused)",
        "VLAN 100 in VLAN group 'Site B' (ID 2): 2 input VLANs: "
        "ID 3 'servers'; ID 4 'more servers'",
        "VLAN 200 in VLAN group ID 7: 2 input VLANs: ID 6; ID 7",
    ]


@pytest.mark.parametrize("vrfs, text", [
    ({1: VRF(1, None, name="blue")}, "VRF 'blue'"),
    ({1: VRF(1, "65000:9")}, "VRF ID 1 (RD 65000:9)"),
    ({}, "VRF ID 1"),
])
def test_conflict_vrf_text(vrfs, text):
    # pylint: disable=missing-function-docstring
    database = Database("input", vrfs=vrfs, prefixes={
        1: Prefix(1, "10.0.0.0/24", vrf_id=1), 2: Prefix(2, "10.0.0.0/24", vrf_id=1),
    })

    assert database.conflicts()[0].startswith("prefix 10.0.0.0/24 in {}: ".format(text))


def test_several_conflicts():
    # pylint: disable=missing-function-docstring
    database = Database(
        "input",
        prefixes={i: Prefix(i, "10.0.{}.0/24".format(i // 2)) for i in range(4)},
        ip_addresses={1: IPAddress(1, "10.0.0.5"), 2: IPAddress(2, "10.0.0.5"),
                      3: IPAddress(3, "10.0.0.5")},
    )

    conflicts = database.conflicts()
    assert len(conflicts) == 3
    assert conflicts[2].startswith("IP address 10.0.0.5 in the global table: 3 input addresses")
