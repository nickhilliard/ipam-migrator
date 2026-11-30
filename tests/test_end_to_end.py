#
# IPAM database migration script
# tests/test_end_to_end.py - phpIPAM to NetBox migration tests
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
End-to-end tests: run the command line tool from the fake phpIPAM
server to the fake NetBox server in conftest.
'''


# pylint: disable=missing-function-docstring,redefined-outer-name


import json
import logging
import sys

import pytest

from ipam_migrator import ipam_migrator


@pytest.fixture(autouse=True)
def reset_main_logger():
    '''
    main() adds handlers to the "ipam-migrator" logger and only removes
    them when it gets to the end.
    '''

    main_logger = logging.getLogger("ipam-migrator")
    handlers = list(main_logger.handlers)
    yield
    for handler in main_logger.handlers[:]:
        if handler not in handlers:
            main_logger.removeHandler(handler)
            handler.close()


@pytest.fixture
def migrate(monkeypatch, endpoint_args, caplog):
    '''
    Run a phpIPAM to NetBox migration, and check that it succeeded and
    logged no errors.
    '''

    def run():
        monkeypatch.setattr(sys, "argv", [
            "ipam-migrator", *endpoint_args["input"], *endpoint_args["output"],
        ])
        with caplog.at_level(logging.INFO):
            assert ipam_migrator.main() == 0
        errors = [rec for rec in caplog.records if rec.levelno >= logging.ERROR]
        assert not errors, "migration logged errors:\n{}".format(caplog.text)

    return run


@pytest.fixture
def phpipam_data(fake_phpipam):
    '''
    A small phpIPAM install: one section, global and VRF subnets, IPv4
    and IPv6, a VLAN, and IP addresses.
    '''

    fake_phpipam.add_vrf(1, "65000:1", name="customer")
    fake_phpipam.add_vlan(1, 100, name="servers")
    fake_phpipam.add_section(1, name="Main")
    fake_phpipam.add_subnet(10, 1, "10.0.0.0", 24, vlan_id=1, description="server lan")
    fake_phpipam.add_subnet(11, 1, "10.1.0.0", 24, vrf_id=1, description="customer lan")
    fake_phpipam.add_subnet(12, 1, "2001:db8::", 64)
    fake_phpipam.add_address(100, 10, "10.0.0.5", hostname="web1.example.com")
    fake_phpipam.add_address(101, 10, "10.0.0.6")
    fake_phpipam.add_address(120, 12, "2001:db8::5")
    return fake_phpipam


def netbox_writes(http):
    '''
    POST and PUT requests sent to NetBox.
    '''

    return [call for call in http.calls
            if call[0] in ("POST", "PUT") and call[1].startswith("https://netbox.test/")]


def related_id(obj, key):
    # pylint: disable=missing-function-docstring
    return obj[key]["id"] if obj[key] else None


def test_migration(migrate, phpipam_data, fake_netbox):
    # pylint: disable=unused-argument
    migrate()

    vrf, = fake_netbox.all("vrfs")
    vlan, = fake_netbox.all("vlans")
    assert (vrf["rd"], vrf["name"]) == ("65000:1", "customer")
    assert (vlan["vid"], vlan["name"]) == (100, "servers")

    prefixes = {p["prefix"]: p for p in fake_netbox.all("prefixes")}
    assert sorted(prefixes) == ["10.0.0.0/24", "10.1.0.0/24", "2001:db8::/64"]
    assert related_id(prefixes["10.0.0.0/24"], "vlan") == vlan["id"]
    assert prefixes["10.0.0.0/24"]["description"] == "server lan"
    assert related_id(prefixes["10.1.0.0/24"], "vrf") == vrf["id"]
    assert related_id(prefixes["2001:db8::/64"], "vrf") is None

    ip_addresses = {ip["address"].split("/")[0]: ip for ip in fake_netbox.all("ip-addresses")}
    assert sorted(ip_addresses) == ["10.0.0.5", "10.0.0.6", "2001:db8::5"]
    assert ip_addresses["10.0.0.5"]["dns_name"] == "web1.example.com"


def test_migration_rerun_creates_no_duplicates(migrate, phpipam_data, fake_netbox, http):
    '''
    A re-run with the same input writes nothing: NetBox already has it all.
    '''

    # pylint: disable=unused-argument
    migrate()
    first = {kind: [dict(obj) for obj in fake_netbox.all(kind)] for kind in fake_netbox.objects}
    writes = netbox_writes(http)
    assert {method for method, _, _ in writes} == {"POST"}

    migrate()

    assert {kind: fake_netbox.all(kind) for kind in fake_netbox.objects} == first
    assert netbox_writes(http) == writes


def test_migration_rerun_updates_changed_objects(migrate, phpipam_data, fake_netbox, http):
    '''
    A re-run writes only the objects that changed in phpIPAM.
    '''

    migrate()
    writes = netbox_writes(http)
    phpipam_data.routes["subnets/10/addresses"][0]["description"] = "new description"

    migrate()

    rerun_writes = netbox_writes(http)[len(writes):]
    assert [(method, json.loads(kwargs["data"])["description"])
            for method, _, kwargs in rerun_writes] == [("PUT", "new description")]


def test_migration_with_string_values(migrate, phpipam_data, fake_netbox):
    '''
    Older phpIPAM versions return IDs and numbers as strings.
    '''

    migrate()
    expected = {kind: [dict(obj) for obj in fake_netbox.all(kind)] for kind in fake_netbox.objects}
    fake_netbox.objects = {kind: {} for kind in fake_netbox.objects}
    phpipam_data.stringify()

    migrate()

    for kind, objs in expected.items():
        assert [{k: v for k, v in obj.items() if k != "id" and not isinstance(v, dict)}
                for obj in objs] == \
            [{k: v for k, v in obj.items() if k != "id" and not isinstance(v, dict)}
             for obj in fake_netbox.all(kind)], kind


def test_rerun_after_changes_in_phpipam(migrate, monkeypatch, endpoint_args, phpipam_data,
                                       fake_netbox, caplog):
    '''
    Changes in phpIPAM after a migration update the NetBox objects written
    from the same phpIPAM objects, instead of adding new ones; objects
    deleted in phpIPAM are reported, and deleted with --prune.
    '''

    # pylint: disable=too-many-arguments,too-many-positional-arguments
    migrate()
    counts = {kind: len(objs) for kind, objs in fake_netbox.objects.items()}

    routes = phpipam_data.routes
    routes["vrfs"][0]["rd"] = "65000:9"                     # change a VRF's RD
    routes["sections/1/subnets"][2]["vrfId"] = 1            # move a subnet into the VRF
    routes["sections/1/subnets"][0]["mask"] = "23"          # resize a subnet
    del routes["subnets/10/addresses"][1]                   # delete an address

    migrate()

    assert {kind: len(objs) for kind, objs in fake_netbox.objects.items()} == counts
    vrf, = fake_netbox.all("vrfs")
    assert vrf["rd"] == "65000:9"
    prefixes = {p["custom_fields"]["phpipam_id"]: p for p in fake_netbox.all("prefixes")}
    assert prefixes[10]["prefix"] == "10.0.0.0/23"
    assert related_id(prefixes[12], "vrf") == vrf["id"]
    assert "NetBox IP address '10.0.0.6/24' (NetBox ID" in caplog.text
    assert "is no longer in the input" in caplog.text

    monkeypatch.setattr(sys, "argv", [
        "ipam-migrator", *endpoint_args["input"], *endpoint_args["output"], "--prune",
    ])
    assert ipam_migrator.main() == 0
    assert sorted(ip["address"] for ip in fake_netbox.all("ip-addresses")) == \
        ["10.0.0.5/23", "2001:db8::5/64"]


def test_ip_addresses_are_in_the_vrf_of_their_subnet(migrate, fake_phpipam, fake_netbox):
    '''
    The same address in a global subnet and a VRF subnet becomes two
    NetBox addresses, each in the VRF of its subnet, also on a re-run.
    '''

    fake_phpipam.add_vrf(1, "65000:1", name="customer")
    fake_phpipam.add_vlan(1, 100)
    fake_phpipam.add_section(1)
    fake_phpipam.add_subnet(10, 1, "10.0.0.0", 24)
    fake_phpipam.add_subnet(11, 1, "10.0.0.0", 24, vrf_id=1)
    fake_phpipam.add_address(100, 10, "10.0.0.5", hostname="global.example.com")
    fake_phpipam.add_address(110, 11, "10.0.0.5", hostname="customer.example.com")

    migrate()
    migrate()

    vrf, = fake_netbox.all("vrfs")
    vrfs_by_name = {ip["dns_name"]: related_id(ip, "vrf")
                    for ip in fake_netbox.all("ip-addresses")}
    assert vrfs_by_name == {"global.example.com": None, "customer.example.com": vrf["id"]}


def test_migration_with_missing_references(migrate, fake_phpipam, fake_netbox, caplog):
    '''
    Subnets pointing to a VLAN or VRF that doesn't exist (any more) don't
    stop the migration. A subnet in a missing VRF is skipped with its
    addresses; one in a missing VLAN is written without it.
    '''

    fake_phpipam.add_vrf(1, "65000:1")
    fake_phpipam.add_vlan(1, 100)
    fake_phpipam.add_section(1)
    fake_phpipam.add_subnet(10, 1, "10.0.0.0", 24, vlan_id=7)
    fake_phpipam.add_subnet(11, 1, "10.1.0.0", 24, vrf_id=9)
    fake_phpipam.add_subnet(12, 1, "10.2.0.0", 24, vlan_id=1, vrf_id=1)
    fake_phpipam.add_address(100, 10, "10.0.0.5")
    fake_phpipam.add_address(110, 11, "10.1.0.5")
    fake_phpipam.add_address(120, 12, "10.2.0.5")

    migrate()

    prefixes = {p["prefix"]: p for p in fake_netbox.all("prefixes")}
    assert sorted(prefixes) == ["10.0.0.0/24", "10.2.0.0/24"]
    assert prefixes["10.0.0.0/24"]["vlan"] is None
    assert prefixes["10.2.0.0/24"]["vlan"] is not None
    assert sorted(ip["address"] for ip in fake_netbox.all("ip-addresses")) == \
        ["10.0.0.5/24", "10.2.0.5/24"]
    assert "Skipped 1 prefixes" in caplog.text
    assert "Skipped 1 IP addresses" in caplog.text


@pytest.mark.parametrize("vrfs, vlans", [(False, True), (True, False), (False, False)])
def test_migration_without_vrfs_or_vlans(migrate, fake_phpipam, fake_netbox, vrfs, vlans):
    '''
    A phpIPAM install without VRFs or VLANs (which phpIPAM answers with
    HTTP 404 "No vrfs configured" or "No vlans configured").
    '''

    if vrfs:
        fake_phpipam.add_vrf(1, "65000:1")
    if vlans:
        fake_phpipam.add_vlan(1, 100)
    fake_phpipam.add_section(1)
    fake_phpipam.add_subnet(10, 1, "10.0.0.0", 24)
    fake_phpipam.add_address(100, 10, "10.0.0.5")

    migrate()

    assert len(fake_netbox.all("vrfs")) == int(vrfs)
    assert len(fake_netbox.all("vlans")) == int(vlans)
    assert [p["prefix"] for p in fake_netbox.all("prefixes")] == ["10.0.0.0/24"]
    assert [ip["address"] for ip in fake_netbox.all("ip-addresses")] == ["10.0.0.5/24"]


def test_migration_with_a_rejected_object(monkeypatch, endpoint_args, phpipam_data,
                                          fake_netbox, caplog):
    '''
    An object NetBox rejects is skipped, the rest is migrated, and the
    migration fails (exit status 1).
    '''

    # pylint: disable=unused-argument
    fake_netbox.rejections["prefixes"] = \
        lambda data: {"prefix": ["not today"]} if data["prefix"] == "10.1.0.0/24" else None
    monkeypatch.setattr(sys, "argv", [
        "ipam-migrator", *endpoint_args["input"], *endpoint_args["output"],
    ])

    with caplog.at_level(logging.INFO):
        assert ipam_migrator.main() == 1

    assert sorted(p["prefix"] for p in fake_netbox.all("prefixes")) == \
        ["10.0.0.0/24", "2001:db8::/64"]
    assert len(fake_netbox.all("ip-addresses")) == 3
    assert "1 object(s) were rejected and not written" in caplog.text


def test_migration_with_invalid_hostname(migrate, fake_phpipam, fake_netbox):
    fake_phpipam.add_vrf(1, "65000:1")
    fake_phpipam.add_vlan(1, 100)
    fake_phpipam.add_section(1)
    fake_phpipam.add_subnet(10, 1, "10.0.0.0", 24)
    fake_phpipam.add_address(100, 10, "10.0.0.5", hostname="John's laptop")
    fake_phpipam.add_address(101, 10, "10.0.0.6", hostname="web1.example.com")

    migrate()

    names = {ip["address"]: (ip["dns_name"], ip["comments"])
             for ip in fake_netbox.all("ip-addresses")}
    assert names == {"10.0.0.5/24": ("", "Hostname: John's laptop"),
                     "10.0.0.6/24": ("web1.example.com", "")}


@pytest.fixture
def overlapping_sections(fake_phpipam):
    '''
    Two customer sections using the same subnet, outside a VRF.
    '''

    fake_phpipam.add_vrf(1, "65000:1", name="customer-b")
    fake_phpipam.add_vlan(1, 100)
    fake_phpipam.add_section(1, name="Customer A")
    fake_phpipam.add_section(2, name="Customer B")
    fake_phpipam.add_subnet(10, 1, "10.0.0.0", 24, description="Customer A LAN")
    fake_phpipam.add_subnet(20, 2, "10.0.0.0", 24, description="Customer B LAN")
    fake_phpipam.add_address(100, 10, "10.0.0.5")
    fake_phpipam.add_address(200, 20, "10.0.0.5")
    return fake_phpipam


@pytest.mark.parametrize("dry_run", [False, True])
def test_overlapping_sections_are_not_merged(monkeypatch, endpoint_args, overlapping_sections,
                                             fake_netbox, http, caplog, dry_run):
    '''
    Nothing is written, and the objects that would be merged are listed.
    '''

    # pylint: disable=too-many-arguments,too-many-positional-arguments,unused-argument
    monkeypatch.setattr(sys, "argv", [
        "ipam-migrator", *endpoint_args["input"], *endpoint_args["output"],
        *(["--dry-run"] if dry_run else []),
    ])

    with caplog.at_level(logging.INFO):
        assert ipam_migrator.main() == 1

    errors = [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
    assert errors == [
        "would be merged: prefix 10.0.0.0/24 in the global table: 2 input prefixes: "
        "ID 10 (section 1) 'Customer A LAN'; ID 20 (section 2) 'Customer B LAN'",
        "would be merged: IP address 10.0.0.5 in the global table: 2 input addresses: "
        "ID 100 (prefix 10); ID 200 (prefix 20)",
        "2 set(s) of input objects would each be merged into one object, see the errors above, "
        "and \"Overlapping address space\" in the README: nothing was written",
    ]
    assert not [call for call in http.calls if call[1].startswith("https://netbox.test/")]
    assert ("Input database:" in caplog.text) == dry_run


def test_vrfs_with_the_same_rd_are_not_merged(monkeypatch, endpoint_args, fake_phpipam,
                                               fake_netbox, http, caplog):
    '''
    phpIPAM allows two VRFs with the same RD, NetBox doesn't.
    '''

    # pylint: disable=too-many-arguments,too-many-positional-arguments,unused-argument
    fake_phpipam.add_vrf(1, "65000:1", name="red")
    fake_phpipam.add_vrf(2, "65000:1", name="blue")
    fake_phpipam.add_vlan(1, 100)
    fake_phpipam.add_section(1)
    monkeypatch.setattr(sys, "argv", [
        "ipam-migrator", *endpoint_args["input"], *endpoint_args["output"],
    ])

    assert ipam_migrator.main() == 1

    errors = [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
    assert errors[0] == "would be merged: VRF RD 65000:1: 2 input VRFs: ID 1 'red'; ID 2 'blue'"
    assert not [call for call in http.calls if call[1].startswith("https://netbox.test/")]


def test_vlans_with_the_same_vid_are_not_merged(monkeypatch, endpoint_args, fake_phpipam,
                                                 fake_netbox, http, caplog):
    '''
    Two phpIPAM VLANs with the same number in the same L2 domain.
    '''

    # pylint: disable=too-many-arguments,too-many-positional-arguments,unused-argument
    fake_phpipam.add_l2domain(2, "Site B")
    fake_phpipam.add_vlan(1, 100, name="servers", domain_id=2)
    fake_phpipam.add_vlan(2, 100, name="old servers", domain_id=2)
    fake_phpipam.add_vlan(3, 100, name="servers")
    fake_phpipam.add_vrf(1, "65000:1")
    fake_phpipam.add_section(1)
    monkeypatch.setattr(sys, "argv", [
        "ipam-migrator", *endpoint_args["input"], *endpoint_args["output"],
    ])

    assert ipam_migrator.main() == 1

    errors = [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
    assert errors[0] == "would be merged: VLAN 100 in VLAN group 'Site B' (ID 2): " \
        "2 input VLANs: ID 1 'servers'; ID 2 'old servers'"
    assert len(errors) == 2
    assert not [call for call in http.calls if call[1].startswith("https://netbox.test/")]


@pytest.mark.parametrize("side", ["input", "output"])
def test_wrong_secret_is_one_error_line(monkeypatch, endpoint_args, fake_phpipam, fake_netbox,
                                        caplog, side):
    '''
    A wrong phpIPAM password or NetBox token is logged as one error, with
    the traceback only at debug level.
    '''

    # pylint: disable=too-many-arguments,too-many-positional-arguments,unused-argument
    fake_phpipam.add_section(1)
    fake_phpipam.add_subnet(10, 1, "10.0.0.0", 24)
    args = {name: list(endpoint_args[name]) for name in ("input", "output")}
    secret = args[side].index("--{}-secret".format(side)) + 1
    args[side][secret] = "wrong"
    monkeypatch.setattr(sys, "argv", ["ipam-migrator", *args["input"], *args["output"],
                                      "--log-level", "DEBUG"])

    with caplog.at_level(logging.DEBUG):
        assert ipam_migrator.main() == 1

    errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert len(errors) == 1 and not errors[0].exc_info
    assert ("check the {} ".format("phpIPAM user name" if side == "input" else "NetBox API"))\
        in errors[0].getMessage()
    assert [r for r in caplog.records if r.levelno == logging.DEBUG and r.exc_info]


@pytest.mark.parametrize("output", [True, False])
def test_dry_run_reports_unsupported_vlans(monkeypatch, endpoint_args, fake_phpipam, http,
                                           caplog, output):
    '''
    A dry run reports VLANs that NetBox can't hold, which a migration would
    skip, with or without the output endpoint.
    '''

    # pylint: disable=too-many-arguments,too-many-positional-arguments,unused-argument
    fake_phpipam.add_vlan(1, 4095, name="reserved")
    fake_phpipam.add_vlan(2, 100, name="servers")
    fake_phpipam.add_section(1)
    monkeypatch.setattr(sys, "argv", [
        "ipam-migrator", *endpoint_args["input"],
        *(endpoint_args["output"] if output else []), "--dry-run",
    ])

    with caplog.at_level(logging.INFO):
        assert ipam_migrator.main() == 0

    assert [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING] == [
        "would be skipped: VLAN 4095 with name 'reserved' (input ID 1): NetBox only accepts "
        "VLAN numbers 1 to 4094, so its prefixes are written without a VLAN",
    ]


def test_dry_run_reports_unsupported_vlans_with_conflicts(monkeypatch, endpoint_args,
                                                          fake_phpipam, caplog):
    '''
    Objects that would be skipped are reported even if there are objects
    that would be merged, so that one dry run lists both.
    '''

    fake_phpipam.add_vlan(1, 4095, name="reserved")
    fake_phpipam.add_vlan(2, 100, name="servers")
    fake_phpipam.add_vlan(3, 100, name="servers-old")
    fake_phpipam.add_section(1)
    monkeypatch.setattr(sys, "argv", ["ipam-migrator", *endpoint_args["input"], "--dry-run"])

    with caplog.at_level(logging.INFO):
        assert ipam_migrator.main() == 1

    messages = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert messages[0].startswith("would be skipped: VLAN 4095")
    assert messages[1].startswith("would be merged: VLAN 100 in no VLAN group")


def test_migration_with_unsupported_vlan(migrate, fake_phpipam, fake_netbox):
    '''
    phpIPAM accepts VLAN 0 and 4095, NetBox doesn't: the VLAN is skipped,
    and the migration succeeds.
    '''

    fake_phpipam.add_vlan(1, 0, name="vlan-zero")
    fake_phpipam.add_vrf(1, "65000:1")
    fake_phpipam.add_section(1)
    fake_phpipam.add_subnet(10, 1, "10.0.0.0", 24, vlan_id=1)

    migrate()

    prefix, = fake_netbox.all("prefixes")
    assert prefix["vlan"] is None and not fake_netbox.all("vlans")


def test_overlapping_sections_in_vrfs(migrate, overlapping_sections, fake_netbox):
    '''
    The fix from the README: put one section's subnet in a VRF in phpIPAM.
    '''

    overlapping_sections.routes["sections/2/subnets"][0]["vrfId"] = "1"

    migrate()

    vrf, = fake_netbox.all("vrfs")
    assert sorted(related_id(p, "vrf") or 0 for p in fake_netbox.all("prefixes")) == \
        [0, vrf["id"]]
    assert sorted(related_id(ip, "vrf") or 0 for ip in fake_netbox.all("ip-addresses")) == \
        [0, vrf["id"]]


def test_migration_without_subnets(migrate, fake_phpipam, fake_netbox):
    '''
    Sections without subnets ("No subnets found") are not an error.
    '''

    fake_phpipam.add_vrf(1, "65000:1")
    fake_phpipam.add_vlan(1, 100)
    fake_phpipam.add_section(1)
    fake_phpipam.add_section(2)

    migrate()

    assert len(fake_netbox.all("vrfs")) == 1 and len(fake_netbox.all("vlans")) == 1
    assert not fake_netbox.all("prefixes") and not fake_netbox.all("ip-addresses")


def test_migration_vrfs_without_rd(migrate, fake_phpipam, fake_netbox):
    fake_phpipam.add_vrf(1, None, name="red")
    fake_phpipam.add_vrf(2, "", name="blue")
    fake_phpipam.add_vlan(1, 100)
    fake_phpipam.add_section(1)
    fake_phpipam.add_subnet(10, 1, "10.0.0.0", 24, vrf_id=1)
    fake_phpipam.add_subnet(11, 1, "10.0.0.0", 24, vrf_id=2)

    migrate()
    migrate()

    vrfs = {vrf["name"]: vrf for vrf in fake_netbox.all("vrfs")}
    assert sorted(vrfs) == ["blue", "red"]
    assert sorted(related_id(p, "vrf") for p in fake_netbox.all("prefixes")) == \
        sorted([vrfs["red"]["id"], vrfs["blue"]["id"]])


def test_ip_addresses_keep_their_mask(migrate, phpipam_data, fake_netbox):
    '''
    IP addresses get the prefix length of their phpIPAM subnet.
    '''

    # pylint: disable=unused-argument
    migrate()

    assert sorted(ip["address"] for ip in fake_netbox.all("ip-addresses")) == \
        ["10.0.0.5/24", "10.0.0.6/24", "2001:db8::5/64"]


def test_same_vid_in_different_l2_domains(migrate, fake_phpipam, fake_netbox):
    fake_phpipam.add_l2domain(1, "default")
    fake_phpipam.add_l2domain(2, "Site B")
    fake_phpipam.add_vlan(1, 200, name="site-a-users", domain_id=1)
    fake_phpipam.add_vlan(2, 200, name="site-b-users", domain_id=2)
    fake_phpipam.add_vrf(1, "65000:1")
    fake_phpipam.add_section(1)
    fake_phpipam.add_subnet(10, 1, "10.2.0.0", 24, vlan_id=2)

    migrate()

    vlans = {vlan["name"]: vlan for vlan in fake_netbox.all("vlans")}
    assert sorted(vlans) == ["site-a-users", "site-b-users"]
    prefix, = fake_netbox.all("prefixes")
    assert related_id(prefix, "vlan") == vlans["site-b-users"]["id"]
