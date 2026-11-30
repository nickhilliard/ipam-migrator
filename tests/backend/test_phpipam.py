#
# IPAM database migration script
# tests/backend/test_phpipam.py - tests for the phpIPAM backend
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
Tests for the phpIPAM backend, against the fake phpIPAM server in conftest.
'''


# pylint: disable=missing-function-docstring


import datetime
import ipaddress
import logging

import pytest

from ipam_migrator.backend.phpipam import PhpIPAM
from ipam_migrator.exception import APIAuthError
from ipam_migrator.exception import APIReadError
from ipam_migrator.exception import AuthMethodUnsupportedError
from ipam_migrator.exception import UnsupportedVersionError


#
# Login and token
#


def test_logs_in_once_and_reuses_token(phpipam, fake_phpipam, http):
    fake_phpipam.add_section(1)

    phpipam.api_read("sections")
    phpipam.api_read("sections")

    assert fake_phpipam.logins == 1
    gets = http.methods("GET")
    assert [call[2]["headers"]["phpipam-token"] for call in gets] == ["token-1", "token-1"]


def test_logs_in_again_after_token_expiry(phpipam, fake_phpipam, http):
    fake_phpipam.add_section(1)

    phpipam.api_read("sections")
    fake_phpipam.clock = datetime.timedelta(hours=7)
    assert phpipam.api_read("sections")

    assert fake_phpipam.logins == 2
    assert [call[0] for call in http.calls] == ["POST", "GET", "GET", "POST", "GET"]


@pytest.mark.parametrize("utc_offset", [13, -12, 0])
def test_server_time_zone_does_not_matter(phpipam, fake_phpipam, utc_offset):
    '''
    phpIPAM gives a token's expiry time in its local time. A server
    ahead of UTC made expired tokens look valid; one behind UTC made
    valid tokens look expired, so every request logged in again.
    '''

    fake_phpipam.add_section(1)
    fake_phpipam.utc_offset = datetime.timedelta(hours=utc_offset)
    fake_phpipam.token_lifetime = datetime.timedelta(hours=1)

    for _ in range(3):
        phpipam.api_read("sections")
    assert fake_phpipam.logins == 1

    fake_phpipam.clock = datetime.timedelta(hours=2)
    for _ in range(3):
        phpipam.api_read("sections")
    assert fake_phpipam.logins == 2


def test_still_rejected_after_new_login(phpipam, fake_phpipam):
    '''
    A request that is rejected again with a new token (e.g. for lack of
    permissions) is an error, and isn't retried again.
    '''

    fake_phpipam.errors["sections"] = (403, "Access denied")

    with pytest.raises(APIReadError, match="Access denied"):
        phpipam.api_read("sections")
    assert fake_phpipam.logins == 2


def test_other_errors_are_not_retried(phpipam, fake_phpipam):
    fake_phpipam.errors["sections"] = (500, "boom")

    with pytest.raises(APIReadError, match="boom"):
        phpipam.api_read("sections")
    assert fake_phpipam.logins == 1


def test_token_rejected_in_body_only(phpipam, fake_phpipam, http):
    '''
    A rejection with HTTP status 200, and the code in the response body.
    '''

    fake_phpipam.add_section(1)
    phpipam.api_read("sections")
    http.respond_with(200, {"code": 403, "success": False, "message": "Token expired"})

    assert phpipam.api_read("sections")
    assert fake_phpipam.logins == 2


def test_login_uses_http_basic_auth(phpipam, fake_phpipam, http):
    fake_phpipam.add_section(1)
    phpipam.api_read("sections")

    method, url, kwargs = http.calls[0]
    assert (method, url) == ("POST", "https://phpipam.test/api/app/user/")
    assert (kwargs["auth"].username, kwargs["auth"].password) == ("apiuser", "s3cret")


def test_ssl_verify_setting_is_passed_on(logger, fake_phpipam, http):
    fake_phpipam.add_section(1)
    backend = PhpIPAM(logger, "input", "https://phpipam.test/api/app", "login",
                      ["apiuser", "s3cret"], False)

    backend.api_read("sections")

    assert [call[2]["verify"] for call in http.calls] == [False, False]


def test_wrong_password_fails(logger, fake_phpipam):
    # pylint: disable=unused-argument
    backend = PhpIPAM(logger, "input", "https://phpipam.test/api/app", "login",
                      ["apiuser", "wrong"], True)

    with pytest.raises(APIAuthError, match="Invalid username or password.*check the phpIPAM "
                                           "user name and password"):
        backend.api_read("sections")


@pytest.mark.parametrize("text, message", [
    ("Authentication failed", "authentication failed"),
    ("", "empty response"),
])
def test_unusual_login_responses_fail(phpipam, http, text, message):
    http.respond_with(500, text=text)

    with pytest.raises(APIAuthError, match=message):
        phpipam.api_read("sections")


@pytest.mark.parametrize("body", [
    {"success": True, "code": 200, "data": {}},
    {"success": True, "code": 200, "data": None},
    {"success": True, "code": 200},
])
def test_login_without_token_fails(phpipam, http, body):
    http.respond_with(200, body)

    with pytest.raises(APIAuthError, match="no token in the response"):
        phpipam.api_read("sections")


def test_login_failure_without_code(phpipam, http):
    http.respond_with(500, {"success": False, "message": "nope"})

    with pytest.raises(APIAuthError, match=r"ERROR 500: .*\(nope\)"):
        phpipam.api_read("sections")


@pytest.mark.parametrize("method", ["key", "token"])
def test_only_login_auth_is_supported(logger, method):
    with pytest.raises(AuthMethodUnsupportedError, match="'login'"):
        PhpIPAM(logger, "input", "https://phpipam.test/api/app", method, ["x"], True)


def test_rejected_token_is_renewed(phpipam, fake_phpipam):
    fake_phpipam.add_section(1)
    phpipam.api_read("sections")
    fake_phpipam.rejected_tokens.add("token-1")

    assert phpipam.api_read("sections")
    assert fake_phpipam.logins == 2


#
# Subnet and address read
#


def test_reads_prefixes_from_all_sections(phpipam, fake_phpipam):
    fake_phpipam.add_section(1)
    fake_phpipam.add_section(2)
    fake_phpipam.add_section(3)  # no subnets: "No subnets found"
    fake_phpipam.add_subnet(10, 1, "10.0.0.0", 24)
    fake_phpipam.add_subnet(11, 1, "2001:db8::", 64)
    fake_phpipam.add_subnet(20, 2, "192.0.2.0", 25)

    prefixes = phpipam.prefixes_read_from_sections(phpipam.sections_read())

    assert sorted(str(prefix.prefix) for prefix in prefixes.values()) == \
        ["10.0.0.0/24", "192.0.2.0/25", "2001:db8::/64"]


@pytest.mark.parametrize("subnet, mask", [(None, None), ("10.9.0.0", None), (None, "24")])
def test_subnets_without_network_are_skipped(phpipam, fake_phpipam, caplog, subnet, mask):
    fake_phpipam.add_section(1)
    fake_phpipam.add_subnet(10, 1, "10.0.0.0", 24)
    fake_phpipam.add_subnet(11, 1, subnet, mask, description="broken subnet")

    with caplog.at_level(logging.WARNING):
        prefixes = phpipam.prefixes_read_from_sections(phpipam.sections_read())

    assert [str(prefix.prefix) for prefix in prefixes.values()] == ["10.0.0.0/24"]
    assert "invalid subnet data" in caplog.text
    assert "broken subnet" in caplog.text


@pytest.mark.parametrize("subnet, mask", [(None, None), ("0.0.0.0", ""), ("0.0.0.0", "0")])
def test_folders_are_skipped_quietly(phpipam, fake_phpipam, http, caplog, subnet, mask):
    '''
    Folders aren't subnets: they are skipped, logged at debug level only,
    and their addresses aren't read.
    '''

    # pylint: disable=too-many-arguments,too-many-positional-arguments
    fake_phpipam.add_section(1)
    fake_phpipam.add_folder(5, 1, "Customers", subnet, mask)
    fake_phpipam.add_subnet(10, 1, "10.0.0.0", 24)

    with caplog.at_level(logging.DEBUG):
        database = phpipam.database_read(read_vlans=False, read_vrfs=False)

    assert [str(prefix.prefix) for prefix in database.prefixes.values()] == ["10.0.0.0/24"]
    folder_records = [r for r in caplog.records if "Customers" in r.getMessage()]
    assert [(r.levelno, r.getMessage()) for r in folder_records] == \
        [(logging.DEBUG, "skipping folder ID 5 'Customers'")]
    assert not [call for call in http.calls if "subnets/5/" in call[1]]


@pytest.mark.parametrize("data, folder", [
    ({"isFolder": "1"}, True),
    ({"isFolder": "0"}, False),
    ({"isFolder": None}, False),
    ({"isFolder": ""}, False),
    ({}, False),
])
def test_is_folder(data, folder):
    assert PhpIPAM.is_folder(data) is folder


def test_reads_addresses_from_all_prefixes(phpipam, fake_phpipam):
    fake_phpipam.add_section(1)
    fake_phpipam.add_subnet(10, 1, "10.0.0.0", 24)
    fake_phpipam.add_subnet(11, 1, "10.1.0.0", 24)  # no addresses: "No addresses found"
    fake_phpipam.add_subnet(12, 1, "2001:db8::", 64)
    fake_phpipam.add_address(100, 10, "10.0.0.1")
    fake_phpipam.add_address(101, 10, "10.0.0.2")
    fake_phpipam.add_address(120, 12, "2001:db8::1")

    database = phpipam.database_read(read_vlans=False, read_vrfs=False)

    assert sorted(ip.with_prefix_length() for ip in database.ip_addresses.values()) == \
        ["10.0.0.1/24", "10.0.0.2/24", "2001:db8::1/64"]


@pytest.mark.parametrize("path", ["sections/1/subnets", "subnets/10/addresses"])
def test_other_read_errors_are_raised(phpipam, fake_phpipam, path):
    fake_phpipam.add_section(1)
    fake_phpipam.add_subnet(10, 1, "10.0.0.0", 24)
    fake_phpipam.errors[path] = (500, "database is on fire")

    with pytest.raises(APIReadError, match="database is on fire"):
        phpipam.database_read(read_vlans=False, read_vrfs=False)


def test_empty_response_is_an_error(phpipam, fake_phpipam, http):
    fake_phpipam.add_section(1)
    phpipam.api_authenticate()
    http.respond_with(502, text="")

    with pytest.raises(APIReadError, match="empty response"):
        phpipam.api_read("sections")


def test_database_read_can_skip_object_types(phpipam, fake_phpipam, http):
    fake_phpipam.add_vlan(1, 100)

    database = phpipam.database_read(read_ip_addresses=False, read_prefixes=False,
                                     read_vrfs=False)

    assert [vlan.vid for vlan in database.vlans.values()] == [100]
    assert database.prefixes == {} and database.vrfs == {}
    assert not any(method == "GET" and ("sections" in url or "vrfs" in url)
                   for method, url, _ in http.calls)


#
# VLAN and VRF read paths
#


def test_vlans_bulk_get(phpipam, fake_phpipam, http):
    fake_phpipam.add_vlan(1, 100, name="servers")
    fake_phpipam.add_vlan(2, 200, name="clients")

    vlans = phpipam.vlans_read()

    assert sorted((vlan.vid, vlan.name) for vlan in vlans.values()) == \
        [(100, "servers"), (200, "clients")]
    assert len(http.methods("GET")) == 1


def test_vrfs_bulk_get(phpipam, fake_phpipam):
    fake_phpipam.add_vrf(1, "65000:1", name="red")
    fake_phpipam.add_vrf(2, "65000:2", name="blue")

    vrfs = phpipam.vrfs_read()

    assert sorted((vrf.rd, vrf.name) for vrf in vrfs.values()) == \
        [("65000:1", "red"), ("65000:2", "blue")]


#
# phpIPAM version
#


def test_vlans_and_vrfs_are_read_first(phpipam, fake_phpipam, http):
    '''
    Listing all VLANs fails on phpIPAM before 1.3, so it is done first.
    '''

    # pylint: disable=unused-argument
    fake_phpipam.add_section(1)
    phpipam.database_read()

    assert [url.rsplit("/api/app/", 1)[1] for method, url, _ in http.calls if method == "GET"] \
        == ["l2domains/", "vlans/", "vrfs/", "sections/", "sections/1/subnets/",
            "addresses/tags/"]


def test_phpipam_before_1_3_is_rejected(phpipam, fake_phpipam, http):
    '''
    phpIPAM before 1.3 can't list all VLANs: it answers "Vlan not found".
    The read fails before reading sections, subnets and addresses.
    '''

    fake_phpipam.bulk_get = False
    fake_phpipam.add_section(1)

    with pytest.raises(UnsupportedVersionError, match="phpIPAM 1.3 or later is required: .* "
                                                      "can't list all VLANs .ERROR 404: Vlan "
                                                      "not found"):
        phpipam.database_read()

    assert not [call for call in http.methods("GET") if "sections" in call[1]]


def test_other_vlan_read_errors_are_not_version_errors(phpipam, fake_phpipam):
    fake_phpipam.errors["vlans"] = (500, "database is on fire")

    with pytest.raises(APIReadError, match="database is on fire"):
        phpipam.vlans_read()


#
# phpIPAM data with no NetBox field of its own
#


def test_address_tags_and_fields(phpipam, fake_phpipam):
    fake_phpipam.add_section(1, name="Datacenter")
    fake_phpipam.add_subnet(10, 1, "10.0.0.0", 24)
    fake_phpipam.add_address(100, 10, "10.0.0.1", tag=3, mac=" 00:00:5e:00:53:01 ",
                             owner="ops", is_gateway=1)
    fake_phpipam.add_address(101, 10, "10.0.0.2")

    database = phpipam.database_read(read_vlans=False, read_vrfs=False)

    first, second = database.ip_addresses[100], database.ip_addresses[101]
    assert (first.tag, first.mac, first.owner, first.is_gateway) == \
        ("Reserved", "00:00:5e:00:53:01", "ops", True)
    assert (second.tag, second.mac, second.owner, second.is_gateway) == ("Used", None, None, False)


def test_custom_and_unknown_address_tags(phpipam, fake_phpipam):
    fake_phpipam.routes["addresses/tags"].append({"id": 5, "type": "Decommissioning"})
    fake_phpipam.add_section(1)
    fake_phpipam.add_subnet(10, 1, "10.0.0.0", 24)
    fake_phpipam.add_address(100, 10, "10.0.0.1", tag=5)
    fake_phpipam.add_address(101, 10, "10.0.0.2", tag=9)

    database = phpipam.database_read(read_vlans=False, read_vrfs=False)

    assert [ip.tag for ip in database.ip_addresses.values()] == ["Decommissioning", "tag 9"]


def test_address_tags_that_cant_be_read(phpipam, fake_phpipam, caplog):
    fake_phpipam.errors["addresses/tags"] = (401, "Unauthorized")
    del fake_phpipam.routes["addresses/tags"]
    fake_phpipam.add_section(1)
    fake_phpipam.add_subnet(10, 1, "10.0.0.0", 24)
    fake_phpipam.add_address(100, 10, "10.0.0.1", tag=4)

    with caplog.at_level(logging.WARNING):
        database = phpipam.database_read(read_vlans=False, read_vrfs=False)

    assert database.ip_addresses[100].tag == "DHCP"
    assert "unable to read phpIPAM's address tags" in caplog.text


def test_subnet_flags_section_and_nesting(phpipam, fake_phpipam):
    fake_phpipam.add_section(1, name="Datacenter")
    fake_phpipam.add_subnet(10, 1, "10.0.0.0", 16)
    fake_phpipam.add_subnet(11, 1, "10.0.1.0", 24, masterSubnetId=10, isPool=1, isFull="1")

    prefixes = phpipam.prefixes_read_from_sections(phpipam.sections_read())

    parent, child = prefixes[10], prefixes[11]
    assert (parent.master_id, parent.is_pool, parent.is_full, parent.section_name) == \
        (None, False, False, "Datacenter")
    assert (child.master_id, child.is_pool, child.is_full) == (10, True, True)


#
# Field mappers
#


def test_section_get():
    section = PhpIPAM.section_get({
        "id": "3", "name": "Customers", "description": "all customers",
        "masterSection": "1", "permissions": "{\"2\":\"2\"}", "strictMode": "1",
        "subnetOrdering": "subnet,asc", "order": "4", "DNS": None,
    })

    assert section.as_dict() == {
        "id": 3, "name": "Customers", "description": "all customers",
        "master_section": 1, "permissions": "{\"2\":\"2\"}", "strict_mode": True,
        "subnet_ordering": "subnet,asc", "order": 4, "dns": None,
    }


@pytest.mark.parametrize("value, strict_mode", [
    ("0", False), ("1", True), ("true", True), ("False", False), (" 1 ", True),
    (0, False), (1, True), (True, True), (False, False), (None, None),
])
def test_section_strict_mode_values(value, strict_mode):
    section = PhpIPAM.section_get({
        "id": "3", "name": "s", "description": None, "masterSection": "0",
        "permissions": None, "strictMode": value, "subnetOrdering": None,
        "order": None, "DNS": None,
    })

    assert section.strict_mode is strict_mode


@pytest.mark.parametrize("value", ["", "2", "yes", "maybe"])
def test_section_strict_mode_invalid(value):
    with pytest.raises(ValueError, match="is not a phpIPAM boolean"):
        PhpIPAM.section_get({
            "id": "3", "name": "s", "description": None, "masterSection": "0",
            "permissions": None, "strictMode": value, "subnetOrdering": None,
            "order": None, "DNS": None,
        })


def test_section_get_strict_mode_off():
    section = PhpIPAM.section_get({
        "id": "3", "name": "s", "description": None, "masterSection": "0",
        "permissions": None, "strictMode": "0", "subnetOrdering": None,
        "order": None, "DNS": None,
    })

    assert section.strict_mode is False


def test_prefix_get():
    prefix = PhpIPAM.prefix_get({
        "id": "10", "subnet": "10.0.0.0", "mask": "24", "description": "lan",
        "vlanId": "5", "vrfId": "2",
    })

    assert prefix.id_get() == 10
    assert prefix.prefix == ipaddress.ip_network("10.0.0.0/24")
    assert (prefix.description, prefix.vlan_id, prefix.vrf_id) == ("lan", 5, 2)


@pytest.mark.parametrize("none_value", ["0", None])
def test_prefix_get_without_vlan_or_vrf(none_value):
    '''
    phpIPAM uses "0" or null for "no VLAN" / "no VRF".
    '''

    prefix = PhpIPAM.prefix_get({
        "id": "10", "subnet": "10.0.0.0", "mask": "24", "description": None,
        "vlanId": none_value, "vrfId": none_value,
    })

    assert not prefix.vlan_id
    assert not prefix.vrf_id


def test_ip_address_get():
    ip_address = PhpIPAM.ip_address_get({
        "id": "100", "ip": "2001:db8::10", "description": "web",
        "hostname": "web1.example.com", "note": "rack 4",
    })

    assert ip_address.id_get() == 100
    assert ip_address.address == ipaddress.ip_address("2001:db8::10")
    assert (ip_address.description, ip_address.hostname, ip_address.note) == \
        ("web", "web1.example.com", "rack 4")


def test_vlan_get():
    vlan = PhpIPAM.vlan_get({
        "id": "7", "number": "300", "name": "voice", "description": "phones", "domainId": "1",
    })

    assert (vlan.id_get(), vlan.vid, vlan.name, vlan.description) == \
        (7, 300, "voice", "phones")


def test_vrf_get():
    vrf = PhpIPAM.vrf_get({"id": "2", "rd": "65000:2", "name": "red", "description": "d"})

    assert (vrf.id_get(), vrf.rd, vrf.name, vrf.description) == (2, "65000:2", "red", "d")


#
# L2 domains (VLAN groups)
#


def test_l2_domains_are_read_as_vlan_groups(phpipam, fake_phpipam):
    fake_phpipam.add_l2domain(1, "default")
    fake_phpipam.add_l2domain(2, "Site B", description="second site")

    vlan_groups = phpipam.vlan_groups_read()

    assert [(g.id_get(), g.name, g.description) for g in vlan_groups.values()] == \
        [(2, "Site B", "second site")]


def test_unreadable_l2_domains_are_a_warning(phpipam, fake_phpipam, caplog):
    fake_phpipam.errors["l2domains"] = (500, "no l2domains controller")

    with caplog.at_level(logging.WARNING):
        assert phpipam.vlan_groups_read() == {}

    assert "no l2domains controller" in caplog.text


@pytest.mark.parametrize("domain_id, group_id", [("1", None), ("2", 2), ("7", None), (None, None)])
def test_vlan_get_group(domain_id, group_id):
    '''
    VLANs get the group of their L2 domain, unless it's the default
    domain or a domain that wasn't read.
    '''

    groups = {2: PhpIPAM.vlan_group_get({"id": "2", "name": "Site B", "description": None})}
    data = {"id": "7", "number": "300", "name": "v", "description": None, "domainId": domain_id}

    assert PhpIPAM.vlan_get(data, groups).group_id == group_id


@pytest.mark.parametrize("rd", [None, ""])
def test_vrf_get_without_rd(rd):
    vrf = PhpIPAM.vrf_get({"id": "2", "rd": rd, "name": "red", "description": None})

    assert vrf.rd is None


def test_ip_address_get_with_prefix_length():
    ip_address = PhpIPAM.ip_address_get({
        "id": "100", "ip": "10.0.0.5", "description": None, "hostname": None, "note": None,
    }, 24)

    assert ip_address.with_prefix_length() == "10.0.0.5/24"


@pytest.mark.parametrize("vrf_id", ["0", None])
def test_addresses_outside_a_vrf_have_no_vrf(phpipam, fake_phpipam, vrf_id):
    fake_phpipam.add_section(1)
    fake_phpipam.add_subnet(10, 1, "10.0.0.0", 24, vrf_id=vrf_id)
    fake_phpipam.add_address(100, 10, "10.0.0.5")

    database = phpipam.database_read(read_vlans=False, read_vrfs=False)

    assert [ip.vrf_id for ip in database.ip_addresses.values()] == [None]


def test_addresses_take_the_vrf_of_their_subnet(phpipam, fake_phpipam):
    fake_phpipam.add_section(1)
    fake_phpipam.add_subnet(10, 1, "10.0.0.0", 24)
    fake_phpipam.add_subnet(11, 1, "10.0.0.0", 24, vrf_id=3)
    fake_phpipam.add_address(100, 10, "10.0.0.5")
    fake_phpipam.add_address(110, 11, "10.0.0.5")

    database = phpipam.database_read(read_vlans=False, read_vrfs=False)

    assert {ip.id_get(): ip.vrf_id for ip in database.ip_addresses.values()} == \
        {100: None, 110: 3}


def test_ip_address_get_with_vrf():
    ip_address = PhpIPAM.ip_address_get({
        "id": "100", "ip": "10.0.0.5", "description": None, "hostname": None, "note": None,
    }, prefix_length=24, vrf_id=3)

    assert ip_address.vrf_id == 3


def test_tls_files_are_passed_on(logger, fake_phpipam, http):
    fake_phpipam.add_section(1)
    backend = PhpIPAM(logger, "input", "https://phpipam.test/api/app", "login",
                      ["apiuser", "s3cret"], "/etc/ca.pem", api_ssl_cert="/etc/client.pem")

    backend.api_read("sections")
    backend.api_read("sections")

    assert [call[0] for call in http.calls] == ["POST", "GET", "GET"]
    assert all(call[2]["verify"] == "/etc/ca.pem" for call in http.calls)
    assert all(call[2]["cert"] == "/etc/client.pem" for call in http.calls)


def test_no_client_cert_by_default(phpipam, fake_phpipam, http):
    fake_phpipam.add_section(1)

    phpipam.api_read("sections")

    assert all(call[2]["cert"] is None for call in http.calls)


def test_one_session_with_timeout(phpipam, fake_phpipam, http):
    '''
    All requests use the backend's session, so its connections are
    reused, and have a timeout.
    '''

    fake_phpipam.add_section(1)
    fake_phpipam.add_vlan(1, 100)

    phpipam.database_read(read_ip_addresses=False, read_prefixes=False, read_vrfs=False)

    assert [call[0] for call in http.calls] == ["POST", "GET", "GET"]
    assert all(session is phpipam.session for session in http.sessions)
    assert all(call[2]["timeout"] == 60 for call in http.calls)


def test_timeout_setting(logger, fake_phpipam, http):
    fake_phpipam.add_section(1)
    backend = PhpIPAM(logger, "input", "https://phpipam.test/api/app", "login",
                      ["apiuser", "s3cret"], True, api_timeout=2.5)

    backend.api_read("sections")

    assert [call[2]["timeout"] for call in http.calls] == [2.5, 2.5]


def test_close(phpipam, monkeypatch):
    closed = []
    monkeypatch.setattr(phpipam.session, "close", lambda: closed.append(True))

    phpipam.close()

    assert closed == [True]


#
# Empty lists
#


@pytest.mark.parametrize("read", ["vlans_read", "vrfs_read", "vlan_groups_read"])
def test_empty_lists(phpipam, fake_phpipam, caplog, read):
    '''
    phpIPAM answers a request for an empty list with HTTP 404 and e.g.
    "No vrfs configured".
    '''

    # pylint: disable=unused-argument
    with caplog.at_level(logging.WARNING):
        assert getattr(phpipam, read)() == {}

    assert not caplog.records


@pytest.mark.parametrize("controller", ["vlans", "vrfs"])
def test_other_list_errors_are_raised(phpipam, fake_phpipam, controller):
    fake_phpipam.errors[controller] = (500, "database is on fire")

    with pytest.raises(APIReadError, match="database is on fire"):
        getattr(phpipam, "{}_read".format(controller))()


#
# Error responses that aren't JSON
#


NGINX_502 = "<html><head><title>502 Bad Gateway</title></head><body>" \
    "<center><h1>502 Bad Gateway</h1></center><hr><center>nginx</center></body></html>"


def test_login_html_error(phpipam, http):
    http.respond_with(502, text=NGINX_502)

    with pytest.raises(APIAuthError, match="ERROR 502: failed to receive authentication token "
                                           "from phpIPAM .response isn't JSON: 502 Bad Gateway"):
        phpipam.api_read("sections")


def test_read_html_error(phpipam, http):
    phpipam.api_authenticate()
    http.respond_with(502, text=NGINX_502)

    with pytest.raises(APIReadError) as exc:
        phpipam.api_read("sections")

    assert str(exc.value) == "ERROR 502: response isn't JSON: 502 Bad Gateway 502 Bad Gateway nginx"


def test_html_403_renews_the_token(phpipam, fake_phpipam, http):
    '''
    A 403 that isn't JSON is still treated as a rejected token.
    '''

    fake_phpipam.add_section(1)
    phpipam.api_authenticate()
    http.respond_with(403, text="<h1>Forbidden</h1>")

    assert phpipam.api_read("sections")
    assert fake_phpipam.logins == 2


def test_section_and_prefix_ids(phpipam, fake_phpipam):
    '''
    Prefixes know their section, and addresses their prefix (subnet), for
    messages about objects that would be merged.
    '''

    fake_phpipam.add_section(3)
    fake_phpipam.add_subnet(10, 3, "10.0.0.0", 24)
    fake_phpipam.add_address(100, 10, "10.0.0.5")

    database = phpipam.database_read(read_vlans=False, read_vrfs=False)

    assert [p.section_id for p in database.prefixes.values()] == [3]
    assert [ip.prefix_id for ip in database.ip_addresses.values()] == [10]
