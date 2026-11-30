#
# IPAM database migration script
# tests/backend/test_netbox.py - tests for the NetBox backend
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
Tests for the NetBox backend, against the fake NetBox server in conftest.

The write tests go through database_write and the *_write methods, not
obj_write, so that they don't depend on how existing objects are matched.
'''


# pylint: disable=missing-function-docstring


import json
import logging
import re

import pytest

from ipam_migrator.backend.netbox import NetBox
from ipam_migrator.db.database import Database
from ipam_migrator.db.ip_address import IPAddress
from ipam_migrator.db.prefix import Prefix
from ipam_migrator.db.vlan import VLAN
from ipam_migrator.db.vlan_group import VLANGroup
from ipam_migrator.db.vrf import VRF
from ipam_migrator.exception import APIGetError
from ipam_migrator.exception import APIReadError
from ipam_migrator.exception import APIWriteError
from ipam_migrator.exception import AuthMethodUnsupportedError
from ipam_migrator.exception import CustomFieldError
from ipam_migrator.exception import PruneIncompleteError
from ipam_migrator.exception import WriteIncompleteError


def by_key(objects, key):
    '''
    Index fake NetBox objects by one of their fields.
    '''

    return {obj[key]: obj for obj in objects}


def related_id(obj, key):
    '''
    ID of a nested related object, or None.
    '''

    return obj[key]["id"] if obj[key] else None


#
# HTTP status handling
#


@pytest.mark.parametrize("method, token", [("key", "k3y"), ("token", "t0ken")])
def test_sends_token_authorization_header(logger, http, method, token):
    backend = NetBox(logger, "output", "https://netbox.test/api", method, [token], True)
    http.respond_with(200, {"results": []})

    backend.api_read("ipam", "vlans")

    _, _, kwargs = http.calls[0]

    class Request:  # pylint: disable=too-few-public-methods,missing-class-docstring
        headers = {}
    assert kwargs["auth"](Request()).headers["Authorization"] == "Token {}".format(token)


@pytest.mark.parametrize("token, header", [
    ("nbt_abc123.s3cr3t", "Bearer nbt_abc123.s3cr3t"),
    ("0123456789abcdef0123456789abcdef01234567", "Token 0123456789abcdef0123456789abcdef01234567"),
])
def test_netbox_token_versions(logger, http, token, header):
    '''
    NetBox v2 tokens (nbt_<key>.<token>) are sent as Bearer tokens, v1
    tokens as Token tokens.
    '''

    backend = NetBox(logger, "output", "https://netbox.test/api", "token", [token], True)
    http.respond_with(200, {"results": []})
    http.respond_with(201, {"id": 1})

    backend.api_read("ipam", "vlans")
    backend.api_post("ipam", "vlans", data={})

    class Request:  # pylint: disable=too-few-public-methods,missing-class-docstring
        headers = {}
    for _, _, kwargs in http.calls:
        assert kwargs["auth"](Request()).headers["Authorization"] == header


def test_unsupported_auth_method(logger):
    with pytest.raises(AuthMethodUnsupportedError, match="'key' or 'token'"):
        NetBox(logger, "output", "https://netbox.test/api", "login", ["u", "p"], True)


def test_ssl_verify_setting_is_passed_on(logger, http):
    backend = NetBox(logger, "output", "https://netbox.test/api", "key", ["k"], False)
    http.respond_with(200, {"results": []})
    http.respond_with(201, {"id": 1})

    backend.api_read("ipam", "vlans")
    backend.api_post("ipam", "vlans", data={})

    assert [call[2]["verify"] for call in http.calls] == [False, False]


def test_tls_files_are_passed_on(logger, http):
    backend = NetBox(logger, "output", "https://netbox.test/api", "token", ["t"],
                     "/etc/ca.pem", api_ssl_cert="/etc/client.pem")
    http.respond_with(200, {"results": []})
    http.respond_with(201, {"id": 1})
    http.respond_with(200, {"id": 1})

    backend.api_read("ipam", "vlans")
    backend.api_post("ipam", "vlans", data={})
    backend.api_put("ipam", "vlans", 1, data={})

    assert [call[0] for call in http.calls] == ["GET", "POST", "PUT"]
    assert all(call[2]["verify"] == "/etc/ca.pem" for call in http.calls)
    assert all(call[2]["cert"] == "/etc/client.pem" for call in http.calls)


def test_no_client_cert_by_default(netbox, http):
    http.respond_with(200, {"results": []})

    netbox.api_read("ipam", "vlans")

    assert http.calls[0][2]["cert"] is None


def test_one_session_with_timeout(netbox, fake_netbox, http):
    '''
    All requests use the backend's session, so its connections are
    reused, and have a timeout.
    '''

    # pylint: disable=unused-argument
    netbox.database_write(sample_database())

    assert len(http.calls) > 10
    assert all(session is netbox.session for session in http.sessions)
    assert all(call[2]["timeout"] == 60 for call in http.calls)


def test_timeout_setting(logger, http):
    backend = NetBox(logger, "output", "https://netbox.test/api", "token", ["t"], True,
                     api_timeout=2.5)
    http.respond_with(200, {"results": []})
    http.respond_with(201, {"id": 1})

    backend.api_read("ipam", "vlans")
    backend.api_post("ipam", "vlans", data={})

    assert [call[2]["timeout"] for call in http.calls] == [2.5, 2.5]


def test_api_get_returns_results(netbox, http):
    http.respond_with(200, {"count": 1, "next": None, "results": [{"id": 1}]})
    assert netbox.api_read("ipam", "vlans") == [{"id": 1}]


@pytest.mark.parametrize("status, body, error, message", [
    (400, {"vid": ["Ensure this value is less than or equal to 4094."]},
     APIGetError, "vid: .*4094"),
    (500, {"detail": "Server Error"}, APIGetError, "Server Error"),
    (503, None, APIReadError, "empty response"),
])
def test_api_get_errors(netbox, http, status, body, error, message):
    # pylint: disable=too-many-arguments,too-many-positional-arguments
    http.respond_with(status, body)

    with pytest.raises(error, match=message):
        netbox.api_read("ipam", "vlans")


NGINX_502 = "<html><head><title>502 Bad Gateway</title></head><body>" \
    "<center><h1>502 Bad Gateway</h1></center><hr><center>nginx</center></body></html>"


def test_api_get_html_error(netbox, http):
    '''
    E.g. a reverse proxy in front of NetBox, with NetBox down.
    '''

    http.respond_with(502, text=NGINX_502)

    with pytest.raises(APIGetError) as exc:
        netbox.api_read("ipam", "vlans")

    assert str(exc.value) == "ERROR 502: response isn't JSON: 502 Bad Gateway 502 Bad Gateway nginx"


def test_api_get_html_success(netbox, http):
    '''
    E.g. a single sign-on login page in front of NetBox.
    '''

    http.respond_with(200, text="<html><body>Please log in</body></html>")

    with pytest.raises(APIGetError, match="unexpected response from https://netbox.test/api/"
                                          "ipam/vlans/: response isn't JSON: Please log in"):
        netbox.api_read("ipam", "vlans")


@pytest.mark.parametrize("status", [401, 403])
def test_api_authentication_errors(netbox, http, status):
    http.respond_with(status, {"detail": "Invalid v2 token"})

    with pytest.raises(APIGetError) as exc:
        netbox.api_read("ipam", "vlans")

    assert str(exc.value) == "ERROR {}: Invalid v2 token (check the NetBox API token, " \
        "and its permissions)".format(status)


@pytest.mark.parametrize("status, text", [(502, NGINX_502), (201, "<html>created?</html>")])
def test_api_write_html(netbox, http, status, text):
    http.respond_with(status, text=text)

    with pytest.raises(APIWriteError, match="response isn't JSON"):
        netbox.api_post("ipam", "vlans", data={})


def test_api_write_error_detail(netbox, http):
    http.respond_with(403, {"detail": "You do not have permission to perform this action."})

    with pytest.raises(APIWriteError, match="You do not have permission.*check the NetBox API"):
        netbox.api_post("ipam", "vlans", data={})


def test_api_post_sends_json(netbox, http):
    http.respond_with(201, {"id": 5, "vid": 100})

    assert netbox.api_post("ipam", "vlans", data={"vid": 100}) == {"id": 5, "vid": 100}

    method, url, kwargs = http.calls[0]
    assert (method, url) == ("POST", "https://netbox.test/api/ipam/vlans/")
    assert json.loads(kwargs["data"]) == {"vid": 100}
    assert kwargs["headers"]["Content-Type"] == "application/json"


def test_api_put_accepts_200(netbox, http):
    http.respond_with(200, {"id": 5})

    assert netbox.api_put("ipam", "vlans", 5, data={"vid": 100}) == {"id": 5}
    assert http.calls[0][:2] == ("PUT", "https://netbox.test/api/ipam/vlans/5/")


def test_api_post_answered_with_200_is_an_error(netbox, http):
    '''
    A 200 to a POST usually means a redirect turned it into a GET.
    '''

    http.respond_with(200, {"results": []})

    with pytest.raises(APIWriteError, match="redirected from HTTP to HTTPS"):
        netbox.api_post("ipam", "vlans", data={})


@pytest.mark.parametrize("status, body, message", [
    (400, {"prefix": ["This field is required."]}, "prefix: .*required"),
    (405, {"detail": "Method \"PUT\" not allowed."}, "method not allowed"),
    (500, {"detail": "Server Error"}, "Server Error"),
])
def test_api_write_errors(netbox, http, status, body, message):
    http.respond_with(status, body)

    with pytest.raises(APIWriteError, match=message):
        netbox.api_put("ipam", "prefixes", 1, data={})


def test_api_write_empty_response(netbox, http):
    http.respond_with(502, None)

    with pytest.raises(APIReadError, match="empty response"):
        netbox.api_post("ipam", "prefixes", data={})


def test_api_write_rejects_other_methods(netbox, http):
    with pytest.raises(APIWriteError, match="'DELETE' unsupported"):
        netbox.api_write("DELETE", "ipam", "prefixes", data={})
    assert not http.calls


#
# Update vs create
#


def sample_database():
    return Database(
        "input",
        vrfs={1: VRF(1, "65000:1", name="red")},
        vlans={1: VLAN(1, 100, name="servers")},
        prefixes={1: Prefix(1, "10.0.0.0/24", vlan_id=1),
                  2: Prefix(2, "10.1.0.0/24", vrf_id=1),
                  3: Prefix(3, "2001:db8::/64")},
        ip_addresses={1: IPAddress(1, "10.0.0.5", hostname="web1"),
                      2: IPAddress(2, "2001:db8::5")},
    )


def test_creates_objects(netbox, fake_netbox, http):
    netbox.database_write(sample_database())

    assert [vrf["rd"] for vrf in fake_netbox.all("vrfs")] == ["65000:1"]
    assert [vlan["vid"] for vlan in fake_netbox.all("vlans")] == [100]
    assert sorted(by_key(fake_netbox.all("prefixes"), "prefix")) == \
        ["10.0.0.0/24", "10.1.0.0/24", "2001:db8::/64"]
    assert len(fake_netbox.all("ip-addresses")) == 2
    assert not http.methods("PUT")


def test_vrf_write_data(netbox, fake_netbox, http):
    '''
    NetBox VRFs have no status, so none is sent.
    '''

    # pylint: disable=unused-argument
    netbox.database_write(Database("input", vrfs={1: VRF(1, "65000:1", name="red")}))

    assert json.loads(http.methods("POST")[0][2]["data"]) == \
        {"name": "red", "description": "", "rd": "65000:1", "custom_fields": {"phpipam_id": 1}}


def test_written_fields(netbox, fake_netbox):
    netbox.database_write(Database(
        "input",
        vrfs={1: VRF(1, "65000:1", name="red", description=None)},
        ip_addresses={1: IPAddress(1, "10.0.0.5", description="web", hostname="web1",
                                   note="rack 4")},
    ))

    vrf = fake_netbox.all("vrfs")[0]
    assert (vrf["name"], vrf["description"]) == ("red", "")
    ip_address = fake_netbox.all("ip-addresses")[0]
    assert (ip_address["description"], ip_address["dns_name"], ip_address["comments"],
            ip_address["status"]["value"]) == ("web", "web1", "rack 4", "active")


def test_rerun_writes_nothing(netbox, fake_netbox, http, caplog):
    '''
    NetBox runs event rules (e.g. webhooks) on every save, even one that
    changes nothing, so objects that are already up to date aren't written.
    '''

    netbox.database_write(sample_database())
    counts = {kind: len(objs) for kind, objs in fake_netbox.objects.items()}
    posts = len(http.methods("POST"))

    with caplog.at_level(logging.INFO):
        netbox.database_write(sample_database())

    assert {kind: len(objs) for kind, objs in fake_netbox.objects.items()} == counts
    assert len(http.methods("POST")) == posts
    assert not http.methods("PUT")
    assert "Wrote 0 prefixes, 3 unchanged." in caplog.text


def test_rerun_updates_only_changed_objects(netbox, fake_netbox, http):
    netbox.database_write(sample_database())
    database = sample_database()
    database.prefixes[2].description = "changed"
    database.ip_addresses[1].hostname = "web2"

    netbox.database_write(database)

    assert sorted(json.loads(kwargs["data"]).get("description") or
                  json.loads(kwargs["data"])["dns_name"]
                  for _, _, kwargs in http.methods("PUT")) == ["changed", "web2"]


def test_rerun_restores_objects_changed_in_netbox(netbox, fake_netbox, http):
    netbox.database_write(sample_database())
    vlan, = fake_netbox.all("vlans")
    vlan["status"] = {"value": "reserved", "label": "Reserved"}

    netbox.database_write(sample_database())

    put, = http.methods("PUT")
    assert put[1].endswith("/ipam/vlans/{}/".format(vlan["id"]))
    assert fake_netbox.all("vlans")[0]["status"]["value"] == "active"


def test_rerun_with_text_netbox_changes_writes_nothing(netbox, fake_netbox, http):
    '''
    NetBox strips whitespace from the ends of text, and lowercases DNS
    names: data it changed that way isn't written again.
    '''

    database = Database(
        "input",
        vrfs={1: VRF(1, "65000:1", name=" red ", description="customer ")},
        vlans={1: VLAN(1, 100, name="servers\t", description=" lan")},
        prefixes={1: Prefix(1, "10.0.0.0/24", description="server lan\n")},
        ip_addresses={
            1: IPAddress(1, "10.0.0.5/24", hostname="Web1.Example.COM",
                         description=" web ", note="rack 4\n"),
            2: IPAddress(2, "10.0.0.6/24", hostname="John's Laptop", note=" rack 5 \n"),
        },
    )
    netbox.database_write(database)
    writes = len(http.calls)

    netbox.database_write(database)

    assert not [call for call in http.calls[writes:] if call[0] in ("POST", "PUT")]
    ip_addresses = by_key(fake_netbox.all("ip-addresses"), "address")
    assert (ip_addresses["10.0.0.5/24"]["dns_name"], ip_addresses["10.0.0.5/24"]["comments"]) \
        == ("web1.example.com", "rack 4")
    assert ip_addresses["10.0.0.6/24"]["comments"] == "rack 5\n\nHostname: John's Laptop"


def test_data_normalise():
    assert NetBox.data_normalise({
        "name": " red\n", "dns_name": " Web1.Example.com ", "vid": 100, "vrf": None,
        "custom_fields": {"a": " b "},
    }) == {
        "name": "red", "dns_name": "web1.example.com", "vid": 100, "vrf": None,
        "custom_fields": {"a": " b "},
    }


@pytest.mark.parametrize("key, current, value, unchanged", [
    ("name", "red", "red", True),
    ("name", "red", "blue", False),
    ("description", "", "", True),
    ("rd", None, None, True),
    ("rd", None, "65000:1", False),
    ("rd", "65000:1", None, False),
    ("vrf", {"id": 3, "name": "red"}, 3, True),
    ("vrf", {"id": 3, "name": "red"}, 4, False),
    ("vrf", None, None, True),
    ("vrf", None, 3, False),
    ("vrf", {"id": 3}, None, False),
    ("status", {"value": "active", "label": "Active"}, "active", True),
    ("status", {"value": "reserved", "label": "Reserved"}, "active", False),
    ("is_pool", False, False, True),
    ("is_pool", False, True, False),
    ("vid", 100, 100, True),
    ("address", "10.0.0.5/24", "10.0.0.5/24", True),
    ("address", "10.0.0.5/32", "10.0.0.5/24", False),
    ("address", "2001:db8:0::5/64", "2001:db8::5/64", True),
    ("prefix", "2001:db8:0::/64", "2001:db8::/64", True),
    ("prefix", "10.0.0.0/24", "10.0.0.0/25", False),
    ("prefix", "not a prefix", "10.0.0.0/24", False),
    ("custom_fields", {"a": 1, "b": None}, {}, True),
    ("custom_fields", {"a": 1, "b": None}, {"a": 1}, True),
    ("custom_fields", {"a": 1}, {"a": 2}, False),
    ("custom_fields", {}, {"a": 1}, False),
    ("custom_fields", None, {}, True),
])
def test_field_unchanged(key, current, value, unchanged):
    assert NetBox.field_unchanged(key, current, value) is unchanged


def test_obj_unchanged_needs_every_written_field():
    assert NetBox.obj_unchanged({"id": 1, "name": "a", "extra": 2}, {"name": "a"})
    assert not NetBox.obj_unchanged({"id": 1}, {"name": "a"})


def test_existing_object_is_updated(netbox, fake_netbox):
    existing = fake_netbox.seed("vlans", vid=100, name="old name")

    netbox.database_write(Database("input", vlans={1: VLAN(1, 100, name="new name")}))

    assert fake_netbox.all("vlans") == \
        [dict(existing, name="new name", custom_fields={"phpipam_id": 1})]


def test_same_prefix_in_different_vrfs(netbox, fake_netbox):
    netbox.database_write(Database(
        "input",
        vrfs={1: VRF(1, "65000:1"), 2: VRF(2, "65000:2")},
        prefixes={1: Prefix(1, "10.0.0.0/24"),
                  2: Prefix(2, "10.0.0.0/24", vrf_id=1),
                  3: Prefix(3, "10.0.0.0/24", vrf_id=2)},
    ))

    rds = {vrf["id"]: vrf["rd"] for vrf in fake_netbox.all("vrfs")}
    prefixes = fake_netbox.all("prefixes")
    assert sorted(str(rds.get(related_id(p, "vrf"))) for p in prefixes) == \
        ["65000:1", "65000:2", "None"]


def test_same_ip_address_in_different_vrfs(netbox, fake_netbox):
    netbox.database_write(Database(
        "input",
        vrfs={1: VRF(1, "65000:1")},
        ip_addresses={1: IPAddress(1, "10.0.0.5"), 2: IPAddress(2, "10.0.0.5", vrf_id=1)},
    ))

    assert len(fake_netbox.all("ip-addresses")) == 2


def test_existing_prefix_in_other_vrf_is_left_alone(netbox, fake_netbox):
    other_vrf = fake_netbox.seed("vrfs", name="other", rd="65000:99")
    existing = fake_netbox.seed("prefixes", prefix="10.0.0.0/24", vrf=other_vrf["id"],
                                description="keep me")

    netbox.database_write(Database("input", prefixes={1: Prefix(1, "10.0.0.0/24")}))

    assert fake_netbox.objects["prefixes"][existing["id"]] == existing
    assert len(fake_netbox.all("prefixes")) == 2


def test_vlan_groups_get_unique_slugs(netbox, fake_netbox):
    netbox.database_write(Database("input", vlan_groups={
        2: VLANGroup(2, "Site B"),
        3: VLANGroup(3, "site b!"),
        4: VLANGroup(4, "!!!"),
    }))

    assert sorted(g["slug"] for g in fake_netbox.all("vlan-groups")) == \
        ["site-b", "site-b-3", "vlan-group-4"]


def test_rerun_reuses_vlan_groups(netbox, fake_netbox):
    database = Database("input",
                        vlan_groups={2: VLANGroup(2, "Site B")},
                        vlans={1: VLAN(1, 100, group_id=2)})

    netbox.database_write(database)
    netbox.database_write(database)

    group, = fake_netbox.all("vlan-groups")
    vlan, = fake_netbox.all("vlans")
    assert related_id(vlan, "group") == group["id"]


def test_multiple_existing_matches_are_a_warning(netbox, fake_netbox, caplog):
    first = fake_netbox.seed("vlans", vid=100, name="one")
    second = fake_netbox.seed("vlans", vid=100, name="two")

    with caplog.at_level(logging.WARNING):
        netbox.database_write(Database("input", vlans={1: VLAN(1, 100, name="new")}))

    assert "found 2 existing vlans" in caplog.text
    assert fake_netbox.objects["vlans"][first["id"]]["name"] == "new"
    assert fake_netbox.objects["vlans"][second["id"]] == second


#
# IP address prefix lengths
#


@pytest.mark.parametrize("address, prefix_length, written", [
    ("10.0.0.5", 24, "10.0.0.5/24"),
    ("2001:db8::5", 64, "2001:db8::5/64"),
    ("10.0.0.5", None, "10.0.0.5"),
    ("10.0.0.0", 31, "10.0.0.0/31"),
    ("10.0.0.1", 31, "10.0.0.1/31"),
    ("10.0.0.5", 32, "10.0.0.5/32"),
])
def test_ip_address_is_written_with_prefix_length(netbox, fake_netbox, http, address,
                                                  prefix_length, written):
    # pylint: disable=too-many-arguments,too-many-positional-arguments,unused-argument
    netbox.database_write(Database("input", ip_addresses={
        1: IPAddress(1, address, prefix_length=prefix_length),
    }))

    post = http.methods("POST")[0]
    assert json.loads(post[2]["data"])["address"] == written


@pytest.mark.parametrize("address, prefix_length, written", [
    ("10.0.0.0", 24, "10.0.0.0/32"),
    ("10.0.0.255", 24, "10.0.0.255/32"),
    ("2001:db8::", 64, "2001:db8::/128"),
])
def test_network_and_broadcast_addresses_are_written_as_hosts(netbox, fake_netbox, caplog,
                                                              address, prefix_length, written):
    # pylint: disable=too-many-arguments,too-many-positional-arguments
    with caplog.at_level(logging.WARNING):
        netbox.database_write(Database("input", ip_addresses={
            1: IPAddress(1, address, prefix_length=prefix_length),
        }))

    assert [ip["address"] for ip in fake_netbox.all("ip-addresses")] == [written]
    assert "network or broadcast address" in caplog.text


def test_rerun_fixes_address_written_without_prefix_length(netbox, fake_netbox):
    '''
    Addresses written as /32 by an earlier version are updated, not duplicated.
    '''

    existing = fake_netbox.seed("ip-addresses", address="10.0.0.5/32")

    netbox.database_write(Database("input", ip_addresses={
        1: IPAddress(1, "10.0.0.5", prefix_length=24),
    }))

    ip_address, = fake_netbox.all("ip-addresses")
    assert (ip_address["id"], ip_address["address"]) == (existing["id"], "10.0.0.5/24")


def test_ip_address_get_keeps_prefix_length():
    ip_address = NetBox.ip_address_get({
        "id": 3, "address": "10.0.0.5/24", "description": "", "custom_fields": {},
        "vrf": None,
    })

    assert ip_address.with_prefix_length() == "10.0.0.5/24"


#
# VRFs without a route distinguisher
#


def test_vrfs_without_rd_stay_separate(netbox, fake_netbox):
    netbox.database_write(Database("input", vrfs={
        1: VRF(1, None, name="red"),
        2: VRF(2, None, name="blue"),
        3: VRF(3, "65000:3", name="green"),
    }))

    vrfs = by_key(fake_netbox.all("vrfs"), "name")
    assert sorted(vrfs) == ["blue", "green", "red"]
    assert vrfs["red"]["rd"] is None and vrfs["blue"]["rd"] is None
    assert vrfs["green"]["rd"] == "65000:3"


def test_vrf_without_rd_rerun(netbox, fake_netbox, http):
    database = Database("input", vrfs={1: VRF(1, None, name="red")},
                        prefixes={1: Prefix(1, "10.0.0.0/24", vrf_id=1)})

    netbox.database_write(database)
    netbox.database_write(database)

    vrf, = fake_netbox.all("vrfs")
    prefix, = fake_netbox.all("prefixes")
    assert related_id(prefix, "vrf") == vrf["id"]
    assert len(http.methods("POST")) == 2


def test_vrf_without_rd_does_not_match_vrf_with_rd(netbox, fake_netbox):
    existing = fake_netbox.seed("vrfs", name="red", rd="65000:1", description="keep me")

    netbox.database_write(Database("input", vrfs={1: VRF(1, None, name="red")}))

    assert fake_netbox.objects["vrfs"][existing["id"]] == existing
    assert sorted(str(vrf["rd"]) for vrf in fake_netbox.all("vrfs")) == ["65000:1", "None"]


def test_vrf_without_rd_updates_existing_vrf_without_rd(netbox, fake_netbox):
    existing = fake_netbox.seed("vrfs", name="red", rd=None, description="old")

    netbox.database_write(Database("input", vrfs={1: VRF(1, None, name="red",
                                                          description="new")}))

    vrf, = fake_netbox.all("vrfs")
    assert (vrf["id"], vrf["name"], vrf["rd"], vrf["description"]) == \
        (existing["id"], "red", None, "new")


def test_vrfs_without_rd_with_the_same_name(netbox, fake_netbox, caplog):
    database = Database("input",
                        vrfs={1: VRF(1, None, name="red"), 2: VRF(2, "", name="red")},
                        prefixes={1: Prefix(1, "10.0.0.0/24", vrf_id=1),
                                  2: Prefix(2, "10.0.0.0/24", vrf_id=2)})

    with caplog.at_level(logging.WARNING):
        netbox.database_write(database)
        netbox.database_write(database)

    vrfs = by_key(fake_netbox.all("vrfs"), "name")
    assert sorted(vrfs) == ["red", "red (2)"]
    assert "more than one VRF without an RD named 'red'" in caplog.text
    assert sorted(related_id(p, "vrf") for p in fake_netbox.all("prefixes")) == \
        sorted([vrfs["red"]["id"], vrfs["red (2)"]["id"]])


def test_vrf_without_rd_or_name(netbox, fake_netbox):
    netbox.database_write(Database("input", vrfs={7: VRF(7, None)}))

    vrf, = fake_netbox.all("vrfs")
    assert (vrf["name"], vrf["rd"]) == ("vrf-7", None)


#
# Reference remapping
#


def test_references_are_remapped_to_netbox_ids(netbox, fake_netbox):
    # Existing objects, so that NetBox IDs differ from the input IDs.
    for i in range(5):
        fake_netbox.seed("vrfs", name="filler{}".format(i), rd="64512:{}".format(i))

    # Input IDs that the fake NetBox won't hand out.
    netbox.database_write(Database(
        "input",
        vrfs={1007: VRF(1007, "65000:7")},
        vlans={1003: VLAN(1003, 300)},
        prefixes={1: Prefix(1, "10.0.0.0/24", vlan_id=1003, vrf_id=1007)},
        ip_addresses={1: IPAddress(1, "10.0.0.5", vrf_id=1007)},
    ))

    vrf = by_key(fake_netbox.all("vrfs"), "rd")["65000:7"]
    vlan = by_key(fake_netbox.all("vlans"), "vid")[300]
    prefix = fake_netbox.all("prefixes")[0]
    ip_address = fake_netbox.all("ip-addresses")[0]
    assert vrf["id"] != 1007 and vlan["id"] != 1003
    assert (related_id(prefix, "vlan"), related_id(prefix, "vrf")) == (vlan["id"], vrf["id"])
    assert related_id(ip_address, "vrf") == vrf["id"]


def test_missing_references_are_written_as_none(netbox, fake_netbox):
    netbox.database_write(Database("input", prefixes={1: Prefix(1, "10.0.0.0/24")}))

    prefix = fake_netbox.all("prefixes")[0]
    assert prefix["vlan"] is None and prefix["vrf"] is None


def test_unknown_vlan_reference_does_not_abort(netbox, fake_netbox, caplog):
    with caplog.at_level(logging.WARNING):
        netbox.database_write(Database(
            "input",
            vlans={1: VLAN(1, 100)},
            prefixes={1: Prefix(1, "10.0.0.0/24", vlan_id=99),
                      2: Prefix(2, "10.1.0.0/24", vlan_id=1)},
        ))

    prefixes = by_key(fake_netbox.all("prefixes"), "prefix")
    assert prefixes["10.0.0.0/24"]["vlan"] is None
    assert prefixes["10.1.0.0/24"]["vlan"] is not None
    assert "10.0.0.0/24" in caplog.text


def test_unknown_vrf_reference_skips_prefix(netbox, fake_netbox, caplog):
    '''
    Written without its VRF, the prefix would overwrite the global one.
    '''

    existing = fake_netbox.seed("prefixes", prefix="10.0.0.0/24", description="global")

    with caplog.at_level(logging.WARNING):
        netbox.database_write(Database(
            "input",
            vrfs={1: VRF(1, "65000:1")},
            prefixes={1: Prefix(1, "10.0.0.0/24", vrf_id=99, description="lost"),
                      2: Prefix(2, "10.1.0.0/24", vrf_id=1)},
        ))

    prefixes = fake_netbox.all("prefixes")
    assert sorted(p["prefix"] for p in prefixes) == ["10.0.0.0/24", "10.1.0.0/24"]
    assert fake_netbox.objects["prefixes"][existing["id"]] == existing
    assert "skipping prefix 10.0.0.0/24 with description 'lost'" in caplog.text
    assert "Skipped 1 prefixes" in caplog.text


def test_unknown_vrf_reference_skips_ip_address(netbox, fake_netbox, caplog):
    existing = fake_netbox.seed("ip-addresses", address="10.0.0.5/24", dns_name="global")

    with caplog.at_level(logging.WARNING):
        netbox.database_write(Database(
            "input",
            vrfs={1: VRF(1, "65000:1")},
            ip_addresses={1: IPAddress(1, "10.0.0.5/24", vrf_id=99, hostname="lost"),
                          2: IPAddress(2, "10.0.0.6/24", vrf_id=1)},
        ))

    addresses = fake_netbox.all("ip-addresses")
    assert sorted(ip["address"] for ip in addresses) == ["10.0.0.5/24", "10.0.0.6/24"]
    assert fake_netbox.objects["ip-addresses"][existing["id"]] == existing
    assert "skipping IP address 10.0.0.5/24" in caplog.text
    assert "Skipped 1 IP addresses" in caplog.text


def test_unknown_vlan_group_reference_skips_vlan(netbox, fake_netbox, caplog):
    '''
    Written without its group, the VLAN would overwrite the ungrouped
    one. A prefix in the skipped VLAN is written without a VLAN.
    '''

    existing = fake_netbox.seed("vlans", vid=100, name="ungrouped")

    with caplog.at_level(logging.WARNING):
        netbox.database_write(Database(
            "input",
            vlans={1: VLAN(1, 100, name="lost", group_id=99), 2: VLAN(2, 200)},
            prefixes={1: Prefix(1, "10.0.0.0/24", vlan_id=1)},
        ))

    assert sorted(v["vid"] for v in fake_netbox.all("vlans")) == [100, 200]
    assert fake_netbox.objects["vlans"][existing["id"]] == existing
    prefix, = fake_netbox.all("prefixes")
    assert prefix["vlan"] is None
    assert "skipping VLAN 100 with name 'lost'" in caplog.text
    assert "Skipped 1 VLANs" in caplog.text


def test_no_skipped_warning_when_nothing_is_skipped(netbox, fake_netbox, caplog):
    # pylint: disable=unused-argument
    with caplog.at_level(logging.WARNING):
        netbox.database_write(sample_database())

    assert not caplog.records


#
# Hostnames that aren't valid DNS names
#


@pytest.mark.parametrize("hostname", [
    "web1.example.com", "web1", "*", "_srv._tcp.example.com", "host.", "UPPER-case_1",
])
def test_valid_hostname(netbox, fake_netbox, caplog, hostname):
    with caplog.at_level(logging.WARNING):
        netbox.database_write(Database("input", ip_addresses={
            1: IPAddress(1, "10.0.0.5/24", hostname=hostname, note="rack 4"),
        }))

    ip_address, = fake_netbox.all("ip-addresses")
    # NetBox lowercases DNS names.
    assert (ip_address["dns_name"], ip_address["comments"]) == (hostname.lower(), "rack 4")
    assert not caplog.records


@pytest.mark.parametrize("hostname, note, comments", [
    ("john laptop", None, "Hostname: john laptop"),
    ("john laptop", "rack 4", "rack 4\n\nHostname: john laptop"),
    ("a/b", "", "Hostname: a/b"),
    ("printer (2nd floor)", None, "Hostname: printer (2nd floor)"),
    ("x" * 256, None, "Hostname: " + "x" * 256),
])
def test_invalid_hostname_goes_to_comments(netbox, fake_netbox, caplog, hostname, note,
                                           comments):
    # pylint: disable=too-many-arguments,too-many-positional-arguments
    with caplog.at_level(logging.WARNING):
        netbox.database_write(Database("input", ip_addresses={
            1: IPAddress(1, "10.0.0.5/24", hostname=hostname, note=note),
        }))

    ip_address, = fake_netbox.all("ip-addresses")
    assert (ip_address["dns_name"], ip_address["comments"]) == ("", comments)
    assert "isn't a valid DNS name" in caplog.text


def test_hostname_is_stripped(netbox, fake_netbox):
    netbox.database_write(Database("input", ip_addresses={
        1: IPAddress(1, "10.0.0.5/24", hostname=" web1.example.com "),
    }))

    assert fake_netbox.all("ip-addresses")[0]["dns_name"] == "web1.example.com"


def test_invalid_hostname_rerun(netbox, fake_netbox, http):
    database = Database("input", ip_addresses={
        1: IPAddress(1, "10.0.0.5/24", hostname="john laptop", note="rack 4"),
    })

    netbox.database_write(database)
    first = [dict(ip) for ip in fake_netbox.all("ip-addresses")]
    netbox.database_write(database)

    assert fake_netbox.all("ip-addresses") == first
    assert len(http.methods("POST")) == 1


#
# Text longer than NetBox allows
#


LONG = "x" * 150 + " " + "y" * 99   # 250 characters
SHORT = "x" * 150 + " " + "y" * 46 + "..."   # 200 characters


def long_text_database():
    return Database(
        "input",
        vrfs={1: VRF(1, "65000:1", name="red", description=LONG)},
        vlan_groups={2: VLANGroup(2, "Site B", description=LONG)},
        vlans={1: VLAN(1, 100, name="n" * 70, description=LONG, group_id=2)},
        prefixes={1: Prefix(1, "10.0.0.0/24", description=LONG, vrf_id=1, vlan_id=1)},
        ip_addresses={1: IPAddress(1, "10.0.0.5/24", description=LONG, note="rack 4",
                                   vrf_id=1)},
    )


def test_long_text_is_shortened_into_comments(netbox, fake_netbox, caplog):
    with caplog.at_level(logging.WARNING):
        netbox.database_write(long_text_database())

    assert len(SHORT) == 200
    vrf, = fake_netbox.all("vrfs")
    assert (vrf["description"], vrf["comments"]) == (SHORT, "Description: " + LONG)
    prefix, = fake_netbox.all("prefixes")
    assert (prefix["description"], prefix["comments"]) == (SHORT, "Description: " + LONG)
    assert related_id(prefix, "vrf") == vrf["id"]
    ip_address, = fake_netbox.all("ip-addresses")
    assert (ip_address["description"], ip_address["comments"]) == \
        (SHORT, "rack 4\n\nDescription: " + LONG)
    vlan, = fake_netbox.all("vlans")
    assert vlan["name"] == "n" * 61 + "..."
    assert vlan["comments"] == "Name: {}\n\nDescription: {}".format("n" * 70, LONG)
    assert related_id(prefix, "vlan") == vlan["id"]
    group, = fake_netbox.all("vlan-groups")
    assert group["description"] == SHORT and "comments" not in group
    assert related_id(vlan, "group") == group["id"]

    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 6
    assert "has a name longer than NetBox allows (64 characters)" in warnings[1]
    assert "the full description is: " + LONG in warnings[0]


def test_long_text_rerun_writes_nothing(netbox, fake_netbox, http):
    netbox.database_write(long_text_database())
    writes = len(http.calls)

    netbox.database_write(long_text_database())

    assert not [call for call in http.calls[writes:] if call[0] in ("POST", "PUT")]


def test_comments_are_kept_without_long_text(netbox, fake_netbox):
    '''
    Comments added in NetBox to a VRF, VLAN or prefix are kept, as
    ipam-migrator doesn't write them unless it has to.
    '''

    database = Database("input", vrfs={1: VRF(1, "65000:1", name="red")},
                        prefixes={1: Prefix(1, "10.0.0.0/24")})
    netbox.database_write(database)
    for kind in ("vrfs", "prefixes"):
        fake_netbox.all(kind)[0]["comments"] = "added in NetBox"

    netbox.database_write(database)

    assert [fake_netbox.all(kind)[0]["comments"] for kind in ("vrfs", "prefixes")] == \
        ["added in NetBox", "added in NetBox"]


def test_text_with_whitespace_is_not_shortened(netbox, fake_netbox, caplog):
    '''
    NetBox strips whitespace from the ends of text before checking its length.
    '''

    with caplog.at_level(logging.WARNING):
        netbox.database_write(Database("input", prefixes={
            1: Prefix(1, "10.0.0.0/24", description="  " + "x" * 200 + " \n"),
        }))

    prefix, = fake_netbox.all("prefixes")
    assert (prefix["description"], prefix["comments"]) == ("x" * 200, "")
    assert not caplog.records


@pytest.mark.parametrize("text, max_length, fitted", [
    ("", 10, ""),
    ("1234567890", 10, "1234567890"),
    ("12345678901", 10, "1234567..."),
    ("123456 89012", 10, "123456..."),
])
def test_text_fit(netbox, text, max_length, fitted):
    assert netbox.text_fit("object", "name", text, max_length)[0] == fitted


#
# VLAN numbers NetBox doesn't accept
#


@pytest.mark.parametrize("vid", [0, 4095, 4096])
def test_unsupported_vlan_numbers_are_skipped(netbox, fake_netbox, caplog, vid):
    database = Database(
        "input",
        vlans={1: VLAN(1, vid, name="odd"), 2: VLAN(2, 100, name="servers")},
        prefixes={1: Prefix(1, "10.0.0.0/24", vlan_id=1)},
    )

    with caplog.at_level(logging.WARNING):
        netbox.database_write(database)

    assert [vlan["vid"] for vlan in fake_netbox.all("vlans")] == [100]
    prefix, = fake_netbox.all("prefixes")
    assert prefix["vlan"] is None
    warnings = [r.getMessage() for r in caplog.records]
    assert "skipping VLAN {} with name 'odd' (input ID 1): NetBox only accepts VLAN numbers " \
        "1 to 4094, so its prefixes are written without a VLAN".format(vid) in warnings
    assert "Skipped 1 VLANs, see the warnings above." in warnings
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR]


def test_database_check():
    database = Database("input", vlans={1: VLAN(1, 0), 2: VLAN(2, 1), 3: VLAN(3, 4094),
                                        4: VLAN(4, 4095, name="x")})

    assert NetBox.database_check(database) == [
        "VLAN 0 (input ID 1): NetBox only accepts VLAN numbers 1 to 4094, so its prefixes "
        "are written without a VLAN",
        "VLAN 4095 with name 'x' (input ID 4): NetBox only accepts VLAN numbers 1 to 4094, "
        "so its prefixes are written without a VLAN",
    ]


#
# phpIPAM data with no NetBox field of its own
#


@pytest.mark.parametrize("tag, status", [
    ("Used", "active"), ("Reserved", "reserved"), ("DHCP", "dhcp"), ("Offline", "deprecated"),
    ("Decommissioning", "active"), (None, "active"),
])
def test_address_tag_is_status(netbox, fake_netbox, tag, status):
    netbox.database_write(Database("input", ip_addresses={
        1: IPAddress(1, "10.0.0.5/24", tag=tag),
    }))

    ip_address, = fake_netbox.all("ip-addresses")
    assert ip_address["status"]["value"] == status
    assert ip_address["custom_fields"]["phpipam_tag"] == tag


def test_address_fields_are_custom_fields(netbox, fake_netbox):
    netbox.database_write(Database("input", ip_addresses={
        1: IPAddress(1, "10.0.0.1/24", mac="00:00:5e:00:53:01", owner="ops", is_gateway=True),
        2: IPAddress(2, "10.0.0.2/24"),
    }))

    first, second = sorted(fake_netbox.all("ip-addresses"), key=lambda ip: ip["address"])
    assert first["custom_fields"] == {
        "phpipam_id": 1, "phpipam_tag": None, "phpipam_mac": "00:00:5e:00:53:01",
        "phpipam_owner": "ops", "phpipam_gateway": True,
    }
    assert second["custom_fields"]["phpipam_gateway"] is False


def test_prefix_flags_section_and_container(netbox, fake_netbox):
    netbox.database_write(Database("input", prefixes={
        1: Prefix(1, "10.0.0.0/16", section_name="Datacenter"),
        2: Prefix(2, "10.0.1.0/24", master_id=1, is_pool=True, is_full=True,
                  section_name="Datacenter"),
        3: Prefix(3, "10.0.2.0/24", master_id=99),  # in a folder: no prefix 99
    }))

    prefixes = by_key(fake_netbox.all("prefixes"), "prefix")
    parent, child, other = prefixes["10.0.0.0/16"], prefixes["10.0.1.0/24"], \
        prefixes["10.0.2.0/24"]
    assert (parent["status"]["value"], parent["is_pool"], parent["mark_utilized"]) == \
        ("container", False, False)
    assert (child["status"]["value"], child["is_pool"], child["mark_utilized"]) == \
        ("active", True, True)
    assert other["status"]["value"] == "active"
    assert parent["custom_fields"]["phpipam_section"] == "Datacenter"
    assert other["custom_fields"]["phpipam_section"] is None


#
# phpIPAM IDs: the phpipam_id custom field
#


def test_custom_field_is_created(netbox, fake_netbox, caplog):
    del fake_netbox.custom_fields["phpipam_id"]

    with caplog.at_level(logging.INFO):
        netbox.database_write(Database("input", vrfs={1: VRF(1, "65000:1")}))

    custom_field = fake_netbox.custom_fields["phpipam_id"]
    assert custom_field["type"]["value"] == "integer"
    assert custom_field["object_types"] == ["ipam.vrf", "ipam.vlangroup", "ipam.vlan",
                                            "ipam.prefix", "ipam.ipaddress"]
    assert (custom_field["filter_logic"], custom_field["ui_editable"]) == ("exact", "no")
    assert "Created NetBox custom field 'phpipam_id'." in caplog.text
    assert fake_netbox.all("vrfs")[0]["custom_fields"] == {"phpipam_id": 1}


def test_custom_field_object_types_are_added(netbox, fake_netbox, http):
    fake_netbox.custom_fields["phpipam_id"]["object_types"] = ["ipam.prefix", "dcim.site"]

    netbox.database_write(Database("input", vrfs={1: VRF(1, "65000:1")}))

    assert fake_netbox.custom_fields["phpipam_id"]["object_types"] == [
        "ipam.prefix", "dcim.site", "ipam.vrf", "ipam.vlangroup", "ipam.vlan", "ipam.ipaddress",
    ]
    assert len(http.methods("PATCH")) == 1


def test_custom_field_is_left_alone_when_it_fits(netbox, fake_netbox, http):
    # pylint: disable=unused-argument
    netbox.database_write(Database("input", vrfs={1: VRF(1, "65000:1")}))

    assert not [call for call in http.calls if "custom-fields" in call[1] and call[0] != "GET"]


def test_custom_field_with_another_type(netbox, fake_netbox):
    fake_netbox.custom_fields["phpipam_id"]["type"] = {"value": "text", "label": "Text"}

    with pytest.raises(CustomFieldError, match="has type 'text', but ipam-migrator needs "
                                               "type 'integer'"):
        netbox.database_write(Database("input", vrfs={1: VRF(1, "65000:1")}))
    assert not fake_netbox.all("vrfs")


@pytest.mark.parametrize("missing, permissions, message", [
    (False, {"add", "change"}, "unable to read NetBox's custom fields .ERROR 403"),
    (True, {"view"}, "unable to create or change NetBox custom field 'phpipam_id' .ERROR 403"),
])
def test_custom_field_without_permissions(netbox, fake_netbox, missing, permissions, message):
    if missing:
        del fake_netbox.custom_fields["phpipam_id"]
    fake_netbox.cf_permissions = permissions

    with pytest.raises(CustomFieldError) as exc:
        netbox.database_write(Database("input", vrfs={1: VRF(1, "65000:1")}))

    assert re.search(message, str(exc.value))
    assert "needs the NetBox custom fields phpipam_id (integer, for ipam.vrf" in str(exc.value)
    assert "NetBox Configuration" in str(exc.value)
    assert not fake_netbox.all("vrfs")


def test_objects_get_their_input_ids(netbox, fake_netbox):
    netbox.database_write(sample_database())

    for kind, input_ids in (("vrfs", [1]), ("vlans", [1]), ("prefixes", [1, 2, 3]),
                            ("ip-addresses", [1, 2])):
        assert sorted(obj["custom_fields"]["phpipam_id"] for obj in fake_netbox.all(kind)) == \
            input_ids, kind


def test_changed_rd_updates_the_vrf(netbox, fake_netbox):
    netbox.database_write(sample_database())
    database = sample_database()
    database.vrfs[1].rd = "65000:99"

    netbox.database_write(database)

    vrf, = fake_netbox.all("vrfs")
    assert vrf["rd"] == "65000:99"
    assert len(fake_netbox.all("prefixes")) == 3


def test_renamed_vlan_group_is_updated(netbox, fake_netbox):
    database = Database("input", vlan_groups={2: VLANGroup(2, "AMS1")},
                        vlans={1: VLAN(1, 100, group_id=2)})
    netbox.database_write(database)
    database.vlan_groups[2].name = "AMS-1"

    netbox.database_write(database)

    group, = fake_netbox.all("vlan-groups")
    assert (group["name"], group["slug"]) == ("AMS-1", "ams-1")
    vlan, = fake_netbox.all("vlans")
    assert related_id(vlan, "group") == group["id"]


def test_prefix_moved_into_a_vrf_is_updated(netbox, fake_netbox):
    database = Database("input", vrfs={1: VRF(1, "65000:1")},
                        prefixes={1: Prefix(1, "10.0.0.0/24")},
                        ip_addresses={1: IPAddress(1, "10.0.0.5/24")})
    netbox.database_write(database)
    database.prefixes[1].vrf_id = 1
    database.ip_addresses[1].vrf_id = 1

    netbox.database_write(database)

    vrf, = fake_netbox.all("vrfs")
    prefix, = fake_netbox.all("prefixes")
    ip_address, = fake_netbox.all("ip-addresses")
    assert related_id(prefix, "vrf") == related_id(ip_address, "vrf") == vrf["id"]


def test_objects_without_input_id_are_taken_over(netbox, fake_netbox, http):
    '''
    Objects written by an earlier version (or added in NetBox) get their
    input ID, and aren't duplicated.
    '''

    netbox.database_write(sample_database())
    for objs in fake_netbox.objects.values():
        for obj in objs.values():
            obj["custom_fields"]["phpipam_id"] = None
    counts = {kind: len(objs) for kind, objs in fake_netbox.objects.items()}
    posts = len(http.methods("POST"))

    netbox.database_write(sample_database())

    assert {kind: len(objs) for kind, objs in fake_netbox.objects.items()} == counts
    assert len(http.methods("POST")) == posts
    assert all(obj["custom_fields"]["phpipam_id"] is not None
               for objs in fake_netbox.objects.values() for obj in objs.values())


def test_object_of_another_input_object_is_left_to_it(netbox, fake_netbox):
    '''
    Two VRFs swap RDs: neither takes over the other's NetBox VRF.
    '''

    netbox.database_write(Database("input", vrfs={1: VRF(1, "65000:1", name="red"),
                                                   2: VRF(2, "65000:2", name="blue")}))
    red, blue = fake_netbox.by_input_id("vrfs", 1)[0], fake_netbox.by_input_id("vrfs", 2)[0]

    netbox.database_write(Database("input", vrfs={1: VRF(1, "65000:2", name="red"),
                                                   2: VRF(2, "65000:1", name="blue")}))

    assert len(fake_netbox.all("vrfs")) == 2
    assert fake_netbox.by_input_id("vrfs", 1)[0]["id"] == red["id"]
    assert fake_netbox.by_input_id("vrfs", 1)[0]["rd"] == "65000:2"
    assert fake_netbox.by_input_id("vrfs", 2)[0]["id"] == blue["id"]


def test_object_of_a_removed_input_object_is_taken_over(netbox, fake_netbox):
    netbox.database_write(Database("input", vrfs={1: VRF(1, "65000:1", name="old")}))
    old, = fake_netbox.all("vrfs")

    netbox.database_write(Database("input", vrfs={2: VRF(2, "65000:1", name="new")}))

    vrf, = fake_netbox.all("vrfs")
    assert (vrf["id"], vrf["name"], vrf["custom_fields"]["phpipam_id"]) == (old["id"], "new", 2)


def removed_objects_database():
    '''
    sample_database() without VRF 1 (and its prefix), VLAN 1, and IP
    address 2.
    '''

    database = sample_database()
    del database.vrfs[1], database.prefixes[2], database.vlans[1], database.ip_addresses[2]
    database.prefixes[1].vlan_id = None
    return database


def test_objects_no_longer_in_the_input_are_reported(netbox, fake_netbox, caplog):
    netbox.database_write(sample_database())

    with caplog.at_level(logging.WARNING):
        netbox.database_write(removed_objects_database())

    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert [w.split(" (NetBox ID")[0] for w in warnings[:-1]] == [
        "NetBox IP address '2001:db8::5/128'", "NetBox prefix '10.1.0.0/24'",
        "NetBox VLAN 'servers'", "NetBox VRF 'red'",
    ]
    assert warnings[0].endswith("input ID 2) is no longer in the input")
    assert warnings[-1] == "4 NetBox object(s) are no longer in the input, see the warnings " \
        "above: --prune deletes them"
    assert len(fake_netbox.all("vrfs")) == 1 and len(fake_netbox.all("ip-addresses")) == 2


def test_objects_no_longer_in_the_input_are_pruned(netbox, fake_netbox, caplog):
    netbox.database_write(sample_database())
    fake_netbox.seed("prefixes", prefix="192.0.2.0/24")  # not from phpIPAM: kept

    with caplog.at_level(logging.INFO):
        netbox.database_write(removed_objects_database(), prune=True)

    assert not fake_netbox.all("vrfs") and not fake_netbox.all("vlans")
    assert sorted(p["prefix"] for p in fake_netbox.all("prefixes")) == \
        ["10.0.0.0/24", "192.0.2.0/24", "2001:db8::/64"]
    assert [ip["address"] for ip in fake_netbox.all("ip-addresses")] == ["10.0.0.5/32"]
    assert "Deleted 4 NetBox object(s) no longer in the input." in caplog.text


def test_prune_failure(netbox, fake_netbox, caplog):
    netbox.database_write(sample_database())
    vrf, = fake_netbox.all("vrfs")
    fake_netbox.protected.add(("vrfs", vrf["id"]))

    with pytest.raises(PruneIncompleteError, match="1 object.s. no longer in the input couldn't "
                                                   "be deleted"):
        netbox.database_write(removed_objects_database(), prune=True)

    assert "unable to delete NetBox VRF 'red'" in caplog.text
    assert "dependent objects" in caplog.text
    assert len(fake_netbox.all("vrfs")) == 1 and not fake_netbox.all("vlans")


def test_skipped_and_rejected_objects_are_not_reported(netbox, fake_netbox, caplog):
    '''
    Objects still in the input aren't reported, even if they weren't
    written this time.
    '''

    netbox.database_write(sample_database())
    fake_netbox.rejections["prefixes"] = lambda data: {"prefix": ["no"]}
    database = sample_database()
    for prefix in database.prefixes.values():
        prefix.description = "changed"

    with caplog.at_level(logging.WARNING), pytest.raises(WriteIncompleteError):
        netbox.database_write(database)

    assert "no longer in the input" not in caplog.text


#
# Objects NetBox rejects
#


def reject_prefix(prefix):
    '''
    A fake NetBox rejection for the given prefix.
    '''

    return lambda data: {"prefix": ["not today"]} if data["prefix"] == prefix else None


def test_rejected_object_does_not_stop_the_write(netbox, fake_netbox, caplog):
    fake_netbox.rejections["prefixes"] = reject_prefix("10.1.0.0/24")

    with caplog.at_level(logging.ERROR), pytest.raises(WriteIncompleteError) as exc:
        netbox.database_write(sample_database())

    assert exc.value.rejected == 1
    assert sorted(p["prefix"] for p in fake_netbox.all("prefixes")) == \
        ["10.0.0.0/24", "2001:db8::/64"]
    assert len(fake_netbox.all("ip-addresses")) == 2
    assert "NetBox rejected prefix 10.1.0.0/24" in caplog.text
    assert "prefix: ['not today']" in caplog.text
    assert "NetBox rejected 1 prefixes" in caplog.text


def test_objects_in_a_rejected_vrf_are_skipped(netbox, fake_netbox, caplog):
    fake_netbox.rejections["vrfs"] = lambda data: {"rd": ["bad"]} if data["rd"] == "65000:1" \
        else None

    with caplog.at_level(logging.WARNING), pytest.raises(WriteIncompleteError) as exc:
        netbox.database_write(Database(
            "input",
            vrfs={1: VRF(1, "65000:1"), 2: VRF(2, "65000:2")},
            prefixes={1: Prefix(1, "10.0.0.0/24", vrf_id=1), 2: Prefix(2, "10.0.0.0/24", vrf_id=2)},
            ip_addresses={1: IPAddress(1, "10.0.0.5/24", vrf_id=1)},
        ))

    assert exc.value.rejected == 1
    assert [vrf["rd"] for vrf in fake_netbox.all("vrfs")] == ["65000:2"]
    assert len(fake_netbox.all("prefixes")) == 1
    assert not fake_netbox.all("ip-addresses")
    assert "Skipped 1 prefixes" in caplog.text
    assert "Skipped 1 IP addresses" in caplog.text


def test_prefix_in_a_rejected_vlan_is_written_without_it(netbox, fake_netbox):
    fake_netbox.rejections["vlans"] = lambda data: {"name": ["bad"]}

    with pytest.raises(WriteIncompleteError):
        netbox.database_write(Database(
            "input",
            vlans={1: VLAN(1, 100)},
            prefixes={1: Prefix(1, "10.0.0.0/24", vlan_id=1)},
        ))

    prefix, = fake_netbox.all("prefixes")
    assert prefix["vlan"] is None


def test_rejections_are_counted_across_types(netbox, fake_netbox):
    fake_netbox.rejections["prefixes"] = reject_prefix("10.1.0.0/24")
    fake_netbox.rejections["ip-addresses"] = lambda data: {"address": ["no"]}

    with pytest.raises(WriteIncompleteError) as exc:
        netbox.database_write(sample_database())

    assert exc.value.rejected == 3
    assert "3 object(s) were rejected" in str(exc.value)


def test_other_write_errors_stop_the_write(netbox, fake_netbox, http):
    '''
    Errors other than a rejection (e.g. a server error) aren't specific
    to one object, so they stop the write.
    '''

    fake_netbox.broken.add("vlans")

    with pytest.raises(APIWriteError, match="Server Error"):
        netbox.database_write(sample_database())

    assert not fake_netbox.all("vlans") and not fake_netbox.all("prefixes")


def test_rejection_count_is_reset(netbox, fake_netbox):
    fake_netbox.rejections["prefixes"] = reject_prefix("10.1.0.0/24")
    with pytest.raises(WriteIncompleteError):
        netbox.database_write(sample_database())

    del fake_netbox.rejections["prefixes"]
    netbox.database_write(sample_database())


#
# Known NetBox gaps
#


def test_search_reads_all_pages(netbox, fake_netbox, http):
    for i in range(120):
        fake_netbox.seed("vlans", vid=100, name="vlan100-{}".format(i))
    fake_netbox.seed("vlans", vid=200, name="other")

    vlans = netbox.api_search("ipam", "vlans", vid=100)

    assert sorted(v["name"] for v in vlans) == sorted("vlan100-{}".format(i) for i in range(120))
    assert len(http.calls) == 3
    assert all("vid=100" in url for _, url, _ in http.calls)


def test_read_reads_all_pages(netbox, fake_netbox):
    for i in range(51):
        fake_netbox.seed("vrfs", name="vrf{}".format(i), rd="65000:{}".format(i))

    assert len(netbox.api_read("ipam", "vrfs")) == 51


def test_next_page_uses_configured_endpoint(netbox, http):
    '''
    Behind a proxy, NetBox may send next links with an internal host or
    plain HTTP.
    '''

    http.respond_with(200, {"results": [{"id": 1}],
                            "next": "http://netbox-internal:8000/api/ipam/vlans/"
                                    "?vid=100&limit=1&offset=1"})
    http.respond_with(200, {"results": [{"id": 2}], "next": None})

    assert netbox.api_search("ipam", "vlans", vid=100) == [{"id": 1}, {"id": 2}]

    assert http.calls[1][1] == "https://netbox.test/api/ipam/vlans/?vid=100&limit=1&offset=1"
    assert http.calls[1][2]["verify"] is True


def test_response_without_next(netbox, http):
    http.respond_with(200, {"results": [{"id": 1}]})

    assert netbox.api_read("ipam", "vlans") == [{"id": 1}]


def test_repeated_next_page_is_an_error(netbox, http):
    page = {"results": [{"id": 1}],
            "next": "https://netbox.test/api/ipam/vlans/?limit=1&offset=1"}
    http.respond_with(200, page)
    http.respond_with(200, page)

    with pytest.raises(APIGetError, match="already read"):
        netbox.api_read("ipam", "vlans")


def test_error_on_a_later_page(netbox, http):
    http.respond_with(200, {"results": [{"id": 1}],
                            "next": "https://netbox.test/api/ipam/vlans/?limit=1&offset=1"})
    http.respond_with(500, {"detail": "Server Error"})

    with pytest.raises(APIGetError, match="Server Error"):
        netbox.api_read("ipam", "vlans")
