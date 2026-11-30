#
# IPAM database migration script
# tests/conftest.py - shared pytest fixtures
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
Shared pytest fixtures.

Tests must not reach a real phpIPAM or NetBox server. The http fixture
replaces requests.get/post/put/options with a router that sends each
request to an in-memory fake server (FakePhpIPAM or FakeNetBox) by URL,
and fails the test for any other URL.
'''


# pylint: disable=redefined-outer-name


import datetime
import ipaddress
import json
import logging
import re
import urllib.parse

import pytest
import requests

from ipam_migrator.backend.netbox import CUSTOM_FIELDS
from ipam_migrator.backend.netbox import NetBox
from ipam_migrator.backend.phpipam import PhpIPAM


PHPIPAM_ENDPOINT = "https://phpipam.test/api/app"
PHPIPAM_USER = "apiuser"
PHPIPAM_PASS = "s3cret"

NETBOX_ENDPOINT = "https://netbox.test/api"
NETBOX_TOKEN = "0123456789abcdef"


class FakeResponse:
    '''
    Minimal stand-in for requests.Response.
    '''

    # pylint: disable=too-few-public-methods

    def __init__(self, status_code, obj=None, text=None):
        self.status_code = status_code
        self._obj = obj
        if text is not None:
            self.text = text
        else:
            self.text = json.dumps(obj) if obj is not None else ""

    def json(self):
        '''
        Decode the response body.
        '''

        return json.loads(self.text)


class FakeHTTP:
    '''
    Routes requests calls to fake servers by URL prefix and records them,
    with the requests.Session each was made with.
    '''

    def __init__(self):
        self.servers = {}
        self.calls = []
        self.sessions = []
        self.queued = []

    def add_server(self, endpoint, server):
        '''
        Serve URLs starting with endpoint from server.
        '''

        self.servers[endpoint] = server

    def respond_with(self, status_code, obj=None, text=None):
        '''
        Answer the next request with this response instead of a server.
        '''

        self.queued.append(FakeResponse(status_code, obj, text))

    def methods(self, method):
        '''
        Recorded calls with the given HTTP method.
        '''

        return [call for call in self.calls if call[0] == method]

    def request(self, method, url, session=None, **kwargs):
        '''
        Dispatch one request.
        '''

        method = method.upper()
        self.calls.append((method, url, kwargs))
        self.sessions.append(session)
        if self.queued:
            return self.queued.pop(0)
        for endpoint, server in self.servers.items():
            if url.startswith(endpoint):
                return server.handle(method, url[len(endpoint):], kwargs)
        raise AssertionError("test made a request to an unexpected URL: {} {}".format(method, url))


#
# phpIPAM
#


class FakePhpIPAM:
    # pylint: disable=too-many-instance-attributes
    '''
    In-memory phpIPAM API (app security "SSL with User token").

    routes maps a controller path (e.g. "sections/1/subnets") to the
    "data" to return. Paths not in routes answer with errors[path], or
    a 404 error. Objects are built as phpIPAM 1.9 returns them: IDs,
    numbers and flags as JSON numbers, masks and strict mode as strings
    (older versions returned more of them as strings).
    '''

    def __init__(self):
        # phpIPAM's built-in address tags.
        self.routes = {"addresses/tags": [
            {"id": tag_id, "type": name, "showtag": 1, "bgcolor": "#ffffff",
             "fgcolor": "#000000", "compress": "No", "locked": "Yes", "updateTag": 1}
            for tag_id, name in ((1, "Offline"), (2, "Used"), (3, "Reserved"), (4, "DHCP"))
        ]}
        self.errors = {}
        self.bulk_get = True
        self.logins = 0
        self.token_lifetime = datetime.timedelta(hours=6)
        self.rejected_tokens = set()
        # Tokens expire like on a real server. Tests can move the
        # server's clock forward (clock), and set its time zone
        # (utc_offset), which the "expires" time of a token is in.
        self.clock = datetime.timedelta(0)
        self.utc_offset = datetime.timedelta(0)
        self.token_expiry = {}

    def now(self):
        '''
        The fake server's time, in UTC.
        '''

        return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) + self.clock

    def _token_error(self, kwargs):
        '''
        The error response for a missing, rejected or expired token, or None.
        '''

        token = kwargs.get("headers", {}).get("phpipam-token")
        if not token or token not in self.token_expiry:
            return self._error(401, "Please provide token")
        if token in self.rejected_tokens or self.token_expiry[token] < self.now():
            return self._error(403, "Token expired")
        return None

    def handle(self, method, path, kwargs):
        # pylint: disable=missing-function-docstring,too-many-return-statements
        path = path.strip("/")
        if method == "POST" and path == "user":
            return self._login(kwargs)

        token_error = self._token_error(kwargs)
        if token_error:
            return token_error

        if method == "GET":
            if path == "vlans" and not self.bulk_get:
                # phpIPAM before 1.3 can't list all VLANs: it reads "VLAN
                # None".
                return self._error(404, "Vlan not found")
            if path in self.errors:
                return self._error(*self.errors[path])
            if path in self.routes:
                return FakeResponse(200, {"code": 200, "success": True, "data": self.routes[path]})
            return self._error(404, self._not_found_message(path))

        return self._error(501, "Method not implemented")

    @staticmethod
    def _not_found_message(path):
        '''
        The message phpIPAM sends when there is nothing at path.
        '''

        parts = path.split("/")
        empty_lists = {
            "vlans": "No vlans configured",
            "vrfs": "No vrfs configured",
            "l2domains": "No domains configured",
        }
        if path in empty_lists:
            return empty_lists[path]
        if parts[0] == "sections" and parts[-1] == "subnets":
            return "No subnets found"
        if parts[0] == "subnets" and parts[-1] == "addresses":
            return "No addresses found"
        if parts[0] == "vlans" and len(parts) == 2:
            return "Vlan not found"
        if parts[0] == "vrfs" and len(parts) == 2:
            return "VRF not found"
        return "Invalid Id"

    @staticmethod
    def _error(code, message):
        return FakeResponse(code, {"code": code, "success": False, "message": message})

    def _login(self, kwargs):
        auth = kwargs.get("auth")
        if auth is None or (auth.username, auth.password) != (PHPIPAM_USER, PHPIPAM_PASS):
            return self._error(500, "Invalid username or password")
        self.logins += 1
        token = "token-{}".format(self.logins)
        self.token_expiry[token] = self.now() + self.token_lifetime
        # phpIPAM gives the expiry time in its local time, without a time zone.
        expires = self.token_expiry[token] + self.utc_offset
        return FakeResponse(200, {"code": 200, "success": True, "data": {
            "token": token,
            "expires": expires.strftime("%Y-%m-%d %H:%M:%S"),
        }})

    #
    # Builders for phpIPAM-shaped objects. Each one adds the object to
    # the routes that list it, and to its own "<controller>/<id>" route.
    #

    def stringify(self):
        '''
        Turn every number in the routes into a string, as older phpIPAM
        versions (and PHP without native types from MySQL) return them.
        '''

        for data in self.routes.values():
            for obj in (data if isinstance(data, list) else [data]):
                for key, value in obj.items():
                    if isinstance(value, int) and not isinstance(value, bool):
                        obj[key] = str(value)

    def _append(self, path, obj):
        self.routes.setdefault(path, []).append(obj)

    def add_section(self, section_id, name="Section", **fields):
        # pylint: disable=missing-function-docstring
        obj = {
            "id": section_id, "name": name, "description": None,
            "masterSection": 0, "permissions": "{}", "strictMode": "1",
            "subnetOrdering": None, "order": None, "editDate": None, "showSubnet": 1,
            "showVLAN": 0, "showVRF": 0, "showSupernetOnly": 0, "DNS": None,
        }
        obj.update(fields)
        self._append("sections", obj)
        return obj

    @staticmethod
    def _subnet(subnet_id, section_id, subnet, mask, description, **fields):
        '''
        A subnet as phpIPAM 1.9 lists it: IDs, flags and the VLAN and VRF
        IDs as numbers (0 for none), the mask as a string.
        '''

        obj = {
            "id": subnet_id, "subnet": subnet, "mask": None if mask is None else str(mask),
            "sectionId": section_id, "description": description, "linked_subnet": None,
            "firewallAddressObject": None, "vrfId": 0, "masterSubnetId": 0,
            "allowRequests": 0, "vlanId": 0, "showName": 0, "device": 0, "permissions": "{}",
            "pingSubnet": 0, "discoverSubnet": 0, "resolveDNS": 0, "DNSrecursive": 0,
            "DNSrecords": 0, "nameserverId": 0, "scanAgent": None, "customer_id": None,
            "isFolder": 0, "isFull": 0, "isPool": 0, "tag": 2, "threshold": 0,
            "location": None, "editDate": None, "lastScan": None, "lastDiscovery": None,
        }
        obj.update(fields)
        return obj

    # pylint: disable=too-many-arguments,too-many-positional-arguments
    def add_subnet(self, subnet_id, section_id, subnet, mask,
                   vlan_id=0, vrf_id=0, description=None, **fields):
        # pylint: disable=missing-function-docstring
        obj = self._subnet(subnet_id, section_id, subnet, mask, description,
                           vlanId=vlan_id, vrfId=vrf_id, **fields)
        self._append("sections/{}/subnets".format(section_id), obj)
        return obj

    def add_folder(self, folder_id, section_id, name, subnet="0.0.0.0", mask=""):
        '''
        A folder: phpIPAM lists folders with the subnets of a section,
        with isFolder set, their name as the description, and subnet
        "0.0.0.0" with an empty mask.
        '''

        obj = self._subnet(folder_id, section_id, subnet, mask, name, isFolder=1)
        self._append("sections/{}/subnets".format(section_id), obj)
        return obj

    # pylint: disable=too-many-arguments,too-many-positional-arguments
    def add_address(self, address_id, subnet_id, ip,
                    description=None, hostname=None, note=None, **fields):
        # pylint: disable=missing-function-docstring
        obj = {
            "id": address_id, "subnetId": subnet_id, "ip": ip, "is_gateway": 0,
            "description": description, "hostname": hostname, "mac": None, "owner": None,
            "tag": 2, "deviceId": None, "location": None, "port": None, "note": note,
            "lastSeen": "1970-01-01 00:00:01", "excludePing": 0, "PTRignore": 0, "PTR": 0,
            "firewallAddressObject": None, "editDate": None, "customer_id": None,
        }
        obj.update(fields)
        self._append("subnets/{}/addresses".format(subnet_id), obj)
        return obj

    def add_vlan(self, vlan_id, number, name=None, domain_id=1, description=None):
        # pylint: disable=missing-function-docstring
        obj = {
            "id": vlan_id, "domainId": domain_id, "name": name, "number": number,
            "description": description, "editDate": None, "customer_id": None,
        }
        self._append("vlans", obj)
        self.routes["vlans/{}".format(vlan_id)] = obj
        return obj

    def add_vrf(self, vrf_id, rd, name="VRF", description=None):
        # pylint: disable=missing-function-docstring
        obj = {"id": vrf_id, "name": name, "rd": rd, "description": description,
               "sections": None, "editDate": None, "customer_id": None}
        self._append("vrfs", obj)
        self.routes["vrfs/{}".format(vrf_id)] = obj
        return obj

    def add_l2domain(self, domain_id, name, description=None):
        # pylint: disable=missing-function-docstring
        obj = {"id": domain_id, "name": name, "description": description, "sections": None}
        self._append("l2domains", obj)
        return obj


#
# NetBox
#


NETBOX_KINDS = ("vrfs", "vlan-groups", "vlans", "prefixes", "ip-addresses")
NETBOX_OBJECT_TYPES = {
    "vrfs": "ipam.vrf", "vlan-groups": "ipam.vlangroup", "vlans": "ipam.vlan",
    "prefixes": "ipam.prefix", "ip-addresses": "ipam.ipaddress",
}
# NetBox's DNSValidator (netbox/ipam/validators.py).
NETBOX_DNS_NAME_RE = re.compile(r"^([0-9A-Za-z_-]+|\*)(\.[0-9A-Za-z_-]+)*\.?$")
NETBOX_PAGE_SIZE = 50


ACTIVE = {"value": "active", "label": "Active"}


class FakeNetBox:
    '''
    In-memory NetBox REST API for the ipam endpoints the migrator uses.

    Objects are stored as NetBox returns them: related objects (vrf,
    vlan, group) nested as {"id": ...}, choices (status) as
    {"value": ..., "label": ...}, IP addresses with a mask, and every
    custom field for the object type in custom_fields (None if unset;
    writes merge custom_fields). List endpoints are paginated like
    NetBox (limit/offset, default 50), and filter on custom fields with
    cf_<name> and cf_<name>__empty; unknown filters are ignored, as
    NetBox does.

    Custom fields are at extras/custom-fields. cf_permissions has the
    actions on them the token is allowed; delete_allowed whether it may
    delete objects, and protected the (kind, id) of objects NetBox won't
    delete, as other objects depend on them.
    '''

    def __init__(self):
        self.objects = {kind: {} for kind in NETBOX_KINDS}
        self.custom_fields = {}
        self.cf_permissions = {"view", "add", "change"}
        self.delete_allowed = True
        self.protected = set()
        # Kinds whose writes fail with a server error (HTTP 500).
        self.broken = set()
        self.next_id = 1
        # Tests can make NetBox reject objects: rejections[kind] is a
        # function of the written data, returning NetBox's error (a dict
        # of field to messages) or None.
        self.rejections = {}

    def _validate(self, kind, data):
        '''
        NetBox's validation of written data: a dict of errors, or None.
        '''

        data = {key: value.strip() if isinstance(value, str) else value
                for key, value in data.items()}

        for field, max_length in (("description", 200), ("name", 64 if kind == "vlans" else 100)):
            if len(data.get(field) or "") > max_length:
                return {field: ["Ensure this field has no more than {} characters.".format(
                    max_length,
                )]}
        if kind == "vlans" and not 1 <= int(data.get("vid") or 0) <= 4094:
            return {"vid": ["Ensure this value is less than or equal to 4094."]}
        dns_name = data.get("dns_name") if kind == "ip-addresses" else None
        if dns_name and (len(dns_name) > 255 or not NETBOX_DNS_NAME_RE.match(dns_name)):
            return {"dns_name": ["Only alphanumeric characters, asterisks, hyphens, periods, "
                                 "and underscores are allowed in DNS names"]}
        if kind in self.rejections:
            return self.rejections[kind](data)
        return None

    def handle(self, method, path, kwargs):
        # pylint: disable=missing-function-docstring,too-many-return-statements
        url = urllib.parse.urlparse(path)
        parts = url.path.strip("/").split("/")

        if not self._authorised(kwargs):
            return FakeResponse(403, {"detail": "Invalid token"})
        if parts[:2] == ["extras", "custom-fields"]:
            return self._custom_fields(method, parts, kwargs, urllib.parse.parse_qs(url.query))
        if len(parts) < 2 or parts[0] != "ipam" or parts[1] not in self.objects:
            return FakeResponse(404, {"detail": "Not found."})

        kind = parts[1]
        obj_id = int(parts[2]) if len(parts) > 2 else None

        if method == "DELETE" and obj_id is not None:
            return self._delete(kind, obj_id)

        if method == "GET" and obj_id is None:
            return self._list(kind, path, urllib.parse.parse_qs(url.query))
        if method in ("POST", "PUT"):
            if kind in self.broken:
                return FakeResponse(500, {"detail": "Server Error"})
            data = json.loads(kwargs["data"])
            errors = self._validate(kind, data)
            if errors:
                return FakeResponse(400, errors)
        if method == "POST" and obj_id is None:
            return FakeResponse(201, self._store(kind, data))
        if method == "PUT" and obj_id is not None:
            if obj_id not in self.objects[kind]:
                return FakeResponse(404, {"detail": "Not found."})
            return FakeResponse(200, self._store(kind, data, obj_id))
        return FakeResponse(405, {"detail": "Method \"{}\" not allowed.".format(method)})

    @staticmethod
    def _authorised(kwargs):
        class _Req:  # pylint: disable=too-few-public-methods
            headers = {}
        auth = kwargs.get("auth")
        if auth is None:
            return False
        return auth(_Req()).headers.get("Authorization") == "Token {}".format(NETBOX_TOKEN)

    def _custom_fields(self, method, parts, kwargs, query):
        '''
        The extras/custom-fields endpoint.
        '''

        forbidden = FakeResponse(403, {"detail": "You do not have permission to perform this "
                                                 "action."})
        if method == "GET":
            if "view" not in self.cf_permissions:
                return forbidden
            names = query.get("name")
            return FakeResponse(200, {
                "count": len(self.custom_fields), "next": None, "previous": None,
                "results": [cf for cf in self.custom_fields.values()
                            if not names or cf["name"] in names],
            })
        data = json.loads(kwargs["data"])
        if method == "POST":
            if "add" not in self.cf_permissions:
                return forbidden
            if data["name"] in self.custom_fields:
                return FakeResponse(400, {"name": ["custom field with this name already "
                                                   "exists."]})
            return FakeResponse(201, self.add_custom_field(**data))
        if method == "PATCH" and len(parts) > 2:
            if "change" not in self.cf_permissions:
                return forbidden
            for custom_field in self.custom_fields.values():
                if custom_field["id"] == int(parts[2]):
                    custom_field.update(data)
                    self._custom_field_defaults()
                    return FakeResponse(200, custom_field)
            return FakeResponse(404, {"detail": "Not found."})
        return FakeResponse(405, {"detail": "Method \"{}\" not allowed.".format(method)})

    def add_custom_field(self, name, type="integer", object_types=None, **fields):
        '''
        Add a custom field, as NetBox returns it.
        '''

        # pylint: disable=redefined-builtin
        custom_field = dict(fields, id=self.next_id, name=name,
                            type={"value": type, "label": type.title()},
                            object_types=list(object_types or NETBOX_OBJECT_TYPES.values()))
        self.next_id += 1
        self.custom_fields[name] = custom_field
        self._custom_field_defaults()
        return custom_field

    def _custom_field_defaults(self):
        '''
        Give every object every custom field for its type (None if unset).
        '''

        for kind, objs in self.objects.items():
            for obj in objs.values():
                for name in self._kind_custom_fields(kind):
                    obj["custom_fields"].setdefault(name, None)

    def _kind_custom_fields(self, kind):
        return [name for name, cf in self.custom_fields.items()
                if NETBOX_OBJECT_TYPES[kind] in cf["object_types"]]

    def _delete(self, kind, obj_id):
        if not self.delete_allowed:
            return FakeResponse(403, {"detail": "You do not have permission to perform this "
                                                "action."})
        if obj_id not in self.objects[kind]:
            return FakeResponse(404, {"detail": "Not found."})
        if (kind, obj_id) in self.protected:
            return FakeResponse(409, {"detail": "Unable to delete object. 1 dependent objects "
                                                "were found: 10.0.0.0/24"})
        del self.objects[kind][obj_id]
        return FakeResponse(204)

    def by_input_id(self, kind, input_id):
        '''
        The objects of the given kind with the given phpipam_id.
        '''

        return [obj for obj in self.objects[kind].values()
                if obj["custom_fields"].get("phpipam_id") == input_id]

    def seed(self, kind, **fields):
        '''
        Add an object directly, as if it was already in NetBox.
        '''

        return self._store(kind, fields)

    def all(self, kind):
        '''
        All objects of the given kind.
        '''

        return list(self.objects[kind].values())

    def _store(self, kind, data, obj_id=None):
        if obj_id is None:
            obj_id = self.next_id
            self.next_id += 1
            obj = {"id": obj_id, "description": "", "custom_fields": {}}
            obj.update({
                "vrfs": {"name": "", "rd": None, "enforce_unique": True, "comments": ""},
                "vlan-groups": {"name": "", "slug": ""},
                "vlans": {"name": "", "vid": None, "group": None, "status": ACTIVE,
                          "comments": ""},
                "prefixes": {"prefix": None, "vrf": None, "vlan": None, "is_pool": False,
                             "mark_utilized": False, "status": ACTIVE, "comments": ""},
                "ip-addresses": {"address": None, "vrf": None, "dns_name": "",
                                 "comments": "", "status": ACTIVE},
            }[kind])
        else:
            obj = dict(self.objects[kind][obj_id])

        for key, value in data.items():
            if key == "custom_fields":
                # NetBox merges the custom fields written with the others.
                value = dict(obj.get("custom_fields") or {}, **(value or {}))
            # NetBox's API strips whitespace from both ends of text, and
            # NetBox lowercases DNS names when it saves an IP address.
            if isinstance(value, str):
                value = value.strip()
            if key == "dns_name" and value:
                value = value.lower()
            if key in ("vrf", "vlan", "group"):
                value = {"id": value} if isinstance(value, int) else value
            elif key == "status" and isinstance(value, str):
                value = {"value": value, "label": value.title()}
            obj[key] = value

        if kind == "ip-addresses" and "/" not in obj["address"]:
            addr = ipaddress.ip_address(obj["address"])
            obj["address"] = "{}/{}".format(addr, addr.max_prefixlen)

        for name in self._kind_custom_fields(kind):
            obj["custom_fields"].setdefault(name, None)

        self.objects[kind][obj_id] = obj
        return obj

    @staticmethod
    def _related_id(obj, key):
        return obj[key]["id"] if obj.get(key) else None

    def _matches(self, kind, obj, key, value):
        # pylint: disable=too-many-return-statements
        if key.startswith("cf_"):
            name, _, lookup = key[3:].partition("__")
            if name not in self._kind_custom_fields(kind):
                return True  # NetBox ignores unknown filters
            current = obj["custom_fields"].get(name)
            if lookup == "empty":
                return (current is None) == (value.lower() == "true")
            return current is not None and str(current) == value
        if key.endswith("_id"):
            want = None if value == "null" else int(value)
            return self._related_id(obj, key[:-3]) == want
        if key == "q":
            return self._q_matches(kind, obj, value)
        if key == "address":
            return ipaddress.ip_interface(obj["address"]).ip == ipaddress.ip_address(value)
        if key == "prefix":
            return ipaddress.ip_network(obj["prefix"]) == ipaddress.ip_network(value)
        if key in ("limit", "offset"):
            return True
        if key in obj:
            return str(obj[key]) == value
        return True  # NetBox ignores unknown filters

    @staticmethod
    def _q_matches(kind, obj, value):
        '''
        Approximation of NetBox's "q" quick search.
        '''

        value_lower = value.lower()
        text = " ".join(str(obj.get(k) or "") for k in ("name", "description", "dns_name"))
        if value_lower in text.lower():
            return True
        try:
            if kind == "prefixes":
                return ipaddress.ip_network(value, strict=False).subnet_of(
                    ipaddress.ip_network(obj["prefix"]))
            if kind == "ip-addresses":
                return ipaddress.ip_interface(obj["address"]).ip == ipaddress.ip_address(value)
        except (TypeError, ValueError):
            return False
        return value_lower in str(obj.get("rd") or "").lower()

    def _list(self, kind, path, query):
        results = [
            obj for obj in self.objects[kind].values()
            if all(self._matches(kind, obj, key, values[-1]) for key, values in query.items())
        ]
        limit = int(query.get("limit", [NETBOX_PAGE_SIZE])[-1])
        offset = int(query.get("offset", ["0"])[-1])
        page = results[offset:offset + limit]

        next_url = None
        if offset + limit < len(results):
            url = urllib.parse.urlparse(NETBOX_ENDPOINT + path)
            params = {k: v[-1] for k, v in query.items()}
            params.update(limit=limit, offset=offset + limit)
            next_url = url._replace(query=urllib.parse.urlencode(params)).geturl()

        return FakeResponse(200, {
            "count": len(results), "next": next_url, "previous": None, "results": page,
        })


#
# Fixtures
#


@pytest.fixture
def logger():
    '''
    Logger to pass to backends. Use pytest's caplog fixture to check
    what was logged.
    '''

    test_logger = logging.getLogger("ipam-migrator-test")
    test_logger.setLevel(logging.DEBUG)
    return test_logger


@pytest.fixture
def http(monkeypatch):
    '''
    Send all requests (requests.Session.request, which requests.get etc.
    use too) to a FakeHTTP router.
    '''

    router = FakeHTTP()

    def session_request(session, method, url, **kwargs):
        return router.request(method, url, session=session, **kwargs)

    monkeypatch.setattr(requests.Session, "request", session_request)
    return router


@pytest.fixture
def fake_phpipam(http):
    '''
    In-memory phpIPAM server at PHPIPAM_ENDPOINT.
    '''

    server = FakePhpIPAM()
    http.add_server(PHPIPAM_ENDPOINT, server)
    return server


@pytest.fixture
def fake_netbox(http):
    '''
    In-memory NetBox server at NETBOX_ENDPOINT.
    '''

    server = FakeNetBox()
    # NetBox set up for ipam-migrator: tests of setting it up remove them.
    for name, spec in CUSTOM_FIELDS.items():
        server.add_custom_field(name, **spec)
    http.add_server(NETBOX_ENDPOINT, server)
    return server


@pytest.fixture
def phpipam(logger, fake_phpipam):
    '''
    PhpIPAM backend connected to fake_phpipam.
    '''

    # pylint: disable=unused-argument
    return PhpIPAM(logger, "input", PHPIPAM_ENDPOINT, "login",
                   [PHPIPAM_USER, PHPIPAM_PASS], True)


@pytest.fixture
def netbox(logger, fake_netbox):
    '''
    NetBox backend connected to fake_netbox.
    '''

    # pylint: disable=unused-argument
    return NetBox(logger, "output", NETBOX_ENDPOINT, "key", [NETBOX_TOKEN], True)


@pytest.fixture
def endpoint_args(fake_phpipam, fake_netbox):
    '''
    Command line options for fake_phpipam (input) and fake_netbox (output).
    '''

    # pylint: disable=unused-argument
    return {
        "input": ["--input-type", "phpipam", "--input-url", PHPIPAM_ENDPOINT,
                  "--input-user", PHPIPAM_USER, "--input-secret", PHPIPAM_PASS],
        "output": ["--output-type", "netbox", "--output-url", NETBOX_ENDPOINT,
                   "--output-secret", NETBOX_TOKEN],
    }
