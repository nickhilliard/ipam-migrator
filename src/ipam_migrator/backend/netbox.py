#
# IPAM database migration script
# ipam_migrator/backend/netbox.py - NetBox database backend
#
# Copyright (c) 2017 Catalyst.net Ltd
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
phpIPAM database backend.
'''


# pylint: disable=too-many-lines


import ipaddress
import json
import re
import urllib.parse

import requests

from ipam_migrator.backend.base import BaseBackend
from ipam_migrator.backend.base import response_error_text
from ipam_migrator.backend.base import response_json

from ipam_migrator.db.ip_address import IPAddress
from ipam_migrator.db.prefix import Prefix
from ipam_migrator.db.vlan import VLAN
from ipam_migrator.db.vlan_group import VLANGroup
from ipam_migrator.db.vrf import VRF

from ipam_migrator.exception import APIAuthError
from ipam_migrator.exception import APIGetError
from ipam_migrator.exception import APIReadError
from ipam_migrator.exception import APIWriteError
from ipam_migrator.exception import AuthMethodUnsupportedError
from ipam_migrator.exception import CustomFieldError
from ipam_migrator.exception import PruneIncompleteError
from ipam_migrator.exception import WriteIncompleteError


# NetBox's validation of IP address DNS names (DNSValidator in
# netbox/ipam/validators.py), and the length of the field.
DNS_NAME_RE = re.compile(r"^([0-9A-Za-z_-]+|\*)(\.[0-9A-Za-z_-]+)*\.?$")
DNS_NAME_MAX_LENGTH = 255

# Lengths of NetBox text fields that phpIPAM allows to be longer.
DESCRIPTION_MAX_LENGTH = 200
VLAN_NAME_MAX_LENGTH = 64

# NetBox object types ipam-migrator writes, by API endpoint.
OBJECT_TYPES = {
    "vrfs": "ipam.vrf",
    "vlan-groups": "ipam.vlangroup",
    "vlans": "ipam.vlan",
    "prefixes": "ipam.prefix",
    "ip-addresses": "ipam.ipaddress",
}
OBJECT_TYPE_NAMES = {
    "vrfs": "VRF",
    "vlan-groups": "VLAN group",
    "vlans": "VLAN",
    "prefixes": "prefix",
    "ip-addresses": "IP address",
}

# The custom field holding the ID of the input (phpIPAM) object each NetBox
# object was written from, so that it is found again when the object's
# key (e.g. a VRF's RD) changed in the input.
ID_FIELD = "phpipam_id"

# The NetBox custom fields ipam-migrator needs, as they are created.
CUSTOM_FIELDS = {
    ID_FIELD: {
        "type": "integer",
        "object_types": list(OBJECT_TYPES.values()),
        "label": "phpIPAM ID",
        "description": "ID of the phpIPAM object this object was migrated from "
                       "(set by ipam-migrator)",
        "group_name": "phpIPAM",
        "filter_logic": "exact",
        "ui_editable": "no",
    },
}

def _phpipam_field(field_type, object_type, label, description):
    '''
    A custom field for phpIPAM data NetBox has no field for.
    '''

    return {
        "type": field_type,
        "object_types": [object_type],
        "label": label,
        "description": description + " (set by ipam-migrator)",
        "group_name": "phpIPAM",
        "filter_logic": "exact",
        "ui_editable": "no",
    }


CUSTOM_FIELDS.update({
    "phpipam_section": _phpipam_field("text", "ipam.prefix", "Section",
                                      "The phpIPAM section of the subnet"),
    "phpipam_tag": _phpipam_field("text", "ipam.ipaddress", "Tag",
                                  "The phpIPAM tag of the address, e.g. Used or Reserved"),
    "phpipam_mac": _phpipam_field("text", "ipam.ipaddress", "MAC address",
                                  "The MAC address of the address in phpIPAM"),
    "phpipam_owner": _phpipam_field("text", "ipam.ipaddress", "Owner",
                                    "The owner of the address in phpIPAM"),
    "phpipam_gateway": _phpipam_field("boolean", "ipam.ipaddress", "Gateway",
                                      "Whether the address is its subnet's gateway in phpIPAM"),
})

# NetBox IP address statuses for phpIPAM address tags (lowercase). Other
# tags (added in phpIPAM) are written as active; the tag itself is kept
# in the phpipam_tag custom field.
TAG_STATUSES = {
    "used": "active",
    "reserved": "reserved",
    "dhcp": "dhcp",
    "offline": "deprecated",
}

# The order to delete objects that are no longer in the input in: objects
# before the objects they refer to.
PRUNE_ORDER = ("ip-addresses", "prefixes", "vlans", "vlan-groups", "vrfs")

# The VLAN IDs (VIDs) NetBox accepts. phpIPAM accepts 0, and up to its
# vlanMax setting (4096 by default).
VLAN_VID_MIN = 1
VLAN_VID_MAX = 4094

# Added to text shortened to fit a NetBox field.
SHORTENED_MARKER = "..."


class HTTPTokenAuth(requests.auth.AuthBase):
    '''
    Attaches NetBox API token authentication to the given Request object.

    NetBox (4.5 and later) has v1 and v2 API tokens. A v2 token is
    "nbt_<key>.<token>", and is sent as "Bearer <token>"; a v1 token is
    sent as "Token <token>".
    '''

    # Prefix of NetBox v2 API tokens (TOKEN_PREFIX in netbox/users/constants.py).
    V2_TOKEN_PREFIX = "nbt_"


    # pylint: disable=too-few-public-methods


    def __init__(self, token):
        '''
        HTTPTokenAuth object constructor.
        '''

        self.token = token


    def __eq__(self, other):
        '''
        HTTPTokenAuth equality checking method.
        '''

        return self.token == other.token


    def __ne__(self, other):
        '''
        HTTPTokenAuth non-equality checking method.
        '''

        return self.token != other.token


    def __call__(self, req):
        '''
        HTTPTokenAuth calling method.
        '''

        keyword = "Bearer" if self.token.startswith(self.V2_TOKEN_PREFIX) else "Token"
        req.headers["Authorization"] = "{} {}".format(keyword, self.token)
        return req


class NetBox(BaseBackend):
    '''
    NetBox API backend.
    '''


    # pylint: disable=too-many-public-methods,too-many-instance-attributes
    # output only, as reading from NetBox isn't implemented
    # pylint: disable=abstract-method


    # pylint: disable=too-many-arguments,too-many-positional-arguments
    def __init__(self,
                 logger, name,
                 api_endpoint, api_auth_method,
                 api_auth_data, api_ssl_verify,
                 api_ssl_cert=None, api_timeout=None):
        '''
        NetBox API backend constructor.

        api_ssl_verify is True or False to verify the server's TLS
        certificate (or not), or the path of a CA bundle to verify it
        with. api_ssl_cert is the path of a PEM file with a client
        certificate and its private key, to present to the server.
        api_timeout is the request timeout in seconds (see BaseBackend).
        '''

        super().__init__(logger, name, timeout=api_timeout)

        # Configuration fields.
        self.api_endpoint = api_endpoint

        self.token = None
        self.api_auth_method = api_auth_method
        if self.api_auth_method == "key":
            self.api_key = api_auth_data[0]
            self.api_token = None
        elif self.api_auth_method == "token":
            self.api_key = None
            self.api_token = api_auth_data[0]
        else:
            raise AuthMethodUnsupportedError(
                "netbox",
                api_auth_method,
                ("key", "token"),
            )

        self.api_ssl_verify = api_ssl_verify
        self.api_ssl_cert = api_ssl_cert

        # Runtime fields.
        self.rejected = 0
        # The input IDs of the objects being written, by NetBox kind.
        self.input_ids = {}
        if not self.api_ssl_verify:
            # Try to uppress urllib3's InsecureRequestWarning.
            # disable_warnings is not available on all urllib3 versions.
            # Only call it if it is available.
            try:
                from urllib3 import disable_warnings
                from urllib3.exceptions import InsecureRequestWarning
                disable_warnings(InsecureRequestWarning)
            except ImportError:
                pass
            try:
                from requests.packages.urllib3 import disable_warnings
                from requests.packages.urllib3.exceptions import InsecureRequestWarning
                disable_warnings(InsecureRequestWarning)
            except ImportError:
                pass


    #
    ##
    #


    def api_authenticate(self):
        '''
        Authenticate with the API backend.
        '''

        if self.token:
            return
        if self.api_key and not self.token:
            self.token = self.api_key
        elif self.api_token and not self.token:
            self.token = self.api_token
        else:
            raise APIAuthError(
                0, "no API token for NetBox API endpoint '{}'".format(self.api_endpoint),
            )


    def api_get(self, uri):
        '''
        Send a GET request for a list of objects to the API backend,
        and return the objects from all pages of the response.

        NetBox paginates lists, and gives the URL of the next page in
        "next". Only the query string of that URL is used, with the
        configured endpoint, so that the next page is fetched from the
        same host and scheme, even if NetBox (behind a proxy) sends
        another one.
        '''

        base_uri = uri.split("?", 1)[0]
        seen = {uri}
        results = []

        while True:
            obj = self.api_get_page(uri)
            results.extend(obj["results"])

            next_uri = obj.get("next")
            if not next_uri:
                return results

            uri = "{}?{}".format(base_uri, urllib.parse.urlsplit(next_uri).query)
            if uri in seen:
                raise APIGetError(200, "next page '{}' was already read".format(next_uri))
            seen.add(uri)


    def api_get_page(self, uri):
        '''
        Send a GET request to the API backend, and return the decoded
        response.
        '''

        self.api_authenticate()

        response = self.session.get(
            uri,
            auth=HTTPTokenAuth(self.token),
            verify=self.api_ssl_verify,
            cert=self.api_ssl_cert,
            timeout=self.timeout,
        )

        if not response.text:
            raise APIReadError(response.status_code, "(empty response)")

        obj = response_json(response)

        if response.status_code == 200 and isinstance(obj, dict) and "results" in obj: # OK
            return obj
        if response.status_code == 200:
            raise APIGetError(
                response.status_code,
                "unexpected response from {}: {}".format(uri, response_error_text(response, obj)),
            )
        raise APIGetError(response.status_code, self.error_text(response, obj))


    def api_read(self, *args):
        '''
        Read an object from the API backend.
        '''

        command = "/".join((str(a) for a in args))

        return self.api_get("{}/{}/".format(self.api_endpoint, command))


    def api_search(self, *args, **kwargs):
        '''
        Search for objects on the API backend.
        '''

        link = "/".join(args)
        params = urllib.parse.urlencode(kwargs)
        command = "{}/?{}".format(link, params)

        return self.api_get("{}/{}".format(self.api_endpoint, command))


    def api_write(self, *args, data=None):
        '''
        Write an object to the API backend.
        '''

        self.api_authenticate()

        req_type = args[0]
        functions = {
            "POST": self.session.post,
            "PUT": self.session.put,
            "PATCH": self.session.patch,
        }
        if req_type not in functions:
            raise APIWriteError(0, "request type '{}' unsupported by api_write".format(req_type))

        function = functions[req_type]
        command = "/".join((str(a) for a in args[1:]))
        uri = "{}/{}/".format(self.api_endpoint, command)

        response = function(
            uri,
            auth=HTTPTokenAuth(self.token),
            data=json.dumps(data),
            verify=self.api_ssl_verify,
            cert=self.api_ssl_cert,
            headers={"Content-Type": "application/json"},
            timeout=self.timeout,
        )

        if not response.text:
            raise APIReadError(response.status_code, "(empty response)")

        obj = response_json(response)

        if response.status_code in (200, 201) and not isinstance(obj, dict):
            raise APIWriteError(
                response.status_code,
                "unexpected response from {}: {}".format(uri, response_error_text(response, obj)),
            )
        if response.status_code == 200: # OK
            if req_type == "POST":
                raise APIWriteError(
                    0,
                    "received 200 (OK) response on a POST request, was expecting 201 (Created), "
                    "check that the request is not being converted from a POST to a GET "
                    "(e.g. when being redirected from HTTP to HTTPS), URI: {}".format(uri),
                )
            return obj
        if response.status_code == 201: # Created
            return obj
        elif response.status_code == 405: # Method Not Allowed
            raise APIWriteError(
                response.status_code,
                "method not allowed at URI '{}', is the right URI being accessed?".format(
                    uri,
                ),
            )
        else:
            raise APIWriteError(response.status_code, self.error_text(response, obj))


    @staticmethod
    def error_text(response, obj):
        '''
        The error message for a NetBox error response, with a hint for
        authentication errors.
        '''

        if response.status_code == 400 and isinstance(obj, dict):
            return "bad request:\n{}".format(
                "\n".join("  {}: {}".format(key, value) for key, value in obj.items()),
            )
        text = response_error_text(response, obj)
        if response.status_code in (401, 403):
            text += " (check the NetBox API token, and its permissions)"
        return text


    def api_put(self, *args, data=None):
        '''
        Send a PUT request to the API backend.
        '''

        return self.api_write("PUT", *args, data=data)


    def api_post(self, *args, data=None):
        '''
        Send a POST request to the API backend.
        '''

        return self.api_write("POST", *args, data=data)


    def api_delete(self, *args):
        '''
        Send a DELETE request to the API backend.
        '''

        self.api_authenticate()

        uri = "{}/{}/".format(self.api_endpoint, "/".join(str(a) for a in args))
        response = self.session.delete(
            uri,
            auth=HTTPTokenAuth(self.token),
            verify=self.api_ssl_verify,
            cert=self.api_ssl_cert,
            timeout=self.timeout,
        )

        if response.status_code == 204: # No Content
            return
        raise APIWriteError(
            response.status_code, self.error_text(response, response_json(response)),
        )


    #
    ##
    #


    def database_write(self, database, prune=False):
        '''
        Write a Database object to the API backend.

        Each NetBox object gets the ID of its input object in the custom
        field ID_FIELD (created if it is missing, see
        custom_fields_ensure), and an existing object is found by it
        first. NetBox objects with an input ID that is no longer in the
        database are logged; with prune, they are deleted.

        Objects NetBox rejects (HTTP 400, e.g. invalid data) are logged
        and skipped, and the rest are still written; then
        WriteIncompleteError is raised. Objects referring to a rejected
        object are handled like other missing references. Other errors
        stop the write.
        '''

        # pylint: disable=unused-variable,too-many-locals

        self.rejected = 0

        self.custom_fields_ensure()

        # The input IDs of the objects of each type, to tell which NetBox
        # objects are no longer in the input.
        self.input_ids = {
            "vrfs": {obj.id_get() for obj in database.vrfs.values()},
            "vlan-groups": {obj.id_get() for obj in database.vlan_groups.values()},
            "vlans": {obj.id_get() for obj in database.vlans.values()},
            "prefixes": {obj.id_get() for obj in database.prefixes.values()},
            "ip-addresses": {obj.id_get() for obj in database.ip_addresses.values()},
        }

        if database.vlan_groups:
            vlan_groups_old = database.vlan_groups
            vlan_groups_new, vlan_groups_old_to_new = self.vlan_groups_write(vlan_groups_old)
        else:
            vlan_groups_old = {}
            vlan_groups_new = {}
            vlan_groups_old_to_new = {}

        if database.vlans:
            vlans_old = database.vlans
            vlans_new, vlans_old_to_new = self.vlans_write(vlans_old, vlan_groups_old_to_new)
        else:
            vlans_old = {}
            vlans_new = {}
            vlans_old_to_new = {}

        if database.vrfs:
            vrfs_old = database.vrfs
            vrfs_new, vrfs_old_to_new = self.vrfs_write(vrfs_old)
        else:
            vrfs_old = {}
            vrfs_new = {}
            vrfs_old_to_new = {}

        if database.prefixes:
            prefixes_old = database.prefixes
            prefixes_new, prefixes_old_to_new = self.prefixes_write(
                prefixes_old,
                vlans_new, vlans_old_to_new,
                vrfs_new, vrfs_old_to_new,
            )
        else:
            prefixes_old = {}
            prefixes_new = {}
            prefixes_old_to_new = {}

        if database.ip_addresses:
            ip_addresses_old = database.ip_addresses
            ip_addresses_new, ip_addresses_old_to_new = self.ip_addresses_write(
                ip_addresses_old,
                vrfs_new, vrfs_old_to_new,
            )
        else:
            ip_addresses_old = {}
            ip_addresses_new = {}
            ip_addresses_old_to_new = {}

        prune_failed = self.stale_objects_handle(prune)

        if self.rejected:
            raise WriteIncompleteError(self.rejected)
        if prune_failed:
            raise PruneIncompleteError(prune_failed)


    def custom_fields_ensure(self):
        '''
        Check that NetBox has the custom fields ipam-migrator needs
        (CUSTOM_FIELDS), for the object types it writes. Create missing
        ones, and add missing object types to existing ones. Raises
        CustomFieldError if that needs permissions the API token doesn't
        have, or a custom field has the wrong type.
        '''

        try:
            existing = {cf["name"]: cf for cf in self.api_read("extras", "custom-fields")}
        except APIGetError as err:
            if err.api_code != 403:
                raise
            raise CustomFieldError(self.custom_fields_help(
                "unable to read NetBox's custom fields ({})".format(err),
            )) from err

        for name, spec in CUSTOM_FIELDS.items():
            custom_field = existing.get(name)
            try:
                if custom_field is None:
                    self.api_post("extras", "custom-fields", data=dict(spec, name=name))
                    self.logger.info("Created NetBox custom field '{}'.".format(name))
                    continue

                cf_type = custom_field["type"]
                cf_type = cf_type.get("value") if isinstance(cf_type, dict) else cf_type
                if cf_type != spec["type"]:
                    raise CustomFieldError(
                        "NetBox custom field '{}' has type '{}', but ipam-migrator needs "
                        "type '{}': rename or delete it".format(name, cf_type, spec["type"]),
                    )

                missing = [object_type for object_type in spec["object_types"]
                           if object_type not in custom_field["object_types"]]
                if missing:
                    self.api_write(
                        "PATCH", "extras", "custom-fields", custom_field["id"],
                        data={"object_types": custom_field["object_types"] + missing},
                    )
                    self.logger.info("Added {} to NetBox custom field '{}'.".format(
                        ", ".join(missing), name,
                    ))
            except APIWriteError as err:
                if err.api_code not in (400, 403):
                    raise
                raise CustomFieldError(self.custom_fields_help(
                    "unable to create or change NetBox custom field '{}' ({})".format(name, err),
                )) from err


    @staticmethod
    def custom_fields_help(problem):
        '''
        An error message for custom fields that can't be set up.
        '''

        fields = "; ".join(
            "{} ({}, for {})".format(name, spec["type"], ", ".join(spec["object_types"]))
            for name, spec in CUSTOM_FIELDS.items()
        )
        return "{}: ipam-migrator needs the NetBox custom fields {}. Let the API token's " \
            "user view, add and change custom fields, or have a NetBox administrator create " \
            "them (see \"NetBox Configuration\" in the README)".format(problem, fields)


    def stale_objects(self, kind):
        '''
        The NetBox objects of the given kind (API endpoint, e.g.
        "prefixes") with an input ID that is no longer in the input.
        '''

        objs = self.api_search("ipam", kind, **{"cf_{}__empty".format(ID_FIELD): "false"})
        return [obj for obj in objs
                if (obj.get("custom_fields") or {}).get(ID_FIELD) is not None
                and obj["custom_fields"][ID_FIELD] not in self.input_ids[kind]]


    @staticmethod
    def netbox_obj_text(kind, obj):
        '''
        A description of a NetBox object (as NetBox returns it), for
        messages.
        '''

        display = obj.get("display") or obj.get("prefix") or obj.get("address") or \
            obj.get("name") or obj.get("rd")
        return "NetBox {} '{}' (NetBox ID {}, input ID {})".format(
            OBJECT_TYPE_NAMES[kind], display, obj["id"],
            (obj.get("custom_fields") or {}).get(ID_FIELD),
        )


    def stale_objects_handle(self, prune):
        '''
        Log the NetBox objects that are no longer in the input, or with
        prune, delete them. Returns how many couldn't be deleted.
        '''

        stale = 0
        deleted = 0
        failed = 0

        for kind in PRUNE_ORDER:
            for obj in self.stale_objects(kind):
                stale += 1
                text = self.netbox_obj_text(kind, obj)
                if not prune:
                    self.logger.warning("{} is no longer in the input".format(text))
                    continue
                try:
                    self.api_delete("ipam", kind, obj["id"])
                    self.logger.info("deleted {}, which is no longer in the input".format(text))
                    deleted += 1
                except APIWriteError as err:
                    self.logger.error("unable to delete {}: {}".format(text, err.api_message))
                    failed += 1

        if stale and not prune:
            self.logger.warning(
                "{} NetBox object(s) are no longer in the input, see the warnings above: "
                "--prune deletes them".format(stale),
            )
        elif deleted:
            self.logger.info("Deleted {} NetBox object(s) no longer in the input.".format(deleted))
        return failed


    def obj_write_or_reject(self, obj, *args):
        '''
        Write the given input object with obj_write(*args), and return
        (new object, written) as obj_write does. If NetBox rejects it
        (HTTP 400), log the error, count it, and return (None, False).
        Other errors are raised.
        '''

        try:
            return self.obj_write(obj, *args)
        except APIWriteError as err:
            if err.api_code != 400:
                raise
            self.logger.error("NetBox rejected {}: {}".format(obj, err.api_message))
            self.rejected += 1
            return (None, False)


    # pylint: disable=too-many-arguments,too-many-positional-arguments
    def obj_write(self,
                  input_obj,
                  obj_type,
                  obj_search_params,
                  obj_data,
                  obj_get_func,
                  obj_match_func):
        '''
        Write an input Object to the API backend.

        The NetBox object written from the input object before is the
        one with its input ID in the ID_FIELD custom field. If there is
        none (e.g. it was written by an earlier version, or added in
        NetBox), an equivalent object is searched for:
        obj_search_params narrows the search, and obj_match_func(obj)
        decides whether a returned object is equivalent. Both have to
        take every field that makes an object unique into account (e.g.
        the VRF of a prefix), or distinct objects will overwrite each
        other. An equivalent object that belongs to another input object
        that is still in the input isn't used.

        An existing object that already has obj_data isn't written
        again: NetBox runs event rules (e.g. webhooks) on every save,
        even one that changes nothing.

        Returns (new object, written), where written is False if the
        existing object was left as it was.
        '''

        input_id = input_obj.id_get()
        obj_data = self.data_normalise(obj_data)
        obj_data["custom_fields"] = dict(obj_data.get("custom_fields") or {},
                                         **{ID_FIELD: input_id})

        current_obj = self.obj_find(obj_type, input_id, obj_search_params, obj_match_func)

        if current_obj and self.obj_unchanged(current_obj, obj_data):
            new_obj = obj_get_func(current_obj)
            self.logger.debug("unchanged {}".format(new_obj))
            return (new_obj, False)

        if current_obj:
            new_obj_data = self.api_put(
                "ipam", obj_type, current_obj["id"],
                data=obj_data,
            )
        else:
            new_obj_data = self.api_post("ipam", obj_type, data=obj_data)
        new_obj = obj_get_func(new_obj_data)

        if current_obj:
            self.logger.debug("updated {}".format(new_obj))
        else:
            self.logger.debug("wrote {}".format(new_obj))

        return (new_obj, True)


    def obj_find(self, obj_type, input_id, obj_search_params, obj_match_func):
        '''
        The existing NetBox object to write an input object to (see
        obj_write), or None to add a new one.
        '''

        by_id = self.api_search("ipam", obj_type, **{"cf_{}".format(ID_FIELD): input_id})
        if by_id:
            if len(by_id) > 1:
                self.logger.warning(
                    "found {} existing {} with input ID {}, updating the first one "
                    "(ID {})".format(len(by_id), obj_type, input_id, by_id[0]["id"]),
                )
            return by_id[0]

        # Check if an equivalent object already exists on NetBox.
        current_objs = self.api_search("ipam", obj_type, **obj_search_params)
        self.logger.debug("search for '{}' returned: '{}'".format(obj_search_params, current_objs))

        matching_objs = []
        for obj in current_objs:
            if not obj_match_func(obj):
                continue
            other_id = (obj.get("custom_fields") or {}).get(ID_FIELD)
            if other_id is not None and other_id in self.input_ids.get(obj_type, ()):
                # It belongs to another input object, which will update it.
                self.logger.debug("not using {}: it belongs to input ID {}".format(
                    obj["id"], other_id,
                ))
                continue
            matching_objs.append(obj)

        if len(matching_objs) > 1:
            self.logger.warning(
                "found {} existing {} matching {}, updating the first one (ID {})".format(
                    len(matching_objs),
                    obj_type,
                    obj_search_params,
                    matching_objs[0]["id"],
                ),
            )

        return matching_objs[0] if matching_objs else None


    @staticmethod
    def data_normalise(obj_data):
        '''
        Change data to be written to NetBox the way NetBox changes it
        when it saves it, so that it can be compared with what NetBox
        returns: its API strips whitespace from both ends of text, and it
        lowercases IP address DNS names.
        '''

        data = {}
        for key, value in obj_data.items():
            if isinstance(value, str):
                value = value.strip()
                if key == "dns_name":
                    value = value.lower()
            data[key] = value
        return data


    @staticmethod
    def obj_unchanged(current_obj, obj_data):
        '''
        Whether the existing NetBox object current_obj (as NetBox
        returns it) already has all the data in obj_data (as it would
        be written).
        '''

        return all(
            key in current_obj and NetBox.field_unchanged(key, current_obj[key], value)
            for key, value in obj_data.items()
        )


    # pylint: disable=too-many-return-statements
    @staticmethod
    def field_unchanged(key, current, value):
        '''
        Whether the value NetBox returns for a field (current) is the
        value that would be written to it (value).

        NetBox returns related objects (e.g. a VRF) as an object with an
        ID, and choices (e.g. status) as an object with a value, where
        their ID or value is written. Custom fields that aren't written
        are left as they are, so only the ones written are compared.
        '''

        if key == "custom_fields":
            current = current or {}
            return all(current.get(name) == cf_value for name, cf_value in (value or {}).items())

        if isinstance(current, dict):
            if "value" in current:
                current = current["value"]
            elif "id" in current:
                current = current["id"]

        if current is None or value is None:
            return current is value

        try:
            if key == "address":
                return ipaddress.ip_interface(current) == ipaddress.ip_interface(value)
            if key == "prefix":
                return ipaddress.ip_network(current) == ipaddress.ip_network(value)
        except ValueError:
            return False

        return current == value


    @staticmethod
    def search_id(obj_id):
        '''
        Format an object ID as a search parameter value. NetBox matches
        objects with no related object (e.g. the global VRF) using "null".
        '''

        return obj_id if obj_id is not None else "null"


    @staticmethod
    def slug_get(name, fallback):
        '''
        Make a NetBox slug from the given name, using fallback if the
        name has no usable characters.
        '''

        slug = re.sub(r"[^a-z0-9_-]+", "-", str(name).lower()).strip("-")[:100]
        return slug if slug else fallback


    def vrfs_write(self, vrfs):
        '''
        Write a dictionary of VRF objects to the API backend.
        '''

        # pylint: disable=too-many-locals

        self.logger.info("Writing VRFs...")

        count = 0
        unchanged = 0
        rejected = 0

        vrfs_new = dict()
        vrfs_old_to_new = dict()

        no_rd_names = set()

        for vrf in vrfs.values():
            name = vrf.name if vrf.name else "vrf-{}".format(vrf.id_get())

            if vrf.rd is not None:
                # The RD identifies the VRF.
                search_params = {"rd": vrf.rd}
                match_func = self.vrf_rd_matcher(vrf.rd)
            else:
                # Without an RD, the name identifies the VRF, among NetBox
                # VRFs that have no RD either. Names have to be unique for
                # that, so later VRFs with a name already used get the
                # input VRF ID added to their name.
                if name in no_rd_names:
                    unique_name = "{} ({})".format(name, vrf.id_get())
                    self.logger.warning(
                        "more than one VRF without an RD named '{}': "
                        "writing {} as '{}'".format(name, vrf, unique_name),
                    )
                    name = unique_name
                no_rd_names.add(name)
                search_params = {"name": name}
                match_func = self.vrf_no_rd_matcher(name)

            description, description_comment = self.description_fit(vrf)

            new_vrf, written = self.obj_write_or_reject(
                vrf,
                "vrfs",
                search_params,
                {
                    "name": name,
                    # netbox will not accept a null description
                    "description": description,
                    "rd": vrf.rd,
                    **self.comments_data(description_comment),
                },
                self.vrf_get,
                match_func,
            )
            if new_vrf is None:
                rejected += 1
                continue

            vrfs_new[new_vrf.id_get()] = new_vrf
            vrfs_old_to_new[vrf.id_get()] = new_vrf.id_get()

            if written:
                count += 1
            else:
                unchanged += 1

        self.written_log("VRFs", count, unchanged, 0, rejected)

        return (vrfs_new, vrfs_old_to_new)


    @staticmethod
    def new_id_get(old_id, old_to_new):
        '''
        Map the input ID of a referenced object to its NetBox ID.

        Returns (new_id, found). new_id is None if there is no reference
        (old_id is None or 0) or if the referenced object wasn't
        written (found is False).
        '''

        if not old_id:
            return (None, True)
        if old_id in old_to_new:
            return (old_to_new[old_id], True)
        return (None, False)


    @staticmethod
    def vlan_unsupported(vlan):
        '''
        Why NetBox can't hold the given VLAN (a message starting with the
        VLAN), or None if it can.
        '''

        if VLAN_VID_MIN <= vlan.vid <= VLAN_VID_MAX:
            return None
        return "{} (input ID {}): NetBox only accepts VLAN numbers {} to {}, so its " \
            "prefixes are written without a VLAN".format(
                vlan, vlan.id_get(), VLAN_VID_MIN, VLAN_VID_MAX,
            )


    @classmethod
    def database_check(cls, database):
        '''
        Find input objects that NetBox can't hold, which writing the
        database would skip (with a warning), e.g. VLAN numbers NetBox
        doesn't accept. Returns a message for each.
        '''

        messages = []
        for vlan in database.vlans.values():
            unsupported = cls.vlan_unsupported(vlan)
            if unsupported:
                messages.append(unsupported)
        return messages


    # pylint: disable=too-many-arguments,too-many-positional-arguments
    def written_log(self, obj_type, count, unchanged, skipped, rejected=0):
        '''
        Log how many objects of a type were written, already up to date
        in NetBox (unchanged), skipped, and rejected by NetBox.
        '''

        self.logger.info("Wrote {} {}, {} unchanged.".format(count, obj_type, unchanged))
        if rejected:
            self.logger.error(
                "NetBox rejected {} {}, see the errors above.".format(rejected, obj_type),
            )
        if skipped:
            self.logger.warning(
                "Skipped {} {}, see the warnings above.".format(skipped, obj_type),
            )


    def ip_address_netbox_address(self, ip_address):
        '''
        The address to write to NetBox for an IPAddress: the address
        with its prefix length (the subnet mask), as NetBox expects.

        A network or (IPv4) broadcast address is written as a host
        address (/32 or /128) instead, as it can't be used as an
        address in its own subnet. So is an address whose prefix
        length isn't known.
        '''

        if ip_address.prefix_length is None:
            return str(ip_address.address)

        interface = ipaddress.ip_interface(ip_address.with_prefix_length())
        network = interface.network
        # /31, /32, /127 and /128 networks have no network or broadcast address.
        if network.max_prefixlen - network.prefixlen > 1:
            special = [network.network_address]
            if interface.version == 4:
                special.append(network.broadcast_address)
            if interface.ip in special:
                self.logger.warning(
                    "{} is the network or broadcast address of {}, "
                    "writing it as a host address".format(ip_address, network),
                )
                return str(ip_address.address)

        return str(interface)


    def ip_address_dns_name_comments(self, ip_address):
        '''
        The DNS name and comments to write to NetBox for an IPAddress:
        its hostname, and its note.

        phpIPAM's hostname is free text, and NetBox only accepts a valid
        DNS name. A hostname NetBox wouldn't accept is added to the
        comments ("Hostname: ..."), with a warning, and the DNS name is
        left empty, so that the address is still written.
        '''

        hostname = ip_address.hostname.strip() if ip_address.hostname else ''
        comments = ip_address.note if ip_address.note else ''

        if not hostname or \
           (len(hostname) <= DNS_NAME_MAX_LENGTH and DNS_NAME_RE.match(hostname)):
            return (hostname, comments)

        self.logger.warning(
            "{} has hostname '{}', which isn't a valid DNS name: "
            "writing it to the comments instead".format(ip_address, hostname),
        )
        hostname_comment = "Hostname: {}".format(hostname)
        return ('', self.comments_join(comments, hostname_comment))


    def text_fit(self, obj, field, text, max_length, to_comments=True):
        '''
        Shorten text for a NetBox field that holds at most max_length
        characters, ending it with SHORTENED_MARKER, and log a warning.

        Returns (text, comment): the text to write to the field, and,
        if it was shortened and to_comments is True, a comment with the
        full text (e.g. "Description: ...") to add to the object's
        comments, or None.
        '''

        # NetBox strips whitespace from both ends of text before checking
        # its length.
        text = text.strip() if text else text
        if not text or len(text) <= max_length:
            return (text, None)

        short = text[:max_length - len(SHORTENED_MARKER)].rstrip() + SHORTENED_MARKER
        if to_comments:
            self.logger.warning(
                "{} has a {} longer than NetBox allows ({} characters): writing it "
                "shortened, and in full to the comments".format(obj, field, max_length),
            )
            return (short, "{}: {}".format(field.capitalize(), text))

        self.logger.warning(
            "{obj} has a {field} longer than NetBox allows ({max_length} characters): "
            "writing it shortened, the full {field} is: {text}".format(
                obj=obj, field=field, max_length=max_length, text=text,
            ),
        )
        return (short, None)


    def description_fit(self, obj, to_comments=True):
        '''
        The description to write to NetBox for an input object, and the
        comment with its full text if it had to be shortened (see
        text_fit).
        '''

        return self.text_fit(
            obj, "description", obj.description if obj.description else '',
            DESCRIPTION_MAX_LENGTH, to_comments,
        )


    @staticmethod
    def comments_join(*comments):
        '''
        Join the given comments (leaving out empty ones, and stripping
        whitespace from their ends) into one comments field, separated by
        blank lines.
        '''

        return "\n\n".join(comment.strip() for comment in comments
                             if comment and comment.strip())


    @staticmethod
    def comments_data(*comments):
        '''
        The comments for an object whose comments ipam-migrator doesn't
        otherwise write: {"comments": ...} if there are any (e.g. the
        full text of a shortened description), or nothing, so that
        comments added in NetBox are kept.
        '''

        text = NetBox.comments_join(*comments)
        return {"comments": text} if text else {}


    @staticmethod
    def vrf_rd_matcher(rd):
        '''
        Match function for NetBox VRFs with the given RD.
        '''

        return lambda obj: obj["rd"] == rd


    @staticmethod
    def vrf_no_rd_matcher(name):
        '''
        Match function for NetBox VRFs without an RD, with the given name.
        '''

        return lambda obj: not obj["rd"] and obj["name"] == name


    def vlan_groups_write(self, vlan_groups):
        '''
        Write a dictionary of VLANGroup objects to the API backend.
        '''

        self.logger.info("Writing VLAN groups...")

        count = 0
        unchanged = 0
        rejected = 0

        vlan_groups_new = dict()
        vlan_groups_old_to_new = dict()

        slugs = set()

        for vlan_group in vlan_groups.values():
            fallback = "vlan-group-{}".format(vlan_group.id_get())
            slug = vlan_group.slug or self.slug_get(vlan_group.name, fallback)
            # Two groups whose names make the same slug must stay separate.
            if slug in slugs:
                slug = "{}-{}".format(slug[:90], vlan_group.id_get())
            slugs.add(slug)

            # Older NetBox versions have no comments for VLAN groups.
            description, _ = self.description_fit(vlan_group, to_comments=False)

            new_vlan_group, written = self.obj_write_or_reject(
                vlan_group,
                "vlan-groups",
                {"slug": slug},
                {
                    "name": vlan_group.name,
                    "slug": slug,
                    "description": description,
                },
                self.vlan_group_get,
                lambda obj, slug=slug: obj["slug"] == slug,
            )
            if new_vlan_group is None:
                rejected += 1
                continue

            vlan_groups_new[new_vlan_group.id_get()] = new_vlan_group
            vlan_groups_old_to_new[vlan_group.id_get()] = new_vlan_group.id_get()

            if written:
                count += 1
            else:
                unchanged += 1

        self.written_log("VLAN groups", count, unchanged, 0, rejected)

        return (vlan_groups_new, vlan_groups_old_to_new)


    def vlans_write(self, vlans, vlan_groups_old_to_new=None):
        '''
        Write a dictionary of VLAN objects to the API backend,
        using previously written VLANGroups to preserve reference
        information.
        '''

        # pylint: disable=too-many-locals

        self.logger.info("Writing VLANs...")

        vlan_groups_old_to_new = vlan_groups_old_to_new if vlan_groups_old_to_new else {}

        count = 0
        unchanged = 0
        skipped = 0
        rejected = 0

        vlans_new = dict()
        vlans_old_to_new = dict()

        for vlan in vlans.values():
            unsupported = self.vlan_unsupported(vlan)
            if unsupported:
                self.logger.warning("skipping {}".format(unsupported))
                skipped += 1
                continue

            group_id, found = self.new_id_get(vlan.group_id, vlan_groups_old_to_new)
            if not found:
                # Without its group, the VLAN could overwrite an ungrouped
                # VLAN with the same VID.
                self.logger.warning(
                    "skipping {}: its VLAN group (input ID {}) was not written".format(
                        vlan, vlan.group_id,
                    ),
                )
                skipped += 1
                continue

            name, name_comment = self.text_fit(vlan, "name", vlan.name, VLAN_NAME_MAX_LENGTH)
            description, description_comment = self.description_fit(vlan)

            new_vlan, written = self.obj_write_or_reject(
                vlan,
                "vlans",
                {"vid": vlan.vid, "group_id": self.search_id(group_id)},
                {
                    "name": name,
                    "description": description,
                    "vid": vlan.vid,
                    "group": group_id,
                    "status": "active",
                    **self.comments_data(name_comment, description_comment),
                },
                self.vlan_get,
                lambda obj, vlan=vlan, group_id=group_id: (
                    obj["vid"] == vlan.vid and
                    NetBox.object_id_get(obj, "group") == group_id
                ),
            )
            if new_vlan is None:
                rejected += 1
                continue

            vlans_new[new_vlan.id_get()] = new_vlan
            vlans_old_to_new[vlan.id_get()] = new_vlan.id_get()

            if written:
                count += 1
            else:
                unchanged += 1

        self.written_log("VLANs", count, unchanged, skipped, rejected)

        return (vlans_new, vlans_old_to_new)


    # pylint: disable=unused-argument,too-many-locals
    def prefixes_write(self,
                       prefixes,
                       vlans_new, vlans_old_to_new,
                       vrfs_new, vrfs_old_to_new):
        '''
        Write a dictionary of Prefix objects to the API backend,
        using previously written VRFs and VLANs to preserve reference
        information.
        '''

        self.logger.info("Writing prefixes...")

        count = 0
        unchanged = 0
        skipped = 0
        rejected = 0

        prefixes_new = dict()
        prefixes_old_to_new = dict()

        parents = {prefix.master_id for prefix in prefixes.values() if prefix.master_id}

        for prefix in prefixes.values():
            vrf_id, found = self.new_id_get(prefix.vrf_id, vrfs_old_to_new)
            if not found:
                # Without its VRF, the prefix could overwrite a global prefix.
                self.logger.warning(
                    "skipping {}: its VRF (input ID {}) was not written".format(
                        prefix, prefix.vrf_id,
                    ),
                )
                skipped += 1
                continue

            vlan_id, found = self.new_id_get(prefix.vlan_id, vlans_old_to_new)
            if not found:
                self.logger.warning(
                    "writing {} without a VLAN: its VLAN (input ID {}) was not written".format(
                        prefix, prefix.vlan_id,
                    ),
                )

            description, description_comment = self.description_fit(prefix)
            # A prefix that other prefixes are nested in is a container.
            status = "container" if prefix.id_get() in parents else "active"

            new_prefix, written = self.obj_write_or_reject(
                prefix,
                "prefixes",
                {"prefix": str(prefix.prefix), "vrf_id": self.search_id(vrf_id)},
                {
                    "description": description,
                    "prefix": str(prefix.prefix),
                    "is_pool": bool(prefix.is_pool),
                    "mark_utilized": prefix.is_full,
                    "vlan": vlan_id,
                    "vrf": vrf_id,
                    "status": status,
                    "custom_fields": {"phpipam_section": prefix.section_name},
                    **self.comments_data(description_comment),
                },
                self.prefix_get,
                lambda obj, prefix=prefix, vrf_id=vrf_id: (
                    ipaddress.ip_network(obj["prefix"]) == prefix.prefix and
                    NetBox.object_id_get(obj, "vrf") == vrf_id
                ),
            )
            if new_prefix is None:
                rejected += 1
                continue

            prefixes_new[new_prefix.id_get()] = new_prefix
            prefixes_old_to_new[prefix.id_get()] = new_prefix.id_get()

            if written:
                count += 1
            else:
                unchanged += 1

        self.written_log("prefixes", count, unchanged, skipped, rejected)

        return (prefixes_new, prefixes_old_to_new)


    # pylint: disable=too-many-locals
    def ip_addresses_write(self,
                           ip_addresses,
                           vrfs_new, vrfs_old_to_new):
        '''
        Write a dictionary of IPAddress objects to the API backend,
        using previously written VRFs to preserve reference
        information.
        '''

        self.logger.info("Writing IP addresses...")

        count = 0
        unchanged = 0
        skipped = 0
        rejected = 0

        ip_addresses_new = dict()
        ip_addresses_old_to_new = dict()

        for ip_address in ip_addresses.values():
            vrf_id, found = self.new_id_get(ip_address.vrf_id, vrfs_old_to_new)
            if not found:
                # Without its VRF, the address could overwrite a global address.
                self.logger.warning(
                    "skipping {}: its VRF (input ID {}) was not written".format(
                        ip_address, ip_address.vrf_id,
                    ),
                )
                skipped += 1
                continue

            dns_name, comments = self.ip_address_dns_name_comments(ip_address)
            description, description_comment = self.description_fit(ip_address)
            comments = self.comments_join(comments, description_comment)

            new_ip_address, written = self.obj_write_or_reject(
                ip_address,
                "ip-addresses",
                {"address": str(ip_address.address), "vrf_id": self.search_id(vrf_id)},
                {
                    "description": description,
                    "address": self.ip_address_netbox_address(ip_address),
                    "custom_fields": dict(
                        ip_address.custom_fields,
                        phpipam_tag=ip_address.tag,
                        phpipam_mac=ip_address.mac,
                        phpipam_owner=ip_address.owner,
                        phpipam_gateway=ip_address.is_gateway,
                    ),
                    "dns_name": dns_name,
                    "comments": comments,
                    "vrf": vrf_id,
                    "status": TAG_STATUSES.get((ip_address.tag or "used").lower(), "active"),
                },
                self.ip_address_get,
                lambda obj, ip_address=ip_address, vrf_id=vrf_id: (
                    ipaddress.ip_address(obj["address"].split("/")[0]) == ip_address.address and
                    NetBox.object_id_get(obj, "vrf") == vrf_id
                ),
            )
            if new_ip_address is None:
                rejected += 1
                continue

            ip_addresses_new[new_ip_address.id_get()] = new_ip_address
            ip_addresses_old_to_new[ip_address.id_get()] = new_ip_address.id_get()

            if written:
                count += 1
            else:
                unchanged += 1

        self.written_log("IP addresses", count, unchanged, skipped, rejected)

        return (ip_addresses_new, ip_addresses_old_to_new)


    #
    ##
    #


    @staticmethod
    def object_id_get(data, key):
        '''
        Get an object ID from the given key in the data dictionary.
        '''

        if isinstance(data[key], int):
            return data[key]
        return data[key]["id"] if key in data and data[key] is not None else None


    @staticmethod
    def ip_address_get(data):
        '''
        Get an IPAddress object from the given data dictionary.
        '''

        return IPAddress(
            data["id"], # ip_address_id
            data["address"], # address, with prefix length
            description=data["description"],
            custom_fields=data["custom_fields"] if "custom_fields" in data else None,
            vrf_id=NetBox.object_id_get(data, "vrf"),
        )


    @staticmethod
    def prefix_get(data):
        '''
        Get a Prefix object from the given data dictionary.
        '''

        return Prefix(
            data["id"], # prefix_id
            data["prefix"], # prefix
            is_pool=data["is_pool"],
            description=data["description"],
            vlan_id=NetBox.object_id_get(data, "vlan"),
            vrf_id=NetBox.object_id_get(data, "vrf"),
        )


    @staticmethod
    def vlan_get(data):
        '''
        Get a VLAN object from the given data dictionary.
        '''

        return VLAN(
            data["id"], # vlan_id
            data["vid"], # vid
            name=data["name"],
            description=data["description"],
            group_id=NetBox.object_id_get(data, "group"),
        )


    @staticmethod
    def vlan_group_get(data):
        '''
        Get a VLANGroup object from the given data dictionary.
        '''

        return VLANGroup(
            data["id"], # vlan_group_id
            data["name"], # name
            description=data["description"],
            slug=data["slug"],
        )


    @staticmethod
    def vrf_get(data):
        '''
        Get a VRF object from the given data dictionary.
        '''

        return VRF(
            data["id"], # vrf_id
            data["rd"], # route_distinguisher
            enforce_unique=data["enforce_unique"],
            name=data["name"],
            description=data["description"],
        )
