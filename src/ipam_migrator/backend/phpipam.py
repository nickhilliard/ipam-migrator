#
# Migrator tool for phpIPAM-NetBox
# migrator/backend/phpipam.py - phpIPAM database backend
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



import requests

from ipam_migrator.backend.base import BaseBackend
from ipam_migrator.backend.base import response_error_text
from ipam_migrator.backend.base import response_json

from ipam_migrator.db.database import Database
from ipam_migrator.db.ip_address import IPAddress
from ipam_migrator.db.object import Object
from ipam_migrator.db.prefix import Prefix
from ipam_migrator.db.vlan import VLAN
from ipam_migrator.db.vlan_group import VLANGroup
from ipam_migrator.db.vrf import VRF

from ipam_migrator.exception import APIAuthError
from ipam_migrator.exception import APIReadError
from ipam_migrator.exception import AuthMethodUnsupportedError
from ipam_migrator.exception import UnsupportedVersionError


def phpipam_bool(value):
    '''
    Convert a phpIPAM boolean to a bool. phpIPAM sends booleans as the
    strings "0" and "1", and bool("0") would be True.
    '''

    if isinstance(value, (bool, int)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("1", "true"):
        return True
    if text in ("0", "false"):
        return False
    raise ValueError("'{}' is not a phpIPAM boolean".format(value))


class Section(Object):
    '''
    Section database object type. Only used internally in the PhpIPAM
    backend for reading data from a phpIPAM API endpoint.
    '''


    # pylint: disable=too-many-arguments
    def __init__(self,
                 section_id,
                 name, description,
                 master_section=None,
                 permissions=None,
                 strict_mode=None,
                 subnet_ordering=None,
                 order=None,
                 dns=None):
        '''
        '''

        super().__init__(section_id, name, description)

        self.master_section = int(master_section) if master_section is not None else None
        self.permissions = str(permissions) if permissions is not None else None
        self.strict_mode = phpipam_bool(strict_mode) if strict_mode is not None else None
        self.subnet_ordering = str(subnet_ordering) if subnet_ordering is not None else None
        self.order = int(order) if order is not None else None
        self.dns = str(dns) if dns is not None else None


    def __str__(self):
        '''
        String representation of the Section object.
        '''

        return "section {}".format(self.name)


    def as_dict(self):
        '''
        Dictionary representation of the Section object.
        '''

        return {
            "id": self.id_get(),
            "name": self.name,
            "description": self.description,

            "master_section": self.master_section,
            "permissions": self.permissions,
            "strict_mode": self.strict_mode,
            "subnet_ordering": self.subnet_ordering,
            "order": self.order,
            "dns": self.dns,
        }


class PhpIPAM(BaseBackend):
    '''
    phpIPAM API backend.
    '''


    # pylint: disable=too-many-public-methods,too-many-instance-attributes
    # input only, as writing to phpIPAM isn't implemented
    # pylint: disable=abstract-method


    # phpIPAM's built-in address tags, by ID, if its list of tags can't be
    # read.
    DEFAULT_TAGS = {1: "Offline", 2: "Used", 3: "Reserved", 4: "DHCP"}

    # ID of the phpIPAM default L2 domain, which always exists.
    DEFAULT_L2_DOMAIN_ID = 1

    # Response codes for a request whose token phpIPAM rejected, e.g.
    # because it expired.
    TOKEN_REJECTED_CODES = (401, 403)

    # phpIPAM answers a request for an empty list with an error (HTTP
    # 404), not an empty list. These are its messages, by controller.
    EMPTY_LIST_MESSAGES = {
        "vlans": "No vlans configured",
        "vrfs": "No vrfs configured",
        "l2domains": "No domains configured",
    }


    # pylint: disable=too-many-arguments,too-many-positional-arguments
    def __init__(self,
                 logger, name,
                 api_endpoint, api_auth_method,
                 api_auth_data, api_ssl_verify,
                 api_ssl_cert=None, api_timeout=None):
        '''
        phpIPAM API backend constructor.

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
        if self.api_auth_method == "login":
            self.api_user = api_auth_data[0]
            self.api_pass = api_auth_data[1]
        else:
            raise AuthMethodUnsupportedError(
                "phpipam",
                self.api_auth_method,
                ("login",),
            )

        self.api_ssl_verify = api_ssl_verify
        self.api_ssl_cert = api_ssl_cert
        if not self.api_ssl_verify:
            # Try to suppress urllib3's InsecureRequestWarning.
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

        # Runtime fields.
        self.token = None


    #
    ##
    #


    def api_authenticate(self, renew=False):
        '''
        Authenticate with the API backend, unless there already is a
        token, or renew is True.

        The token's expiry time from phpIPAM isn't used: it is in the
        phpIPAM server's local time, without a time zone. Instead, the
        token is used until phpIPAM rejects it (see api_request).
        '''

        if self.token and not renew:
            return

        self.token = None
        response = self.session.post(
            "{}/user/".format(self.api_endpoint),
            auth=requests.auth.HTTPBasicAuth(self.api_user, self.api_pass),
            verify=self.api_ssl_verify,
            cert=self.api_ssl_cert,
            timeout=self.timeout,
        )

        if not response.text:
            raise APIAuthError(response.status_code, "(empty response)")
        if response.text == "Authentication failed":
            raise APIAuthError(
                response.status_code,
                "authentication failed (check the phpIPAM user name and password)",
            )

        obj = response_json(response)

        if not isinstance(obj, dict) or "success" not in obj:
            raise APIAuthError(
                response.status_code,
                "failed to receive authentication token from phpIPAM ({})".format(
                    response_error_text(response, obj),
                ),
            )
        if not obj["success"]:
            raise APIAuthError(
                obj.get("code", response.status_code),
                "failed to receive authentication token from phpIPAM ({}) "
                "(check the phpIPAM user name and password)".format(obj.get("message")),
            )

        token = obj["data"].get("token") if isinstance(obj.get("data"), dict) else None
        if not token:
            raise APIAuthError(
                response.status_code,
                "failed to receive authentication token from phpIPAM (no token in the "
                "response: {})".format(response_error_text(response, obj)),
            )
        self.token = token


    def api_request(self, method, *args, data=None):
        '''
        Send a request with the given HTTP method and the token to the
        API backend, and return the response.

        If phpIPAM rejects the token, e.g. because it expired, log in
        again and send the request once more.
        '''

        command = "/".join((str(a) for a in args))

        for attempt in range(2):
            self.api_authenticate(renew=attempt > 0)

            response = self.session.request(
                method,
                "{}/{}/".format(self.api_endpoint, command),
                headers={"phpipam-token": self.token},
                data=data,
                verify=self.api_ssl_verify,
                cert=self.api_ssl_cert,
                timeout=self.timeout,
            )

            if attempt == 0 and self.token_rejected(response):
                self.logger.debug(
                    "phpIPAM rejected the token for '{}' (HTTP {}), logging in again".format(
                        command, response.status_code,
                    ),
                )
                continue

            return response

        return response


    def token_rejected(self, response):
        '''
        Whether phpIPAM rejected the token of the request: the HTTP
        status, or the code in the response, is 401 or 403.
        '''

        if response.status_code in self.TOKEN_REJECTED_CODES:
            return True
        obj = response_json(response)
        return isinstance(obj, dict) and not obj.get("success", True) and \
            obj.get("code") in self.TOKEN_REJECTED_CODES


    def api_read_list(self, controller):
        '''
        Read the list of all objects of a controller (e.g. "vrfs"), which
        is empty if phpIPAM says there are none.
        '''

        try:
            return self.api_read(controller)
        except APIReadError as err:
            if err.api_message == self.EMPTY_LIST_MESSAGES.get(controller):
                return []
            raise


    def api_read(self, *args, data=None):
        '''
        Read an object from the API backend.
        '''

        response = self.api_request("GET", *args, data=data)

        if not response.text:
            raise APIReadError(response.status_code, "(empty response)")

        obj = response_json(response)

        if not isinstance(obj, dict) or "success" not in obj:
            raise APIReadError(response.status_code, response_error_text(response, obj))
        if not obj["success"]:
            raise APIReadError(obj["code"], obj["message"])

        return obj["data"]


    #
    ##
    #


    def database_read(self,
                      read_ip_addresses=True,
                      read_prefixes=True,
                      read_vlans=True,
                      read_vrfs=True):
        '''
        Read a Database object from the API backend.
        '''

        # L2 domains are read with VLANs, as a VID is only unique within
        # its L2 domain. VLANs and VRFs are read first: listing all VLANs
        # fails on phpIPAM before 1.3, which isn't supported, so this
        # fails before reading every subnet and address.
        vlan_groups = self.vlan_groups_read() if read_vlans else None
        vlans = self.vlans_read(vlan_groups) if read_vlans else None
        vrfs = self.vrfs_read() if read_vrfs else None

        # Read sections, needed for getting prefixes and IP addresses.
        sections = self.sections_read() if read_prefixes or read_ip_addresses else None

        # Reading prefixes are required for reading IP addresses,
        # even if the VLANs themselves are not requested in the database.
        if read_prefixes or read_ip_addresses:
            prefixes = self.prefixes_read_from_sections(sections)
        else:
            prefixes = None

        if read_ip_addresses:
            ip_addresses = self.ip_addresses_read_from_prefixes(prefixes)
        else:
            ip_addresses = None

        return Database(
            self.name,
            ip_addresses=ip_addresses,
            prefixes=prefixes, # phpIPAM: Subnets
            vlans=vlans,
            vrfs=vrfs,
            vlan_groups=vlan_groups, # phpIPAM: L2 domains
        )


    def sections_read(self):
        '''
        Read a dictionary of Section objects from the API backend.
        '''

        sections = {}

        self.logger.info("Searching for sections...")

        for data in self.api_read("sections"):
            i = data["id"]

            sections[i] = self.section_get(data)
            self.logger.debug("found {}".format(sections[i]))

        self.logger.info("Found {} sections.".format(len(sections)))

        return sections


    def prefixes_read_from_sections(self, sections):
        '''
        Read a dictionary of Prefix objects from the API backend,
        using previously read Sections.
        '''

        prefixes = {}

        self.logger.info("Searching for prefixes in found sections...")

        for section_id in sections.keys():
            try:
                for data in self.api_read("sections", section_id, "subnets"):
                    i = data["id"]

                    if self.is_folder(data):
                        # Folders group subnets in phpIPAM, and have no
                        # prefix of their own: their subnets are read
                        # like any other.
                        self.logger.debug(
                            "skipping folder ID {} '{}'".format(i, data["description"]),
                        )
                        continue

                    if not data["subnet"] or not data["mask"]:
                        self.logger.warning(
                            "found prefix ID {} with description '{}' "
                            "but has invalid subnet data, skipping".format(
                                i,
                                data["description"],
                            ),
                        )
                        continue

                    prefixes[i] = self.prefix_get(data, section_name=sections[section_id].name)
                    self.logger.debug("found {}".format(prefixes[i]))

            except APIReadError as err:
                if err.api_message == "No subnets found":
                    continue
                else:
                    raise

        self.logger.info("Found {} prefixes.".format(len(prefixes)))

        return prefixes


    def ip_addresses_read_from_prefixes(self, prefixes):
        '''
        Read a dictionary of IPAddress objects from the API backend,
        using previously read Prefixes.
        '''

        ip_addresses = {}
        tags = self.tags_read()

        self.logger.info("Searching for IP addresses used in found prefixes...")

        for prefix_id, prefix in prefixes.items():
            try:
                for data in self.api_read("subnets", prefix_id, "addresses"):
                    i = data["id"]
                    # An address takes the prefix length and VRF of its subnet.
                    ip_addresses[i] = self.ip_address_get(
                        data,
                        prefix_length=prefix.prefix.prefixlen,
                        vrf_id=prefix.vrf_id if prefix.vrf_id else None,
                        prefix_id=prefix_id,
                        tags=tags,
                    )
                    self.logger.debug("found {}".format(ip_addresses[i]))

            except APIReadError as err:
                if err.api_message == "No addresses found":
                    continue
                else:
                    raise

        self.logger.info("Found {} IP addresses.".format(len(ip_addresses)))

        return ip_addresses


    def tags_read(self):
        '''
        Read phpIPAM's address tags (e.g. "Used", "Reserved"): a dictionary
        of tag names by ID. If they can't be read, phpIPAM's built-in tags
        are used.
        '''

        try:
            tags = {int(data["id"]): data["type"] for data in self.api_read("addresses", "tags")}
        except (APIReadError, KeyError, TypeError, ValueError) as err:
            self.logger.warning(
                "unable to read phpIPAM's address tags ({}), using the built-in ones".format(err),
            )
            return dict(self.DEFAULT_TAGS)
        return tags


    def vlan_groups_read(self):
        '''
        Read a dictionary of VLANGroup objects (phpIPAM: L2 domains)
        from the API backend.

        The phpIPAM default L2 domain is not included: VLANs in it are
        not put in a VLAN group.
        '''

        vlan_groups = {}

        self.logger.info("Searching for L2 domains...")

        try:
            domains = self.api_read_list("l2domains")
        except APIReadError as err:
            self.logger.warning(
                "unable to read L2 domains ({}), "
                "all VLANs will be treated as being in the default L2 domain".format(err),
            )
            return vlan_groups

        for data in domains:
            if int(data["id"]) == self.DEFAULT_L2_DOMAIN_ID:
                continue

            vlan_group = self.vlan_group_get(data)
            vlan_groups[vlan_group.id_get()] = vlan_group
            self.logger.debug("found {}".format(vlan_group))

        self.logger.info("Found {} non-default L2 domains.".format(len(vlan_groups)))

        return vlan_groups


    def vlans_read(self, vlan_groups=None):
        '''
        Read a dictionary of VLAN objects from the API backend,
        using previously read VLANGroups (phpIPAM: L2 domains).
        '''

        vlan_groups = vlan_groups if vlan_groups is not None else {}
        vlans = {}

        self.logger.info("Searching for VLANs...")


        try:
            vlans_data = self.api_read_list("vlans")
        except APIReadError as err:
            # phpIPAM before 1.3 can't list all VLANs: it takes the
            # request as one for a VLAN without an ID.
            if err.api_message == "Vlan not found":
                raise UnsupportedVersionError(
                    "phpIPAM 1.3 or later is required: the API at '{}' can't list all VLANs "
                    "({})".format(self.api_endpoint, err),
                ) from err
            raise

        for data in vlans_data:
            i = data["id"]
            vlans[i] = self.vlan_get(data, vlan_groups)
            self.logger.debug("found {}".format(vlans[i]))

        self.logger.info("Found {} VLANs.".format(len(vlans)))

        return vlans


    def vrfs_read(self):
        '''
        Read a dictionary of VRF objects from the API backend,
        '''
        vrfs = {}

        self.logger.info("Searching for VRFs...")

        for data in self.api_read_list("vrfs"):
            i = data["id"]
            vrfs[i] = self.vrf_get(data)
            self.logger.debug("found {}".format(vrfs[i]))

        self.logger.info("Found {} VRFS.".format(len(vrfs)))

        return vrfs


    #
    ##
    #


    @staticmethod
    def section_get(data):
        '''
        Get a Section object from the given data dictionary.
        '''

        return Section(
            data["id"], # section_id
            name=data["name"],
            description=data["description"],
            master_section=data["masterSection"],
            permissions=data["permissions"],
            strict_mode=data["strictMode"],
            subnet_ordering=data["subnetOrdering"],
            order=data["order"],
            dns=data["DNS"],
            # Unused:
            # editDate - Date of last edit (yyyy-mm-dd hh:ii:ss)
            # showVLAN - Show / hide VLANs in subnet list (default: 0)
            # showVRF - Show / hide VRFs in subnet list(default: 0)
            # showSupernetOnly - Show only supernets in subnet list(default: 0) 1.3
        )


    @staticmethod
    def vlan_group_get(data):
        '''
        Get a VLANGroup object from the given L2 domain data dictionary.
        '''

        return VLANGroup(
            data["id"], # vlan_group_id
            name=data["name"],
            description=data["description"],
        )


    @staticmethod
    def vlan_get(data, vlan_groups=None):
        '''
        Get a VLAN object from the given data dictionary.

        domainId (L2 domain identifier, default 1 - default domain) is
        used as the VLAN group, if that L2 domain is in vlan_groups.
        '''

        domain_id = data.get("domainId")
        if domain_id is not None and vlan_groups and int(domain_id) in vlan_groups:
            group_id = int(domain_id)
        else:
            group_id = None

        return VLAN(
            data["id"], # vlan_id
            data["number"], # vid
            name=data["name"],
            description=data["description"],
            group_id=group_id,
        )


    @staticmethod
    def flag_get(data, key):
        '''
        A phpIPAM flag (e.g. isPool) from the given data dictionary: False
        if it is missing or empty.
        '''

        value = data.get(key)
        if value is None or str(value).strip() == "":
            return False
        return phpipam_bool(value)


    @staticmethod
    def is_folder(data):
        '''
        Whether the given subnet data dictionary is a phpIPAM folder.
        '''

        return PhpIPAM.flag_get(data, "isFolder")


    @staticmethod
    def prefix_get(data, section_name=None):
        '''
        Get a Prefix object from the given data dictionary, in the section
        with the given name.
        '''

        return Prefix(
            data["id"], # prefix_id
            "{}/{}".format(data["subnet"], data["mask"]), # prefix
            description=data["description"],
            vlan_id=data["vlanId"],
            vrf_id=data["vrfId"],
            section_id=data.get("sectionId"),
            section_name=section_name,
            master_id=data.get("masterSubnetId"),
            is_pool=PhpIPAM.flag_get(data, "isPool"),
            is_full=PhpIPAM.flag_get(data, "isFull"),
            # Unused:.
            # linked_subnet - Linked IPv6 subnet
            # nameserverId - Id of nameserver to attach to subnet (default: 0)
            # showName - Controls weather subnet is displayed as IP address or
            #            Name in subnets menu (default: 0)
            # permissions - Group permissions for subnet.
            # DNSrecursive - Controls if PTR records should be created for subnet
            #                (default: 0)
            # DNSrecords - Controls weather hostname DNS records are displayed (default: 0)
            # allowRequests - Controls if IP requests are allowed for subnet (default: 0)
            # scanAgent - Controls which scanagent to use for subnet (default: 1)
            # pingSubnet - Controls if subnet should be included in status checks
            #            - (default: 0)
            # discoverSubnet - Controls if new hosts should be discovered for new host
            #                  scans (default: 0)
            # state - Assignes state (tag) to subnet (default: 1 – Used)
            # threshold - Subnet threshold
            # location - Location index
            # editDate - Date and time of last update
        )


    # pylint: disable=too-many-arguments,too-many-positional-arguments
    @staticmethod
    def ip_address_get(data, prefix_length=None, vrf_id=None, prefix_id=None, tags=None):
        '''
        Get an IPAddress object from the given data dictionary.

        phpIPAM doesn't store a prefix length or VRF with an address:
        pass the prefix length and VRF ID of the address's subnet as
        prefix_length and vrf_id, and the subnet's ID as prefix_id. tags
        has phpIPAM's address tag names by ID (default: DEFAULT_TAGS).
        '''

        tags = tags if tags is not None else PhpIPAM.DEFAULT_TAGS
        tag_id = data.get("tag")
        tag = tags.get(int(tag_id), "tag {}".format(tag_id)) if tag_id not in (None, "") \
            else None


        return IPAddress(
            data["id"], # address_id
            data["ip"], # address
            description=data["description"],
            hostname=data["hostname"],
            note=data["note"],
            prefix_length=prefix_length,
            vrf_id=vrf_id,
            prefix_id=prefix_id,
            tag=tag,
            mac=(data.get("mac") or "").strip() or None,
            owner=(data.get("owner") or "").strip() or None,
            is_gateway=PhpIPAM.flag_get(data, "is_gateway"),
            # Unused:
            # subnetId - Id of subnet address belongs to
            # PTRignore - Controls if PTR should not be created
            # PTR - Id of PowerDNS PTR record
            # deviceId - Id of device address belongs to
            # port - Port
            # lastSeen - Date and time address was last seen with ping.
            # excludePing - Exclude this address from status update scans (ping)
            # editDate - Date and time of last update
        )


    @staticmethod
    def vrf_get(data):
        '''
        Get a VRF object from the given data dictionary.
        '''

        return VRF(
            data["id"], # VRF_id
            data["rd"], # Route Distinguisher
            name=data["name"], # VRF Name
            description=data["description"], # Description
        )
