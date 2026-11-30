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

from ipam_migrator.db.database import Database
from ipam_migrator.db.ip_address import IPAddress
from ipam_migrator.db.object import Object
from ipam_migrator.db.prefix import Prefix
from ipam_migrator.db.vlan import VLAN
from ipam_migrator.db.vlan_group import VLANGroup
from ipam_migrator.db.vrf import VRF

from ipam_migrator.exception import APIOptionsError
from ipam_migrator.exception import APIReadError
from ipam_migrator.exception import AuthMethodUnsupportedError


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
            raise RuntimeError("ERROR {}: (empty response)".format(response.status_code))
        elif response.text == "Authentication failed":
            raise RuntimeError("ERROR {}: authentication failed".format(response.status_code))

        obj = response.json()

        if obj["success"]:
            self.token = obj["data"]["token"]
        else:
            raise RuntimeError(
                "ERROR {}: failed to receive authentication token from phpIPAM ({})".format(
                    obj["code"],
                    obj["message"],
                ),
            )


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
        try:
            obj = response.json()
        except ValueError:
            return False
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

        obj = response.json()

        if not obj["success"]:
            raise APIReadError(obj["code"], obj["message"])

        return obj["data"]


    def api_controller_methods(self, *args):
        '''
        Read controller methods from the API backend.
        See the comments for usage details.
        '''

        response = self.api_request("OPTIONS", *args)

        if not response.text:
            raise APIOptionsError(response.status_code, "(empty response)")

        obj = response.json()

        if not obj["success"]:
            raise APIOptionsError(obj["code"], obj["message"])

        # Create a dict which keys a command tuple with its available methods.
        #
        # Example dict:
        # {
        #   # https://ipam.example.com/api/example/vlans
        #   ("vlans",): ["OPTIONS", "GET"],
        #   # https://ipam.example.com/api/example/vlans/{id}
        #   ("vlans", "{id}"): ["GET", "POST", "PATCH", "DELETE"],
        # }
        command_methods = {}
        for href_methods in obj["data"]["methods"]:
            href = href_methods["href"]
            command = tuple(href.strip("/").split("/"))[2:]
            methods = href_methods["methods"]
            command_methods[command] = (met["method"] for met in methods)

        return command_methods


    def api_write(self, *args, data=None):
        '''
        Write an object to the API backend.
        '''

        raise NotImplementedError()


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

        # L2 domains are read with VLANs, as a VID is only unique within
        # its L2 domain.
        vlan_groups = self.vlan_groups_read() if read_vlans else None
        vlans = self.vlans_read(vlan_groups) if read_vlans else None
        vrfs = self.vrfs_read() if read_vrfs else None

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

                    if not data["subnet"] or not data["mask"]:
                        self.logger.warning(
                            "found prefix ID {} with description '{}' "
                            "but has invalid subnet data, skipping".format(
                                i,
                                data["description"],
                            ),
                        )
                        continue

                    prefixes[i] = self.prefix_get(data)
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
                    )
                    self.logger.debug("found {}".format(ip_addresses[i]))

            except APIReadError as err:
                if err.api_message == "No addresses found":
                    continue
                else:
                    raise

        self.logger.info("Found {} IP addresses.".format(len(ip_addresses)))

        return ip_addresses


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


        # GET command for the VLANs controller is not supported in phpIPAM
        # versions older than 1.3. It's much faster, though, so use it if
        # it's available.
        if "GET" in self.api_controller_methods("vlans")[("vlans",)]:
            for data in self.api_read_list("vlans"):
                i = data["id"]
                vlans[i] = self.vlan_get(data, vlan_groups)
                self.logger.debug("found {}".format(vlans[i]))

        else:
            self.logger.info(
                "NOTE: 'vlans' controller root 'GET' method not supported by API endpoint, "
                "using iterative path (consider upgrading to phpIPAM 1.3+)",
            )

            for i in range(1, 4095):
                try:
                    vlans[i] = self.vlan_get(self.api_read("vlans", i), vlan_groups)
                    self.logger.debug("found {}".format(vlans[i]))
                except APIReadError as err:
                    if err.api_message == "Vlan not found":
                        continue
                    else:
                        raise

        self.logger.info("Found {} VLANs.".format(len(vlans)))

        return vlans


    def vrfs_read(self):
        '''
        Read a dictionary of VRF objects from the API backend,
        '''
        vrfs = {}

        self.logger.info("Searching for VRFs...")

        # GET command for the VRF controller is not supported in phpIPAM
        # versions older than 1.3. It's much faster, though, so use it if
        # it's available.
        if "GET" in self.api_controller_methods("vrfs")[("vrfs",)]:
            for data in self.api_read_list("vrfs"):
                i = data["id"]
                vrfs[i] = self.vrf_get(data)
                self.logger.debug("found {}".format(vrfs[i]))

        else:
            # TODO: raise exception if GET not available, as it is not possible to iterate to 2^32 RDs
            self.logger.info(
                "NOTE: 'vrfs' controller root 'GET' method not supported by API endpoint, "
                "using iterative path (consider upgrading to phpIPAM 1.3+)",
            )

            for i in range(1, 4095):
                try:
                    vrfs[i] = self.vrf_get(self.api_read("vrfs", i))
                    self.logger.debug("found {}".format(vrfs[i]))
                except APIReadError as err:
                    # The message differs between phpIPAM versions.
                    if err.api_message in ("Invalid VRF id", "VRF not found"):
                        continue
                    else:
                        raise

        self.logger.info("Found {} VRFS.".format(len(vrfs)))

        return vrfs


#        raise NotImplementedError()


    #
    ##
    #


    def database_write(self, database):
        '''
        Write a Database object to the API backend.
        '''

        raise NotImplementedError()


    def sections_write(self):
        '''
        Write a dictionary of Section objects to the API backend.
        '''

        raise NotImplementedError()


    def ip_addresses_write(self):
        '''
        Write a dictionary of IPAddress objects to the API backend.
        '''

        raise NotImplementedError()


    def prefixes_write(self):
        '''
        Write a dictionary of Prefix objects to the API backend.
        '''

        raise NotImplementedError()


    def vlans_write(self):
        '''
        Write a dictionary of VLAN objects to the API backend.
        '''

        raise NotImplementedError()


    def vrfs_write(self):
        '''
        Write a dictionary of VRF objects to the API backend.
        '''

        raise NotImplementedError()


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
    def prefix_get(data):
        '''
        Get a Prefix object from the given data dictionary.
        '''

        return Prefix(
            data["id"], # prefix_id
            "{}/{}".format(data["subnet"], data["mask"]), # prefix
            description=data["description"],
            vlan_id=data["vlanId"],
            vrf_id=data["vrfId"],
            # Unused:
            # sectionId - Section identifier (mandatory on add method).
            # linked_subnet - Linked IPv6 subnet
            # masterSubnetId - Master subnet id for nested subnet (default: 0)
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
            # isFolder - Controls if we are adding subnet or folder (default: 0)
            # isFull - Marks subnet as used (default: 0)
            # state - Assignes state (tag) to subnet (default: 1 – Used)
            # threshold - Subnet threshold
            # location - Location index
            # editDate - Date and time of last update
        )


    @staticmethod
    def ip_address_get(data, prefix_length=None, vrf_id=None):
        '''
        Get an IPAddress object from the given data dictionary.

        phpIPAM doesn't store a prefix length or VRF with an address:
        pass the prefix length and VRF ID of the address's subnet as
        prefix_length and vrf_id.
        '''

        return IPAddress(
            data["id"], # address_id
            data["ip"], # address
            description=data["description"],
            hostname=data["hostname"],
            note=data["note"],
            prefix_length=prefix_length,
            vrf_id=vrf_id,
            # Unused:
            # subnetId - Id of subnet address belongs to
            # is_gateway - Defines if address is presented as gateway
            # mac - Mac address
            # owner - Address owner
            # tag - IP tag (online, offline, ...)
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
