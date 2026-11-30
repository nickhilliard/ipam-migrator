#
# IPAM database migration script
# ipam_migrator/db/ip/address.py - Internet Protocol (IP) addresses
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
Internet Protocol (IP) addresses.
'''


import ipaddress

from ipam_migrator.db.object import Object


class IPAddress(Object):
    '''
    Database type for Internet Protocol (IP) addresses.
    '''


    # pylint: disable=too-many-instance-attributes


    # pylint: disable=too-many-arguments,too-many-positional-arguments
    def __init__(self,
                 address_id,
                 address,
                 description=None,
                 custom_fields=None,
                 hostname=None,
                 note=None,
                 vrf_id=None,
                 prefix_length=None,
                 prefix_id=None,
                 tag=None,
                 mac=None,
                 owner=None,
                 is_gateway=False):
        '''
        IPAddress object constructor. prefix_id is the ID of the input
        prefix the address was read from, if any.

        address is an address ("192.0.2.1"), or an address with a prefix
        length ("192.0.2.1/24"). The prefix length can also be given as
        prefix_length; it is None if it isn't known.
        '''

        # Initialise database object with ID.
        super().__init__(address_id, None, description)

        # Internal fields.
        if "/" in str(address):
            interface = ipaddress.ip_interface(address)
            if prefix_length is not None and int(prefix_length) != interface.network.prefixlen:
                raise ValueError(
                    "prefix length {} conflicts with address '{}'".format(prefix_length, address),
                )
            self.address = interface.ip
            self.prefix_length = interface.network.prefixlen
        else:
            self.address = ipaddress.ip_address(address)
            self.prefix_length = int(prefix_length) if prefix_length is not None else None
            if self.prefix_length is not None:
                # Validates the prefix length for the address family.
                ipaddress.ip_interface((self.address, self.prefix_length))

        self.family = 6 if isinstance(self.address, ipaddress.IPv6Address) else 4
        self.custom_fields = custom_fields.copy() if custom_fields is not None else dict()
        self.hostname = hostname if hostname is not None else None
        self.note = note if note is not None else None
        # The address's state in the input, e.g. "Used", "Reserved",
        # "DHCP" or "Offline" (phpIPAM tags), its MAC address, its owner,
        # and whether it is its subnet's gateway.
        self.tag = tag
        self.mac = mac
        self.owner = owner
        self.is_gateway = bool(is_gateway)

        # Grouping fields, in ascending order of scale.
        self.vrf_id = int(vrf_id) if vrf_id is not None else None
        self.prefix_id = int(prefix_id) if prefix_id is not None else None


    def with_prefix_length(self):
        '''
        The address with its prefix length ("192.0.2.1/24"), or just the
        address if the prefix length isn't known.
        '''

        if self.prefix_length is None:
            return str(self.address)
        return "{}/{}".format(self.address, self.prefix_length)


    def __str__(self):
        '''
        String representation of an IPAddress.
        '''

        if self.description:
            return "IP address {} with description '{}'".format(
                self.with_prefix_length(), self.description,
            )
        return "IP address {}".format(self.with_prefix_length())


    def as_dict(self):
        '''
        Dictionary representation of an IPAddress.
        '''

        return {
            "id": self.id_get(),
            "description": self.description,

            "address": str(self.address),
            "prefix_length": self.prefix_length,
            "family": self.family,
            "custom_fields": self.custom_fields.copy(),
            "hostname": self.hostname,
            "note": self.note,
            "tag": self.tag,
            "mac": self.mac,
            "owner": self.owner,
            "is_gateway": self.is_gateway,

            "vrf_id": self.vrf_id,
            "prefix_id": self.prefix_id,
        }
