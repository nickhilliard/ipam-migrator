#
# IPAM database migration script
# ipam_migrator/db/ip/prefix.py - Internet Protocol (IP) subnet prefixes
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
Internet Protocol (IP) subnet prefixes.
'''


import ipaddress

from ipam_migrator.db.object import Object


class Prefix(Object):
    '''
    Database type for Internet Protocol (IP) subnet prefixes.
    '''


    # pylint: disable=too-many-arguments,too-many-positional-arguments
    def __init__(self,
                 prefix_id,
                 prefix,
                 is_pool=False,
                 description=None,
                 vlan_id=None, vrf_id=None,
                 section_id=None,
                 section_name=None,
                 master_id=None,
                 is_full=False):
        '''
        Prefix object constructor. section_id and section_name are the
        ID and name of the section the prefix is in, for input backends
        that have sections (phpIPAM). master_id is the ID of the prefix
        (or folder) this one is nested in, if any. is_full marks the
        prefix as fully used.
        '''

        super().__init__(prefix_id, None, description)

        self.prefix = ipaddress.ip_network(prefix)
        self.family = 6 if isinstance(self.prefix, ipaddress.IPv6Network) else 4

        self.is_pool = bool(is_pool) if is_pool is not None else None

        self.vlan_id = int(vlan_id) if vlan_id is not None else None
        self.vrf_id = int(vrf_id) if vrf_id is not None else None
        self.section_id = int(section_id) if section_id is not None else None
        self.section_name = section_name
        self.master_id = int(master_id) if master_id else None
        self.is_full = bool(is_full)


    def __str__(self):
        '''
        String representation of a Prefix.
        '''

        if self.description:
            return "prefix {} with description '{}'".format(self.prefix, self.description)
        return "prefix {}".format(self.prefix)


    def as_dict(self):
        '''
        Dictionary representation of a Prefix.
        '''

        return {
            "id": self.id_get(),
            "description": self.description,

            "prefix": str(self.prefix),
            "family": self.family,

            "is_pool": self.is_pool,
            "is_full": self.is_full,

            "vlan_id": self.vlan_id,
            "vrf_id": self.vrf_id,
            "section_id": self.section_id,
            "section_name": self.section_name,
            "master_id": self.master_id,
        }
