#
# IPAM database migration script
# ipam_migrator/db/database.py - database object type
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
Database object type.
'''


import copy
import json


class Database(object):
    '''
    Database object type.
    '''


    # pylint: disable=too-few-public-methods


    # pylint: disable=too-many-arguments
    def __init__(self,
                 name,
                 ip_addresses=None,
                 prefixes=None,
                 vlans=None,
                 vrfs=None,
                 vlan_groups=None):
        '''
        Database object constructor.
        '''

        self.name = name

        self.ip_addresses = copy.deepcopy(ip_addresses) if ip_addresses is not None else dict()
        self.prefixes = copy.deepcopy(prefixes) if prefixes is not None else dict()
        self.vlans = copy.deepcopy(vlans) if vlans is not None else dict()
        self.vlan_groups = copy.deepcopy(vlan_groups) if vlan_groups is not None else dict()
        self.vrfs = copy.deepcopy(vrfs) if vrfs is not None else dict()


    def conflicts(self):
        '''
        Find objects that would be merged into one in the output: two or
        more VRFs with the same route distinguisher, VLANs with the same
        VID in the same VLAN group (or both in none), prefixes with the
        same prefix in the same VRF, or IP addresses with the same
        address (whatever their prefix length) in the same VRF. A VRF ID
        of None or 0 is the global table.

        Returns a list of messages, one for each set of objects that
        would be merged, naming them.
        '''

        # pylint: disable=too-many-locals,too-many-branches

        vrfs = {}
        for vrf in self.vrfs.values():
            if vrf.rd is not None:
                vrfs.setdefault(vrf.rd, []).append(vrf)

        vlans = {}
        for vlan in self.vlans.values():
            vlans.setdefault((vlan.vid, vlan.group_id), []).append(vlan)

        prefixes = {}
        for prefix in self.prefixes.values():
            key = (prefix.prefix, prefix.vrf_id or None)
            prefixes.setdefault(key, []).append(prefix)

        ip_addresses = {}
        for ip_address in self.ip_addresses.values():
            key = (ip_address.address, ip_address.vrf_id or None)
            ip_addresses.setdefault(key, []).append(ip_address)

        messages = []

        for rd, objs in vrfs.items():
            if len(objs) > 1:
                messages.append("VRF RD {}: {} input VRFs: {}".format(
                    rd, len(objs),
                    "; ".join(self.named_object_text(obj) for obj in objs),
                ))

        for (vid, group_id), objs in vlans.items():
            if len(objs) > 1:
                messages.append("VLAN {} in {}: {} input VLANs: {}".format(
                    vid, self.vlan_group_text(group_id), len(objs),
                    "; ".join(self.named_object_text(obj) for obj in objs),
                ))

        for (network, vrf_id), objs in prefixes.items():
            if len(objs) > 1:
                messages.append("prefix {} in {}: {} input prefixes: {}".format(
                    network, self.vrf_text(vrf_id), len(objs),
                    "; ".join(self.object_text(obj, "section", obj.section_id) for obj in objs),
                ))

        for (address, vrf_id), objs in ip_addresses.items():
            if len(objs) > 1:
                messages.append("IP address {} in {}: {} input addresses: {}".format(
                    address, self.vrf_text(vrf_id), len(objs),
                    "; ".join(self.object_text(obj, "prefix", obj.prefix_id) for obj in objs),
                ))

        return messages


    def vrf_text(self, vrf_id):
        '''
        A description of the VRF with the given ID, for messages.
        '''

        if vrf_id is None:
            return "the global table"
        vrf = self.vrfs.get(vrf_id)
        if vrf is None:
            return "VRF ID {}".format(vrf_id)
        text = "VRF '{}'".format(vrf.name) if vrf.name else "VRF ID {}".format(vrf_id)
        return "{} (RD {})".format(text, vrf.rd) if vrf.rd else text


    def vlan_group_text(self, group_id):
        '''
        A description of the VLAN group with the given ID, for messages.
        '''

        if group_id is None:
            return "no VLAN group (the default L2 domain)"
        group = self.vlan_groups.get(group_id)
        if group is None or not group.name:
            return "VLAN group ID {}".format(group_id)
        return "VLAN group '{}' (ID {})".format(group.name, group_id)


    @staticmethod
    def named_object_text(obj):
        '''
        A description of an input object with a name (a VRF or VLAN),
        for messages: its ID, name and description.
        '''

        text = "ID {}".format(obj.id_get())
        if obj.name:
            text += " '{}'".format(obj.name)
        if obj.description:
            text += " ({})".format(obj.description)
        return text


    @staticmethod
    def object_text(obj, parent_type, parent_id):
        '''
        A description of an input object, for messages: its ID, where it
        is (its section or prefix), and its description.
        '''

        text = "ID {}".format(obj.id_get())
        if parent_id is not None:
            text += " ({} {})".format(parent_type, parent_id)
        if obj.description:
            text += " '{}'".format(obj.description)
        return text


    def __str__(self):
        '''
        Human-readable stringifier method for databases,
        suitable for dumping to output.
        '''

        return json.dumps(
            {
                "name": self.name,
                "ip_addresses": [ip.as_dict() for ip in self.ip_addresses.values()],
                "prefixes": [prefix.as_dict() for prefix in self.prefixes.values()],
                "vlans": [vlans.as_dict() for vlans in self.vlans.values()],
                "vlan_groups": [group.as_dict() for group in self.vlan_groups.values()],
                "vrfs": [vrf.as_dict() for vrf in self.vrfs.values()],
            },
        )
