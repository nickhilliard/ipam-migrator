#
# IPAM database migration script
# ipam_migrator/backend/base.py - database backend base class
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
Database backend base class.
'''


import abc

import requests


# Seconds to wait for an API server to accept a connection, and then
# between bytes of its response, before giving up.
DEFAULT_TIMEOUT = 60


class BaseBackend(abc.ABC):
    '''
    Database backend base class.
    '''


    def __init__(self, logger, name, timeout=None):
        '''
        Database backend constructor.

        timeout is the number of seconds to wait for the API server to
        accept a connection, and then between bytes of its response
        (default: DEFAULT_TIMEOUT).
        '''

        self.logger = logger
        self.name = name

        self.timeout = timeout if timeout is not None else DEFAULT_TIMEOUT
        # One session per backend, so that connections are kept open and
        # reused, instead of making a new connection for every request.
        self.session = requests.Session()


    def close(self):
        '''
        Close the backend's connections.
        '''

        self.session.close()


    @abc.abstractmethod
    def database_read(self,
                      read_ip_addresses=True,
                      read_prefixes=True,
                      read_vlans=True,
                      read_vrfs=True):
        '''
        Read a Database object from this backend.
        '''

        pass


    @abc.abstractmethod
    def database_write(self, database):
        '''
        Write a Database object to this backend.
        '''

        pass
