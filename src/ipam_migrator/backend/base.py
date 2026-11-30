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


import re

import requests


# Seconds to wait for an API server to accept a connection, and then
# between bytes of its response, before giving up.
DEFAULT_TIMEOUT = 60


class BaseBackend:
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


    def database_read(self,
                      read_ip_addresses=True,
                      read_prefixes=True,
                      read_vlans=True,
                      read_vrfs=True):
        '''
        Read a Database object from this backend. Backends that can be
        used as input override this.
        '''

        raise NotImplementedError(
            "reading from {} isn't supported".format(type(self).__name__),
        )


    @classmethod
    def database_check(cls, database):
        '''
        Find objects in a database that this backend can't hold, and
        would skip when writing it. Returns a message for each.
        '''

        # pylint: disable=unused-argument
        return []


    def database_write(self, database, prune=False):
        '''
        Write a Database object to this backend. With prune, also delete
        objects an earlier write added that are no longer in the
        database. Backends that can be used as output override this.
        '''

        # pylint: disable=unused-argument

        raise NotImplementedError(
            "writing to {} isn't supported".format(type(self).__name__),
        )


def response_json(response):
    '''
    The decoded JSON body of a response, or None if it isn't JSON (e.g.
    an HTML error page from a proxy).
    '''

    try:
        return response.json()
    except ValueError:
        return None


def response_error_text(response, obj=None, max_length=200):
    '''
    A short description of an error response, for an error message: the
    API's own error message if obj (the decoded body) has one, otherwise
    the start of the body, without HTML tags.
    '''

    if isinstance(obj, dict):
        for key in ("detail", "message", "error"):
            if isinstance(obj.get(key), str):
                return obj[key]
        if obj:
            # Field errors, e.g. {"prefix": ["This field is required."]}.
            return "; ".join("{}: {}".format(key, value) for key, value in obj.items())

    text = re.sub(r"<[^>]*>", " ", response.text or "")
    text = " ".join(text.split())
    if not text:
        return "(empty response)"
    if len(text) > max_length:
        text = text[:max_length] + "..."
    return "response isn't JSON: {}".format(text)
