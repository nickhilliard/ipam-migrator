#
# IPAM database migration script
# ipam_migrator/exception.py - exception base class and implementations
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
Exception base class and implementations.
'''


class IpamMigratorError(Exception):
    '''
    IPAM migrator exception base class.
    '''

    pass


class AuthDataNotFoundError(IpamMigratorError):
    '''
    Exception for required auth data not being found.
    '''

    def __init__(self, name, api_type, param_description):
        '''
        AuthDataNotFoundError initialisation method.
        '''

        super().__init__(
            "{} database backend type '{}' expects auth data parameter(s) {}, none found".format(
                name,
                api_type,
                param_description,
            ),
        )


class AuthMethodUnsupportedError(IpamMigratorError):
    '''
    Exception for the given auth method being unsupported.
    '''

    def __init__(self, api_type, api_auth_method, supported_methods):
        '''
        AuthMethodUnsupportedError initialisation method.
        '''

        if len(supported_methods) == 1:
            supported_methods_formatted = "'{}'".format(supported_methods[0])
        elif len(supported_methods) > 1:
            supported_methods_quoted = ["'{}'".format(met) for met in supported_methods]
            supported_methods_formatted = ", ".join(supported_methods_quoted[0:-1])
            supported_methods_formatted += " or {}".format(supported_methods_quoted[-1])

        super().__init__(
            "authentication method '{}' unsupported by database backend type '{}', "
            "please use {} instead".format(
                api_auth_method,
                api_type,
                supported_methods_formatted,
            ),
        )


class APIAuthError(IpamMigratorError):
    '''
    Exception for failing to log in to an API, e.g. with a wrong password.
    '''

    def __init__(self, code, message):
        '''
        APIAuthError initialisation method.
        '''

        self.api_code = code
        self.api_message = message
        super().__init__("ERROR {}: {}".format(self.api_code, self.api_message))


class APIGetError(IpamMigratorError):
    '''
    Exception for API GET method error.
    '''

    def __init__(self, code, message):
        '''
        APIGetError initialisation method.
        '''

        self.api_code = code
        self.api_message = message
        super().__init__("ERROR {}: {}".format(self.api_code, self.api_message))


class APIReadError(IpamMigratorError):
    '''
    Exception for API general read method error.
    '''

    def __init__(self, code, message):
        '''
        APIReadError initialisation method.
        '''

        self.api_code = code
        self.api_message = message
        super().__init__("ERROR {}: {}".format(self.api_code, self.api_message))


class APIWriteError(IpamMigratorError):
    '''
    Exception for API general write method error.
    '''

    def __init__(self, code, message):
        '''
        APIWriteError initialisation method.
        '''

        self.api_code = code
        self.api_message = message
        super().__init__("ERROR {}: {}".format(self.api_code, self.api_message))


class WriteIncompleteError(IpamMigratorError):
    '''
    Exception for a database write that finished, but couldn't write
    some objects, because the backend rejected them.
    '''

    def __init__(self, rejected):
        '''
        WriteIncompleteError initialisation method.
        '''

        self.rejected = rejected
        super().__init__(
            "{} object(s) were rejected and not written, see the errors above".format(rejected),
        )


class PruneIncompleteError(IpamMigratorError):
    '''
    Exception for objects --prune couldn't delete.
    '''

    def __init__(self, failed):
        '''
        PruneIncompleteError initialisation method.
        '''

        self.failed = failed
        super().__init__(
            "{} object(s) no longer in the input couldn't be deleted, see the errors "
            "above".format(failed),
        )


class CustomFieldError(IpamMigratorError):
    '''
    Exception for a custom field ipam-migrator needs that is missing, or
    doesn't fit, and can't be fixed with the API token's permissions.
    '''


class UnsupportedVersionError(IpamMigratorError):
    '''
    Exception for a version of an API backend that isn't supported.
    '''


class MergeConflictError(IpamMigratorError):
    '''
    Exception for input objects that would be merged into one output
    object, e.g. the same prefix in the same VRF in different phpIPAM
    sections.
    '''

    def __init__(self, conflicts):
        '''
        MergeConflictError initialisation method.
        '''

        self.conflicts = conflicts
        super().__init__(
            "{} set(s) of input objects would each be merged into one object, see the errors "
            "above, and \"Overlapping address space\" in the README: nothing was "
            "written".format(conflicts),
        )
