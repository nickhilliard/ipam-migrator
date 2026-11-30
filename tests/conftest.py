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

Tests must not reach a real phpIPAM or NetBox server: mock the HTTP
layer (requests) or the backend api_* methods instead.
'''


import logging

import pytest


@pytest.fixture
def logger():
    '''
    Logger to pass to backends. Use pytest's caplog fixture to check
    what was logged.
    '''

    test_logger = logging.getLogger("ipam-migrator-test")
    test_logger.setLevel(logging.DEBUG)
    return test_logger
