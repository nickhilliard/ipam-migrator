#
# IPAM database migration script
# tests/backend/test_base.py - tests for the backend helpers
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
Tests for the helpers shared by the backends, in ipam_migrator.backend.base.
'''


# pylint: disable=missing-function-docstring


import pytest

from ipam_migrator.backend.base import response_error_text
from ipam_migrator.backend.base import response_json


class Response:
    '''
    A response with just a body.
    '''

    # pylint: disable=too-few-public-methods

    def __init__(self, text):
        self.text = text

    def json(self):
        # pylint: disable=missing-function-docstring
        import json  # pylint: disable=import-outside-toplevel
        return json.loads(self.text)


@pytest.mark.parametrize("text, obj", [
    ('{"a": 1}', {"a": 1}),
    ('[1, 2]', [1, 2]),
    ("<html>Bad Gateway</html>", None),
    ("", None),
])
def test_response_json(text, obj):
    assert response_json(Response(text)) == obj


@pytest.mark.parametrize("obj, text", [
    ({"detail": "Invalid v2 token"}, "Invalid v2 token"),
    ({"code": 500, "success": False, "message": "boom"}, "boom"),
    ({"error": "nope"}, "nope"),
    ({"prefix": ["This field is required."]}, "prefix: ['This field is required.']"),
])
def test_response_error_text_from_api(obj, text):
    assert response_error_text(Response(""), obj) == text


def test_response_error_text_from_html():
    html = (
        "<html>\r\n<head><title>502 Bad Gateway</title></head>\r\n<body>\r\n"
        "<center><h1>502 Bad Gateway</h1></center>\r\n<hr><center>nginx</center>\r\n"
        "</body>\r\n</html>\r\n"
    )

    assert response_error_text(Response(html)) == \
        "response isn't JSON: 502 Bad Gateway 502 Bad Gateway nginx"


def test_response_error_text_is_shortened():
    text = response_error_text(Response("x" * 1000))

    assert text == "response isn't JSON: " + "x" * 200 + "..."


def test_response_error_text_empty():
    assert response_error_text(Response("   ")) == "(empty response)"


def test_unsupported_directions(netbox, phpipam):
    '''
    NetBox is only written to, and phpIPAM only read from.
    '''

    with pytest.raises(NotImplementedError, match="reading from NetBox isn't supported"):
        netbox.database_read()
    with pytest.raises(NotImplementedError, match="writing to PhpIPAM isn't supported"):
        phpipam.database_write(None)
