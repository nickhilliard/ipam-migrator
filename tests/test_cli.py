#
# IPAM database migration script
# tests/test_cli.py - tests for the command line interface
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
Tests for the command line interface in ipam_migrator.ipam_migrator.
'''


# pylint: disable=missing-function-docstring,redefined-outer-name


import logging
import subprocess
import sys

import pytest

from ipam_migrator import ipam_migrator
from ipam_migrator.backend.netbox import NetBox
from ipam_migrator.backend.phpipam import PhpIPAM
from ipam_migrator.db.database import Database
from ipam_migrator.exception import AuthDataNotFoundError
from ipam_migrator.exception import AuthMethodUnsupportedError


INPUT = "https://phpipam.test/api/app,phpipam,login,apiuser,s3cret"
OUTPUT = "https://netbox.test/api,netbox,key,0123456789abcdef"


@pytest.fixture(autouse=True)
def reset_main_logger():
    '''
    main() adds handlers to the "ipam-migrator" logger and only removes
    them when it gets to the end.
    '''

    main_logger = logging.getLogger("ipam-migrator")
    handlers = list(main_logger.handlers)
    yield
    for handler in main_logger.handlers[:]:
        if handler not in handlers:
            main_logger.removeHandler(handler)
            handler.close()


def run_main(monkeypatch, *argv):
    '''
    Run main() with the given arguments and return its exit status:
    its return value, or the code of a SystemExit (from argparse).
    '''

    monkeypatch.setattr(sys, "argv", ["ipam-migrator", *argv])
    try:
        return ipam_migrator.main()
    except SystemExit as exc:
        return exc.code


class RecordingBackend:
    '''
    Stands in for a backend: records how it was created and used.
    '''

    def __init__(self, *args):
        self.args = args
        self.written = None

    def database_read(self):
        # pylint: disable=missing-function-docstring
        return Database(self.args[1])

    def database_write(self, database):
        # pylint: disable=missing-function-docstring
        self.written = database


class FailingBackend(RecordingBackend):
    '''
    A backend whose writes fail.
    '''

    def database_write(self, database):
        # pylint: disable=missing-function-docstring
        raise RuntimeError("NetBox is on fire")


@pytest.fixture
def backends(monkeypatch):
    '''
    Replace backend_create with RecordingBackends. Returns a dict of
    the backends created, by name ("input" / "output").
    '''

    created = {}

    def backend_create(*args):
        backend = RecordingBackend(*args)
        created[args[1]] = backend
        return backend

    monkeypatch.setattr(ipam_migrator, "backend_create", backend_create)
    return created


def ssl_verify(backend):
    # pylint: disable=missing-function-docstring
    return backend.args[-1]


def api_args(name, data, verify=None, no_verify=None):
    '''
    The parsed-arguments dict that api_data_read() gets from main().
    '''

    return {
        "{}_api_data".format(name): data,
        "{}_api_ssl_verify".format(name): bool(verify),
        "no_{}_api_ssl_verify".format(name): not no_verify,
    }


#
# Connection string
#


def test_api_data_read_login(logger):
    assert ipam_migrator.api_data_read(logger, api_args("input", INPUT), "input") == (
        "https://phpipam.test/api/app", "phpipam", "login", ["apiuser", "s3cret"], True,
    )


def test_api_data_read_key(logger):
    assert ipam_migrator.api_data_read(logger, api_args("output", OUTPUT), "output") == (
        "https://netbox.test/api", "netbox", "key", ["0123456789abcdef"], True,
    )


@pytest.mark.parametrize("method, auth_data, missing", [
    ("key", [], "API key"),
    ("token", [], "authentication token"),
    ("login", [], "user name and password"),
    ("login", ["apiuser"], "password"),
])
def test_api_data_check_missing_auth_data(logger, method, auth_data, missing):
    with pytest.raises(AuthDataNotFoundError, match=missing):
        ipam_migrator.api_data_check(logger, "input", "https://x", "phpipam",
                                     method, auth_data, True)


def test_api_data_check_does_not_log_secrets(logger, caplog):
    with caplog.at_level(logging.DEBUG):
        ipam_migrator.api_data_check(logger, "input", "https://x", "phpipam",
                                     "login", ["apiuser", "s3cret"], True)
        ipam_migrator.api_data_check(logger, "output", "https://x", "netbox",
                                     "key", ["0123456789abcdef"], True)

    assert "apiuser" in caplog.text
    assert "s3cret" not in caplog.text
    assert "0123456789abcdef" not in caplog.text


@pytest.mark.parametrize("api_type, method, auth_data, backend_type", [
    ("phpipam", "login", ["u", "p"], PhpIPAM),
    ("netbox", "key", ["k"], NetBox),
    ("netbox", "token", ["t"], NetBox),
])
def test_backend_create(logger, api_type, method, auth_data, backend_type):
    backend = ipam_migrator.backend_create(logger, "input", "https://x", api_type,
                                           method, auth_data, True)
    assert isinstance(backend, backend_type)


@pytest.mark.parametrize("api_type, method", [("phpipam", "key"), ("netbox", "login")])
def test_backend_create_wrong_auth_method(logger, api_type, method):
    with pytest.raises(AuthMethodUnsupportedError):
        ipam_migrator.backend_create(logger, "input", "https://x", api_type,
                                     method, ["a", "b"], True)


def test_backend_create_unknown_type(logger):
    with pytest.raises(RuntimeError, match="unknown input database backend type 'infoblox'"):
        ipam_migrator.backend_create(logger, "input", "https://x", "infoblox",
                                     "key", ["k"], True)


def test_input_only_logs_the_database(monkeypatch, backends, caplog):
    with caplog.at_level(logging.INFO):
        run_main(monkeypatch, INPUT)

    assert set(backends) == {"input"}
    assert "Input database:" in caplog.text


def test_input_and_output_migrates(monkeypatch, backends):
    run_main(monkeypatch, INPUT, OUTPUT)

    assert backends["output"].written.name == "input"


@pytest.mark.xfail(reason="review #10: a password containing a comma is cut short",
                   raises=AssertionError, strict=True)
def test_password_with_comma(logger):
    data = "https://phpipam.test/api/app,phpipam,login,apiuser,pass,word"

    _, _, _, auth_data, _ = ipam_migrator.api_data_read(logger, api_args("input", data), "input")

    assert auth_data == ["apiuser", "pass,word"]


#
# SSL verify flags
#


@pytest.mark.parametrize("flags, input_verify, output_verify", [
    ([], True, True),
    (["-iasv"], True, True),
    (["--input-api-ssl-verify"], True, True),
    (["-naisv"], False, True),
    (["--no-input-api-ssl-verify"], False, True),
    (["-noasv"], True, False),
    (["--no-output-api-ssl-verify"], True, False),
    (["-oasv"], True, True),
    (["-naisv", "-noasv"], False, False),
])
def test_ssl_verify_flags(monkeypatch, backends, flags, input_verify, output_verify):
    run_main(monkeypatch, *flags, INPUT, OUTPUT)

    assert ssl_verify(backends["input"]) is input_verify
    assert ssl_verify(backends["output"]) is output_verify


@pytest.mark.parametrize("flags", [["-iasv", "-naisv"], ["-oasv", "-noasv"]])
def test_ssl_verify_flags_are_mutually_exclusive(monkeypatch, backends, capsys, flags):
    assert run_main(monkeypatch, *flags, INPUT, OUTPUT) == 2
    assert "not allowed with argument" in capsys.readouterr().err
    assert not backends


#
# Exit code and --log
#


def test_log_file_in_directory(monkeypatch, backends, tmp_path):
    # pylint: disable=unused-argument
    log = tmp_path / "logs" / "run.log"

    run_main(monkeypatch, "-l", str(log), INPUT)

    assert "Input database:" in log.read_text()


def test_success_exits_zero(monkeypatch, backends):
    # pylint: disable=unused-argument
    assert run_main(monkeypatch, INPUT, OUTPUT) == 0


def test_failure_exits_non_zero(monkeypatch, caplog):
    with caplog.at_level(logging.ERROR):
        status = run_main(monkeypatch, "https://x,infoblox,key,k")

    assert "unknown input database backend type" in caplog.text
    assert status == 1


def test_log_file_in_current_directory(monkeypatch, backends, tmp_path):
    # pylint: disable=unused-argument
    monkeypatch.chdir(tmp_path)

    run_main(monkeypatch, "-l", "run.log", INPUT)

    assert "Input database:" in (tmp_path / "run.log").read_text()


def test_input_only_success_exits_zero(monkeypatch, backends):
    # pylint: disable=unused-argument
    assert run_main(monkeypatch, INPUT) == 0


def test_write_failure_exits_non_zero(monkeypatch, caplog):
    monkeypatch.setattr(ipam_migrator, "backend_create", FailingBackend)

    with caplog.at_level(logging.ERROR):
        status = run_main(monkeypatch, INPUT, OUTPUT)

    assert status == 1
    assert "NetBox is on fire" in caplog.text


@pytest.mark.parametrize("argv, status", [
    (["https://x,infoblox,key,k"], 1),
    (["https://x,phpipam,login,user-without-password"], 1),
    (["-iasv", "-naisv", INPUT], 2),
    (["--help"], 0),
])
def test_python_m_exit_status(argv, status):
    '''
    The exit status of "python -m ipam_migrator", none of which reach
    the network.
    '''

    result = subprocess.run([sys.executable, "-m", "ipam_migrator", *argv],
                            capture_output=True, text=True, timeout=60, check=False)

    assert result.returncode == status, result.stderr


@pytest.mark.parametrize("log", ["./run.log", "logs/run.log", "logs/deeper/run.log"])
def test_relative_log_file(monkeypatch, backends, tmp_path, log):
    # pylint: disable=unused-argument
    monkeypatch.chdir(tmp_path)

    assert run_main(monkeypatch, "-l", log, INPUT) == 0

    assert "Input database:" in (tmp_path / log).read_text()


def test_log_file_permissions(monkeypatch, backends, tmp_path):
    # pylint: disable=unused-argument
    log = tmp_path / "run.log"

    run_main(monkeypatch, "-l", str(log), INPUT)

    assert log.stat().st_mode & 0o777 == 0o644


def test_unusable_log_file_is_an_error(monkeypatch, backends, tmp_path, caplog):
    '''
    The log file's directory can't be created, as a file is in the way.
    '''

    (tmp_path / "not-a-dir").write_text("")
    log = tmp_path / "not-a-dir" / "run.log"

    with caplog.at_level(logging.ERROR):
        status = run_main(monkeypatch, "-l", str(log), INPUT)

    assert status == 1
    assert "unable to open log file" in caplog.text
    assert not backends


def test_unusable_log_file_has_no_traceback(tmp_path):
    (tmp_path / "not-a-dir").write_text("")

    result = subprocess.run(
        [sys.executable, "-m", "ipam_migrator", "-l", str(tmp_path / "not-a-dir" / "run.log"),
         "https://x,infoblox,key,k"],
        capture_output=True, text=True, timeout=60, check=False,
    )

    assert result.returncode == 1
    assert "unable to open log file" in result.stderr
    assert "Traceback" not in result.stderr
