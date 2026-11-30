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
import requests

from ipam_migrator import ipam_migrator
from ipam_migrator.backend.netbox import NetBox
from ipam_migrator.backend.phpipam import PhpIPAM
from ipam_migrator.db.database import Database
from ipam_migrator.exception import APIWriteError


INPUT = ["--input-type", "phpipam", "--input-url", "https://phpipam.test/api/app",
         "--input-user", "apiuser", "--input-secret", "s3cret"]
OUTPUT = ["--output-type", "netbox", "--output-url", "https://netbox.test/api",
          "--output-secret", "0123456789abcdef"]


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


@pytest.fixture(autouse=True)
def no_secret_env(monkeypatch):
    '''
    Don't let secrets in the environment running the tests affect them.
    '''

    monkeypatch.delenv("IPAM_MIGRATOR_INPUT_SECRET", raising=False)
    monkeypatch.delenv("IPAM_MIGRATOR_OUTPUT_SECRET", raising=False)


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


def parse(*argv, environ=None):
    '''
    Parse the given arguments, and return the Endpoints by name.
    '''

    return ipam_migrator.args_parse(list(argv), environ or {})[1]


def parse_error(capsys, *argv, environ=None):
    '''
    Parse the given invalid arguments, and return the error message.
    '''

    with pytest.raises(SystemExit) as exc:
        ipam_migrator.args_parse(list(argv), environ or {})
    assert exc.value.code == 2
    return " ".join(capsys.readouterr().err.split())


class RecordingBackend:
    '''
    Stands in for a backend: records how it was created and used.
    '''

    def __init__(self, logger, endpoint):
        self.endpoint = endpoint
        self.written = None
        self.closed = False
        del logger

    def database_read(self):
        # pylint: disable=missing-function-docstring
        return Database(self.endpoint.name)

    def database_write(self, database, prune=False):
        # pylint: disable=missing-function-docstring
        self.written = database
        self.prune = prune

    def close(self):
        # pylint: disable=missing-function-docstring
        self.closed = True


class FailingBackend(RecordingBackend):
    '''
    A backend whose writes fail.
    '''

    def database_write(self, database, prune=False):
        # pylint: disable=missing-function-docstring
        raise RuntimeError("NetBox is on fire")


@pytest.fixture
def backends(monkeypatch):
    '''
    Replace backend_create with RecordingBackends. Returns a dict of
    the backends created, by name ("input" / "output").
    '''

    created = {}

    def backend_create(logger, endpoint):
        backend = RecordingBackend(logger, endpoint)
        created[endpoint.name] = backend
        return backend

    monkeypatch.setattr(ipam_migrator, "backend_create", backend_create)
    return created


#
# Endpoint options
#


def test_input_and_output_endpoints():
    endpoints = parse(*INPUT, *OUTPUT)

    assert vars(endpoints["input"]) == {
        "name": "input", "api_type": "phpipam", "url": "https://phpipam.test/api/app",
        "user": "apiuser", "secret": "s3cret", "secret_source": "--input-secret",
        "verify_tls": True, "ca_bundle": None, "cert": None, "timeout": 60,
    }
    assert vars(endpoints["output"]) == {
        "name": "output", "api_type": "netbox", "url": "https://netbox.test/api",
        "user": None, "secret": "0123456789abcdef", "secret_source": "--output-secret",
        "verify_tls": True, "ca_bundle": None, "cert": None, "timeout": 60,
    }


def test_netbox_is_not_an_input_type(capsys):
    error = parse_error(capsys, "--input-type", "netbox", "--input-url", "https://nb/api",
                        "--input-secret", "t", "--dry-run")

    assert "argument --input-type: invalid choice: 'netbox'" in error


@pytest.mark.parametrize("missing, message", [
    ("--input-type", "--input-type is required"),
    ("--input-url", "--input-url is required"),
    ("--input-user", "--input-user is required for phpipam"),
    ("--output-type", "--output-type is required"),
    ("--output-url", "--output-url is required"),
])
def test_missing_endpoint_option(capsys, missing, message):
    argv = INPUT + OUTPUT
    i = argv.index(missing)
    del argv[i:i + 2]

    assert message in parse_error(capsys, *argv)


def test_user_is_not_used_for_netbox(capsys):
    error = parse_error(capsys, *INPUT, *OUTPUT, "--output-user", "someone")

    assert "--output-user is not used for netbox" in error


def test_unknown_type(capsys):
    error = parse_error(capsys, "--input-type", "infoblox", "--input-url", "u", "--dry-run")

    assert "invalid choice: 'infoblox'" in error


def test_phpipam_is_not_an_output_type(capsys):
    error = parse_error(capsys, *INPUT, "--output-type", "phpipam", "--output-url", "u",
                        "--output-user", "x", "--output-secret", "y")

    assert "argument --output-type: invalid choice: 'phpipam'" in error


def test_options_cannot_be_abbreviated(capsys):
    error = parse_error(capsys, "--input-t", "phpipam", "--dry-run")

    assert "unrecognized arguments: --input-t" in error


#
# Secrets
#


@pytest.mark.parametrize("secret", ["pa,ss", "with spaces", "a=b"])
def test_secret_on_command_line(secret):
    argv = INPUT[:-1] + [secret]

    assert parse(*argv, "--dry-run")["input"].secret == secret


@pytest.mark.parametrize("secret", ["-dash", "--two", "pa,ss"])
def test_secret_with_equals_sign(secret):
    '''
    A secret starting with "-" has to be given as --input-secret=SECRET.
    '''

    argv = INPUT[:-2] + ["--input-secret={}".format(secret)]

    assert parse(*argv, "--dry-run")["input"].secret == secret


def test_secret_from_environment():
    environ = {"IPAM_MIGRATOR_INPUT_SECRET": "in,env", "IPAM_MIGRATOR_OUTPUT_SECRET": "out-env"}
    argv = [a for a in INPUT + OUTPUT if a not in ("--input-secret", "s3cret",
                                                    "--output-secret", "0123456789abcdef")]

    endpoints = parse(*argv, environ=environ)

    assert (endpoints["input"].secret, endpoints["input"].secret_source) == \
        ("in,env", "IPAM_MIGRATOR_INPUT_SECRET")
    assert (endpoints["output"].secret, endpoints["output"].secret_source) == \
        ("out-env", "IPAM_MIGRATOR_OUTPUT_SECRET")


def test_command_line_secret_comes_first():
    environ = {"IPAM_MIGRATOR_INPUT_SECRET": "env"}

    assert parse(*INPUT, "--dry-run", environ=environ)["input"].secret == "s3cret"


@pytest.mark.parametrize("argv, environ, message", [
    (["--input-type", "phpipam", "--input-url", "u", "--input-user", "x"], {},
     "the input password is required: use --input-secret or set IPAM_MIGRATOR_INPUT_SECRET"),
    (["--input-type", "phpipam", "--input-url", "u", "--input-user", "x",
      "--input-secret", ""], {},
     "the input password is required"),
    (["--input-type", "phpipam", "--input-url", "u", "--input-user", "x"],
     {"IPAM_MIGRATOR_INPUT_SECRET": ""},
     "the input password is required"),
    (["--input-type", "phpipam", "--input-url", "u", "--input-user", "x"],
     {"IPAM_MIGRATOR_OUTPUT_SECRET": "x"},
     "the input password is required"),
    ([*INPUT, "--output-type", "netbox", "--output-url", "u"], {},
     "the output API token is required: use --output-secret or set IPAM_MIGRATOR_OUTPUT_SECRET"),
    ([*INPUT, "--output-type", "netbox", "--output-url", "u", "--output-secret", ""], {},
     "the output API token is required"),
    ([*INPUT, "--output-type", "netbox", "--output-url", "u"],
     {"IPAM_MIGRATOR_OUTPUT_SECRET": ""},
     "the output API token is required"),
    ([*INPUT, "--output-type", "netbox", "--output-url", "u"],
     {"IPAM_MIGRATOR_INPUT_SECRET": "x"},
     "the output API token is required"),
])
def test_missing_secret(capsys, argv, environ, message):
    assert message in parse_error(capsys, *argv, "--dry-run", environ=environ)


def test_secret_is_not_in_repr():
    assert "s3cret" not in repr(parse(*INPUT, "--dry-run")["input"])


def test_os_environ_is_used(monkeypatch):
    monkeypatch.setenv("IPAM_MIGRATOR_INPUT_SECRET", "from-env")
    argv = INPUT[:-2] + ["--dry-run"]

    assert ipam_migrator.args_parse(argv)[1]["input"].secret == "from-env"


def test_secrets_are_not_logged(monkeypatch, backends, caplog):
    # pylint: disable=unused-argument
    with caplog.at_level(logging.DEBUG):
        run_main(monkeypatch, "-ll", "debug", *INPUT, *OUTPUT)

    assert "user: apiuser" in caplog.text
    assert "<redacted, length 6, from --input-secret>" in caplog.text
    assert "s3cret" not in caplog.text
    assert "0123456789abcdef" not in caplog.text


#
# TLS verification
#


@pytest.mark.parametrize("flags, input_verify, output_verify", [
    ([], True, True),
    (["--input-verify-tls"], True, True),
    (["--no-input-verify-tls"], False, True),
    (["--no-output-verify-tls"], True, False),
    (["--output-verify-tls"], True, True),
    (["--no-input-verify-tls", "--no-output-verify-tls"], False, False),
    (["--no-input-verify-tls", "--input-verify-tls"], True, True),
])
def test_verify_tls(flags, input_verify, output_verify):
    endpoints = parse(*INPUT, *OUTPUT, *flags)

    assert endpoints["input"].verify_tls is input_verify
    assert endpoints["output"].verify_tls is output_verify


@pytest.fixture
def tls_files(tmp_path):
    '''
    A CA bundle file, a directory of CA certificates, and a client
    certificate file. Only their paths are used.
    '''

    (tmp_path / "ca.pem").write_text("-----BEGIN CERTIFICATE-----\n")
    (tmp_path / "ca.d").mkdir()
    (tmp_path / "client.pem").write_text("-----BEGIN CERTIFICATE-----\n")
    return {name: str(tmp_path / name) for name in ("ca.pem", "ca.d", "client.pem")}


def test_ca_bundle_and_cert(tls_files):
    endpoints = parse(*INPUT, *OUTPUT,
                      "--input-ca-bundle", tls_files["ca.pem"],
                      "--input-cert", tls_files["client.pem"],
                      "--output-ca-bundle", tls_files["ca.d"])

    assert (endpoints["input"].ca_bundle, endpoints["input"].cert) == \
        (tls_files["ca.pem"], tls_files["client.pem"])
    assert (endpoints["output"].ca_bundle, endpoints["output"].cert) == (tls_files["ca.d"], None)


@pytest.mark.parametrize("option, message", [
    ("--input-ca-bundle", "--input-ca-bundle: can't read"),
    ("--input-cert", "--input-cert: can't read"),
    ("--output-ca-bundle", "--output-ca-bundle: can't read"),
    ("--output-cert", "--output-cert: can't read"),
])
def test_missing_tls_file(capsys, tmp_path, option, message):
    error = parse_error(capsys, *INPUT, *OUTPUT, option, str(tmp_path / "missing.pem"))

    assert message in error


def test_cert_must_be_a_file(capsys, tls_files):
    error = parse_error(capsys, *INPUT, "--input-cert", tls_files["ca.d"], "--dry-run")

    assert "--input-cert: can't read" in error


@pytest.mark.parametrize("name", ["input", "output"])
def test_ca_bundle_needs_verification(capsys, tls_files, name):
    error = parse_error(capsys, *INPUT, *OUTPUT, "--{}-ca-bundle".format(name),
                        tls_files["ca.pem"], "--no-{}-verify-tls".format(name))

    assert "--{0}-ca-bundle can't be used with --no-{0}-verify-tls".format(name) in error


def test_cert_without_verification(tls_files):
    endpoint = parse(*INPUT, "--input-cert", tls_files["client.pem"], "--no-input-verify-tls",
                     "--dry-run")["input"]

    assert (endpoint.cert, endpoint.verify_tls) == (tls_files["client.pem"], False)


def test_output_tls_option_alone_needs_the_output_endpoint(capsys, tls_files):
    error = parse_error(capsys, *INPUT, "--output-ca-bundle", tls_files["ca.pem"], "--dry-run")

    assert "--output-type is required" in error


def test_tls_files_are_logged(monkeypatch, backends, caplog, tls_files):
    # pylint: disable=unused-argument
    with caplog.at_level(logging.DEBUG):
        run_main(monkeypatch, "-ll", "debug", *INPUT, "--dry-run",
                 "--input-ca-bundle", tls_files["ca.pem"], "--input-cert", tls_files["client.pem"])

    assert "CA bundle: {}".format(tls_files["ca.pem"]) in caplog.text
    assert "client certificate: {}".format(tls_files["client.pem"]) in caplog.text


#
# Timeouts
#


@pytest.mark.parametrize("flags, input_timeout, output_timeout", [
    ([], 60, 60),
    (["--input-timeout", "5"], 5, 60),
    (["--output-timeout", "0.5"], 60, 0.5),
    (["--input-timeout=300", "--output-timeout", "1e3"], 300, 1000),
])
def test_timeout(flags, input_timeout, output_timeout):
    endpoints = parse(*INPUT, *OUTPUT, *flags)

    assert endpoints["input"].timeout == input_timeout
    assert endpoints["output"].timeout == output_timeout


@pytest.mark.parametrize("value", ["0", "-1", "abc", "inf", "nan", ""])
def test_invalid_timeout(capsys, value):
    error = parse_error(capsys, *INPUT, *OUTPUT, "--input-timeout", value)

    assert "argument --input-timeout: '{}' is not a positive number".format(value) in error


def test_output_timeout_alone_needs_the_output_endpoint(capsys):
    error = parse_error(capsys, *INPUT, "--output-timeout", "5", "--dry-run")

    assert "--output-type is required" in error


def test_backend_create_timeout(logger):
    endpoint = parse(*INPUT, "--input-timeout", "7.5", "--dry-run")["input"]

    assert ipam_migrator.backend_create(logger, endpoint).timeout == 7.5


def test_backends_are_closed(monkeypatch, backends):
    assert run_main(monkeypatch, *INPUT, *OUTPUT) == 0

    assert backends["input"].closed and backends["output"].closed


def test_backends_are_closed_after_a_failure(monkeypatch):
    created = []

    def backend_create(logger, endpoint):
        created.append(FailingBackend(logger, endpoint))
        return created[-1]

    monkeypatch.setattr(ipam_migrator, "backend_create", backend_create)

    assert run_main(monkeypatch, *INPUT, *OUTPUT) == 1
    assert [backend.closed for backend in created] == [True, True]


#
# Dry run
#


def test_output_is_required_without_dry_run(capsys):
    error = parse_error(capsys, *INPUT)

    assert "the output endpoint (--output-type, --output-url, ...) is required, " \
           "unless --dry-run is given" in error


def test_dry_run_without_output(monkeypatch, backends, caplog):
    with caplog.at_level(logging.INFO):
        assert run_main(monkeypatch, *INPUT, "--dry-run") == 0

    assert set(backends) == {"input"}
    assert "Input database:" in caplog.text


def test_dry_run_with_output_writes_nothing(monkeypatch, backends, caplog):
    with caplog.at_level(logging.INFO):
        assert run_main(monkeypatch, *INPUT, *OUTPUT, "--dry-run") == 0

    assert set(backends) == {"input"}
    assert "Input database:" in caplog.text
    assert "dry run: not writing to https://netbox.test/api" in caplog.text


def test_dry_run_still_checks_output(capsys):
    error = parse_error(capsys, *INPUT, "--output-type", "netbox", "--dry-run")

    assert "--output-url is required" in error


def test_migration(monkeypatch, backends):
    assert run_main(monkeypatch, *INPUT, *OUTPUT) == 0

    assert backends["output"].written.name == "input"
    assert backends["output"].prune is False


def test_prune(monkeypatch, backends):
    assert run_main(monkeypatch, *INPUT, *OUTPUT, "--prune") == 0

    assert backends["output"].prune is True


#
# The removed ENDPOINT,TYPE,AUTH-METHOD,... arguments and SSL options
#


@pytest.mark.parametrize("argv, replacement", [
    (["https://p/api/app,phpipam,login,apiuser,pa,ss", "https://nb/api,netbox,key,tok"],
     "use: ipam-migrator --input-type phpipam --input-url https://p/api/app "
     "--input-user apiuser --input-secret SECRET --output-type netbox "
     "--output-url https://nb/api --output-secret SECRET"),
    (["https://p/api/app,phpipam,login,apiuser,pass"],
     "use: ipam-migrator --input-type phpipam --input-url https://p/api/app "
     "--input-user apiuser --input-secret SECRET --dry-run"),
    (["https://nb/api,netbox,token"], "see --help"),
    (["https://p/api/app,phpipam,login,u,p", "https://p2/api/app,phpipam,login,u,p"],
     "see --help"),
    (["https://x"], "see --help"),
])
def test_legacy_api_data(capsys, argv, replacement):
    error = parse_error(capsys, *argv)

    assert "the ENDPOINT,TYPE,AUTH-METHOD,... arguments were replaced by options" in error
    assert replacement in error
    assert "pa,ss" not in error and "tok" not in error.replace("token", "")


@pytest.mark.parametrize("option, replacement", [
    ("-iasv", "--input-verify-tls"),
    ("--input-api-ssl-verify", "--input-verify-tls"),
    ("-naisv", "--no-input-verify-tls"),
    ("--no-input-api-ssl-verify", "--no-input-verify-tls"),
    ("-oasv", "--output-verify-tls"),
    ("--output-api-ssl-verify", "--output-verify-tls"),
    ("-noasv", "--no-output-verify-tls"),
    ("--no-output-api-ssl-verify", "--no-output-verify-tls"),
])
def test_legacy_ssl_options(capsys, option, replacement):
    error = parse_error(capsys, *INPUT, *OUTPUT, option)

    assert "{} was replaced by {}".format(option, replacement) in error


#
# Backends
#


def test_backend_create_phpipam(logger):
    backend = ipam_migrator.backend_create(logger, parse(*INPUT, "--dry-run")["input"])

    assert isinstance(backend, PhpIPAM)
    assert (backend.name, backend.api_endpoint, backend.api_auth_method, backend.api_user,
            backend.api_pass, backend.api_ssl_verify) == \
        ("input", "https://phpipam.test/api/app", "login", "apiuser", "s3cret", True)


@pytest.mark.parametrize("ca_bundle, cert", [(True, False), (False, True), (True, True)])
def test_backend_create_tls_files(logger, tls_files, ca_bundle, cert):
    argv = [*INPUT, "--dry-run"]
    if ca_bundle:
        argv += ["--input-ca-bundle", tls_files["ca.pem"]]
    if cert:
        argv += ["--input-cert", tls_files["client.pem"]]

    backend = ipam_migrator.backend_create(logger, parse(*argv)["input"])

    assert backend.api_ssl_verify == (tls_files["ca.pem"] if ca_bundle else True)
    assert backend.api_ssl_cert == (tls_files["client.pem"] if cert else None)


def test_backend_create_netbox(logger):
    endpoint = parse(*INPUT, *OUTPUT, "--no-output-verify-tls")["output"]

    backend = ipam_migrator.backend_create(logger, endpoint)

    assert isinstance(backend, NetBox)
    assert (backend.name, backend.api_endpoint, backend.api_auth_method, backend.api_token,
            backend.api_ssl_verify) == \
        ("output", "https://netbox.test/api", "token", "0123456789abcdef", False)


#
# Exit status and --log
#


@pytest.mark.parametrize("error", [
    APIWriteError(502, "response isn't JSON: 502 Bad Gateway"),
    requests.exceptions.ConnectTimeout("connection to netbox.test timed out"),
])
def test_expected_errors_are_logged_without_traceback(monkeypatch, caplog, error):
    class Failing(RecordingBackend):  # pylint: disable=missing-class-docstring
        def database_write(self, database, prune=False):
            raise error

    monkeypatch.setattr(ipam_migrator, "backend_create", Failing)

    with caplog.at_level(logging.INFO):
        assert run_main(monkeypatch, *INPUT, *OUTPUT) == 1

    error_records = [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert [r.getMessage() for r in error_records] == [str(error)]
    assert all(r.exc_info is None for r in error_records)


def test_unexpected_errors_are_logged_with_traceback(monkeypatch, caplog):
    monkeypatch.setattr(ipam_migrator, "backend_create", FailingBackend)

    with caplog.at_level(logging.ERROR):
        assert run_main(monkeypatch, *INPUT, *OUTPUT) == 1

    assert caplog.records[-1].exc_info is not None


def test_write_failure_exits_non_zero(monkeypatch, caplog):
    monkeypatch.setattr(ipam_migrator, "backend_create", FailingBackend)

    with caplog.at_level(logging.ERROR):
        status = run_main(monkeypatch, *INPUT, *OUTPUT)

    assert status == 1
    assert "NetBox is on fire" in caplog.text


@pytest.mark.parametrize("argv, status", [
    (["--input-type", "phpipam", "--input-url", "file:///nowhere", "--input-user", "u",
      "--input-secret", "p", "--dry-run"], 1),
    (["--input-type", "phpipam", "--input-url", "file:///nowhere", "--input-user", "u",
      "--dry-run"], 2),
    (["--input-type", "netbox", "--input-url", "file:///nowhere", "--input-secret", "t",
      "--dry-run"], 2),
    (["https://x,phpipam,login,user,pass"], 2),
    (["--help"], 0),
])
def test_python_m_exit_status(argv, status):
    '''
    The exit status of "python -m ipam_migrator", none of which reach
    the network.
    '''

    env = {k: v for k, v in __import__("os").environ.items()
           if not k.startswith("IPAM_MIGRATOR_")}
    result = subprocess.run([sys.executable, "-m", "ipam_migrator", *argv], env=env,
                            capture_output=True, text=True, timeout=60, check=False)

    assert result.returncode == status, result.stderr
    assert "Traceback" not in result.stderr


def test_log_file_in_directory(monkeypatch, backends, tmp_path):
    # pylint: disable=unused-argument
    log = tmp_path / "logs" / "run.log"

    run_main(monkeypatch, "-l", str(log), *INPUT, "--dry-run")

    assert "Input database:" in log.read_text()


@pytest.mark.parametrize("log", ["run.log", "./run.log", "logs/run.log", "logs/deeper/run.log"])
def test_relative_log_file(monkeypatch, backends, tmp_path, log):
    # pylint: disable=unused-argument
    monkeypatch.chdir(tmp_path)

    assert run_main(monkeypatch, "-l", log, *INPUT, "--dry-run") == 0

    assert "Input database:" in (tmp_path / log).read_text()


def test_log_file_permissions(monkeypatch, backends, tmp_path):
    # pylint: disable=unused-argument
    log = tmp_path / "run.log"

    run_main(monkeypatch, "-l", str(log), *INPUT, "--dry-run")

    assert log.stat().st_mode & 0o777 == 0o644


def test_unusable_log_file_is_an_error(monkeypatch, backends, tmp_path, caplog):
    '''
    The log file's directory can't be created, as a file is in the way.
    '''

    (tmp_path / "not-a-dir").write_text("")
    log = tmp_path / "not-a-dir" / "run.log"

    with caplog.at_level(logging.ERROR):
        status = run_main(monkeypatch, "-l", str(log), *INPUT, "--dry-run")

    assert status == 1
    assert "unable to open log file" in caplog.text
    assert not backends


@pytest.mark.parametrize("level", ["debug", "INFO", "Warning"])
def test_log_level_is_case_insensitive(level):
    args, _ = ipam_migrator.args_parse(["-ll", level, *INPUT, "--dry-run"], {})

    assert args.log_level == level.upper()
