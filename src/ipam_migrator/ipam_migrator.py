#
# IPAM database migration script
# ipam_migrator/ipam_migrator.py - main routine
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
Main routine.
'''



import argparse
import dataclasses
import logging
import os
import stat

import requests

from ipam_migrator.backend.base import DEFAULT_TIMEOUT
from ipam_migrator.backend.netbox import NetBox
from ipam_migrator.backend.phpipam import PhpIPAM
from ipam_migrator.exception import IpamMigratorError
from ipam_migrator.exception import MergeConflictError


# Backend types: the backend class, and the authentication method it is
# given: "login" (user name and password) or "token" (API token).
BACKENDS = {
    "phpipam": (PhpIPAM, "login"),
    "netbox": (NetBox, "token"),
}

ENDPOINT_NAMES = ("input", "output")

# Backend types that can be used for each endpoint: reading from NetBox
# and writing to phpIPAM aren't implemented.
ENDPOINT_TYPES = {
    "input": ("phpipam",),
    "output": ("netbox",),
}

# Environment variable holding the secret (password or API token) for an
# endpoint, if it isn't given with --<name>-secret.
SECRET_ENV = "IPAM_MIGRATOR_{}_SECRET"

# Options removed with the old "ENDPOINT,TYPE,AUTH-METHOD,..." arguments,
# and the options that replace them.
LEGACY_OPTIONS = {
    "-iasv": "--input-verify-tls",
    "--input-api-ssl-verify": "--input-verify-tls",
    "-naisv": "--no-input-verify-tls",
    "--no-input-api-ssl-verify": "--no-input-verify-tls",
    "-oasv": "--output-verify-tls",
    "--output-api-ssl-verify": "--output-verify-tls",
    "-noasv": "--no-output-verify-tls",
    "--no-output-api-ssl-verify": "--no-output-verify-tls",
}


@dataclasses.dataclass
class Endpoint:
    '''
    The configuration of an input or output API endpoint.
    '''

    # pylint: disable=too-many-instance-attributes

    name: str
    api_type: str
    url: str
    user: str
    secret: str = dataclasses.field(repr=False)
    secret_source: str
    verify_tls: bool
    ca_bundle: str = None
    cert: str = None
    timeout: float = DEFAULT_TIMEOUT

    def auth_method(self):
        '''
        The authentication method of the endpoint's backend type.
        '''

        return BACKENDS[self.api_type][1]

    def auth_data(self):
        '''
        The authentication data for the endpoint's backend: user name and
        password, or API token.
        '''

        if self.auth_method() == "login":
            return [self.user, self.secret]
        return [self.secret]


def main(argv=None):
    '''
    Main routine. Returns the exit status: 0 on success, 1 if reading or
    writing failed. Invalid arguments exit with status 2.
    '''

    # pylint: disable=too-many-locals,too-many-statements,too-many-branches

    args, endpoints = args_parse(argv)

    # Set up the logger.
    log = args.log

    logger = logging.getLogger("ipam-migrator")
    logger.setLevel(args.log_level)

    logger_formatter = logging.Formatter("%(asctime)s %(name)s: [%(levelname)s] %(message)s")

    logger_streamhandler = logging.StreamHandler()
    logger_streamhandler.setFormatter(logger_formatter)
    logger.addHandler(logger_streamhandler)

    if log:
        try:
            # A log file in the current directory has no directory to create.
            log_dir = os.path.dirname(log)
            if log_dir:
                os.makedirs(log_dir, exist_ok=True)
            logger_filehandler = logging.FileHandler(log)
            os.chmod(log, stat.S_IRUSR|stat.S_IWUSR|stat.S_IRGRP|stat.S_IROTH)
        except OSError as err:
            logger.error("unable to open log file '%s': %s", log, err)
            logger.removeHandler(logger_streamhandler)
            return 1
        logger_filehandler.setFormatter(logger_formatter)
        logger.addHandler(logger_filehandler)

    logger.debug("started logger")

    for endpoint in endpoints.values():
        endpoint_log(logger, endpoint)

    # Start main routine, with exception capture for logging purposes.
    status = 0
    backends = []
    try:
        # Connect to the input API endpoint, and read its database.
        input_backend = backend_create(logger, endpoints["input"])
        backends.append(input_backend)
        input_database = input_backend.database_read()

        if args.dry_run:
            # Show what would be migrated, and write nothing.
            logger.info("Input database:\n%s", input_database)
            if "output" in endpoints:
                logger.info("dry run: not writing to %s", endpoints["output"].url)
            # Objects the output can't hold, which a migration would skip.
            output_type = endpoints["output"].api_type if "output" in endpoints \
                else ENDPOINT_TYPES["output"][0]
            for message in BACKENDS[output_type][0].database_check(input_database):
                logger.warning("would be skipped: %s", message)

        # Input objects that would be merged into one output object (e.g.
        # overlapping address space in different phpIPAM sections) stop
        # the migration before anything is written.
        conflicts = input_database.conflicts()
        for message in conflicts:
            logger.error("would be merged: %s", message)
        if conflicts:
            raise MergeConflictError(len(conflicts))

        if not args.dry_run:
            # Connect to the output API endpoint, and write the input database to it.
            output_backend = backend_create(logger, endpoints["output"])
            backends.append(output_backend)
            output_backend.database_write(input_database, prune=args.prune)

    except (IpamMigratorError, requests.exceptions.RequestException) as exc:
        # Expected errors (from an API, or connecting to it): the message
        # says what went wrong, and the traceback is only for debugging.
        logger.error("%s", exc)
        logger.debug("traceback:", exc_info=True)
        status = 1

    except Exception as exc: # pylint: disable=broad-exception-caught
        logger.exception(exc)
        status = 1

    finally:
        for backend in backends:
            backend.close()

    # Main routine shutdown.
    logger.debug("stopping logger")
    logger.removeHandler(logger_streamhandler)
    if log:
        logger.removeHandler(logger_filehandler)

    return status


def argparser_create():
    '''
    Create the command line argument parser.
    '''

    argparser = argparse.ArgumentParser(
        prog="ipam-migrator",
        description="Transfer IPAM information between two (possibly differing) systems. "
                    "Reads the input database, and writes it to the output database.",
        epilog="The secret (password or API token) for an endpoint can also be set in the "
               "environment variable {} or {}. --input-secret and --output-secret take "
               "precedence over these.".format(
                   SECRET_ENV.format("INPUT"), SECRET_ENV.format("OUTPUT"),
               ),
        allow_abbrev=False,
    )

    for name in ENDPOINT_NAMES:
        group = argparser.add_argument_group(
            "{} endpoint".format(name),
            "required{}".format(", unless --dry-run is given" if name == "output" else ""),
        )
        group.add_argument(
            "--{}-type".format(name),
            choices=ENDPOINT_TYPES[name],
            help="{} backend type".format(name),
        )
        group.add_argument(
            "--{}-url".format(name),
            metavar="URL",
            help="{} API endpoint URL".format(name),
        )
        group.add_argument(
            "--{}-user".format(name),
            metavar="USER",
            help="{} user name (phpipam only)".format(name),
        )
        group.add_argument(
            "--{}-secret".format(name),
            metavar="SECRET",
            help="{} password (phpipam) or API token (netbox); default: ${}".format(
                name, SECRET_ENV.format(name.upper()),
            ),
        )
        group.add_argument(
            "--{}-verify-tls".format(name),
            action=argparse.BooleanOptionalAction,
            default=True,
            help="verify the {} endpoint's TLS certificate".format(name),
        )
        group.add_argument(
            "--{}-ca-bundle".format(name),
            metavar="FILE",
            help="verify the {} endpoint's TLS certificate with the CA certificates in FILE "
                 "(PEM), or in a directory of hashed CA certificates, instead of the "
                 "default CAs".format(name),
        )
        group.add_argument(
            "--{}-timeout".format(name),
            metavar="SECONDS",
            type=positive_number,
            default=DEFAULT_TIMEOUT,
            help="wait at most SECONDS for the {} endpoint to accept a connection, and then "
                 "between bytes of each response (default: {})".format(name, DEFAULT_TIMEOUT),
        )
        group.add_argument(
            "--{}-cert".format(name),
            metavar="FILE",
            help="present the TLS client certificate in FILE to the {} endpoint: a PEM "
                 "file with the certificate and its unencrypted private key".format(name),
        )

    argparser.add_argument(
        "--dry-run",
        action="store_true",
        help="read and log the input database, and don't write anything",
    )

    argparser.add_argument(
        "--prune",
        action="store_true",
        help="delete output objects that an earlier migration wrote, and that are no "
             "longer in the input",
    )

    argparser.add_argument(
        "-l", "--log",
        metavar="FILE",
        type=str,
        default=None,
        help="log output to FILE",
    )

    argparser.add_argument(
        "-ll", "--log-level",
        metavar="LEVEL",
        type=str.upper,
        default="INFO",
        choices=("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"),
        help="use LEVEL as the logging level (default: INFO)",
    )

    # The removed positional "ENDPOINT,TYPE,AUTH-METHOD,..." arguments and
    # SSL verify options, for an error message that names the replacements.
    argparser.add_argument("legacy_api_data", nargs="*", help=argparse.SUPPRESS)
    for option in LEGACY_OPTIONS:
        argparser.add_argument(
            option,
            dest="legacy_options",
            action="append_const",
            const=option,
            help=argparse.SUPPRESS,
        )

    return argparser


def args_parse(argv=None, environ=None):
    '''
    Parse and check the command line arguments. Returns the parsed
    arguments, and a dictionary of the configured Endpoints by name
    ("input", and "output" unless it is a dry run without one).

    Exits with status 2 (from argparse) if they are invalid.
    '''

    environ = os.environ if environ is None else environ

    argparser = argparser_create()
    args = argparser.parse_args(argv)

    if args.legacy_api_data:
        argparser.error(legacy_api_data_message(args.legacy_api_data))
    if args.legacy_options:
        argparser.error("; ".join(
            "{} was replaced by {}".format(option, LEGACY_OPTIONS[option])
            for option in args.legacy_options
        ))

    endpoints = {"input": endpoint_get(argparser, args, "input", environ)}

    output_given = any(
        getattr(args, "output_{}".format(option)) is not None
        for option in ("type", "url", "user", "secret", "ca_bundle", "cert")
    ) or args.output_timeout != DEFAULT_TIMEOUT
    if output_given or not args.dry_run:
        if not output_given:
            argparser.error(
                "the output endpoint (--output-type, --output-url, ...) is required, "
                "unless --dry-run is given",
            )
        endpoints["output"] = endpoint_get(argparser, args, "output", environ)

    return (args, endpoints)


def endpoint_get(argparser, args, name, environ):
    '''
    Check the arguments for the given endpoint, and return it as an
    Endpoint. Exits with status 2 (from argparse) if they are invalid.
    '''

    def arg(option):
        return getattr(args, "{}_{}".format(name, option))

    for option in ("type", "url"):
        if not arg(option):
            argparser.error("--{}-{} is required".format(name, option))

    api_type = arg("type")
    auth_method = BACKENDS[api_type][1]

    if auth_method == "login" and not arg("user"):
        argparser.error("--{}-user is required for {}".format(name, api_type))
    if auth_method != "login" and arg("user") is not None:
        argparser.error("--{}-user is not used for {}".format(name, api_type))

    secret_env = SECRET_ENV.format(name.upper())
    secret = arg("secret") or environ.get(secret_env)
    secret_source = "--{}-secret".format(name) if arg("secret") else secret_env
    if not secret:
        argparser.error("the {name} {what} is required: use --{name}-secret or set {env}".format(
            name=name, what="password" if auth_method == "login" else "API token",
            env=secret_env,
        ))

    ca_bundle = arg("ca_bundle")
    if ca_bundle is not None:
        if not arg("verify_tls"):
            argparser.error("--{0}-ca-bundle can't be used with --no-{0}-verify-tls".format(name))
        if not (os.path.isfile(ca_bundle) or os.path.isdir(ca_bundle)) or \
           not os.access(ca_bundle, os.R_OK):
            argparser.error("--{}-ca-bundle: can't read '{}'".format(name, ca_bundle))

    cert = arg("cert")
    if cert is not None and (not os.path.isfile(cert) or not os.access(cert, os.R_OK)):
        argparser.error("--{}-cert: can't read '{}'".format(name, cert))

    return Endpoint(
        name=name,
        api_type=api_type,
        url=arg("url"),
        user=arg("user"),
        secret=secret,
        secret_source=secret_source,
        verify_tls=arg("verify_tls"),
        ca_bundle=ca_bundle,
        cert=cert,
        timeout=arg("timeout"),
    )


def positive_number(value):
    '''
    Parse a positive number of seconds, for argparse.
    '''

    try:
        number = float(value)
    except ValueError:
        number = 0.0
    if not number > 0 or number == float("inf"):
        raise argparse.ArgumentTypeError("'{}' is not a positive number".format(value))
    return number


def legacy_api_data_message(legacy_api_data):
    '''
    An error message for the removed "ENDPOINT,TYPE,AUTH-METHOD,..."
    arguments, with the equivalent options (without the secrets).
    '''

    options = []
    for name, data in zip(ENDPOINT_NAMES, legacy_api_data):
        fields = data.split(",", 4)
        if len(fields) < 3 or fields[1] not in ENDPOINT_TYPES[name]:
            options = None
            break
        options += ["--{}-type".format(name), fields[1], "--{}-url".format(name), fields[0]]
        if fields[2] == "login" and len(fields) > 3:
            options += ["--{}-user".format(name), fields[3]]
        options += ["--{}-secret".format(name), "SECRET"]

    message = "the ENDPOINT,TYPE,AUTH-METHOD,... arguments were replaced by options"
    if options is None or len(legacy_api_data) > len(ENDPOINT_NAMES):
        return message + ", see --help"
    if len(legacy_api_data) == 1:
        options.append("--dry-run")
    return "{}; use: ipam-migrator {}".format(message, " ".join(options))


def endpoint_log(logger, endpoint):
    '''
    Log the configuration of an endpoint, without its secret.
    '''

    logger.debug("%s endpoint", endpoint.name)
    logger.debug("- type: %s", endpoint.api_type)
    logger.debug("- URL: %s", endpoint.url)
    if endpoint.user is not None:
        logger.debug("- user: %s", endpoint.user)
    logger.debug("- secret: <redacted, length %i, from %s>",
                 len(endpoint.secret), endpoint.secret_source)
    logger.debug("- verify TLS: %s", str(endpoint.verify_tls).lower())
    if endpoint.ca_bundle is not None:
        logger.debug("- CA bundle: %s", endpoint.ca_bundle)
    if endpoint.cert is not None:
        logger.debug("- client certificate: %s", endpoint.cert)
    logger.debug("- timeout: %gs", endpoint.timeout)


def backend_create(logger, endpoint):
    '''
    Create the API backend for the given Endpoint.
    '''

    backend_class = BACKENDS[endpoint.api_type][0]
    return backend_class(
        logger, endpoint.name,
        endpoint.url, endpoint.auth_method(),
        endpoint.auth_data(),
        endpoint.ca_bundle if endpoint.ca_bundle is not None else endpoint.verify_tls,
        api_ssl_cert=endpoint.cert,
        api_timeout=endpoint.timeout,
    )
