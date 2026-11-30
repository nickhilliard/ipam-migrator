ipam-migrator
=============

IPAM data migration tool for between phpIPAM and NetBox. Currently supports reading from phpIPAM and writing to NetBox.


Prerequisites
-------------

* **Python**, version **3.8** or later (tested on 3.12), including the `venv`
  module (on Debian/Ubuntu: `apt install python3-venv`)

ipam-migrator is a standard Python package (configured entirely in
`pyproject.toml`), so its runtime dependency (**requests**) and build
dependency (**setuptools**) are fetched automatically by pip.


Installation
------------

Current distributions mark the system Python as externally managed (PEP 668)
and refuse system-wide `pip install`, so install ipam-migrator into a
virtualenv, or with pipx.

With [pipx](https://pipx.pypa.io/) (manages the virtualenv for you and puts
`ipam-migrator` on your `PATH`):

    pipx install .

Or into a virtualenv of your choice:

    python3 -m venv /opt/ipam-migrator
    /opt/ipam-migrator/bin/pip install .

The command is then `/opt/ipam-migrator/bin/ipam-migrator`; optionally link
it somewhere on your `PATH`:

    ln -s /opt/ipam-migrator/bin/ipam-migrator /usr/local/bin/

The tool can also be run as `python -m ipam_migrator`.

To upgrade, re-run the install command from an updated checkout
(`pipx install --force .` or `pip install --upgrade .`). To uninstall,
`pipx uninstall ipam-migrator`, or delete the virtualenv.


Development
-----------

Install in editable mode with the development tools:

    python3 -m venv .venv
    .venv/bin/pip install -e '.[dev]'

Run the tests (settings are in `pyproject.toml`; tests live in `tests/`):

    .venv/bin/pytest

Tests use in-memory fake phpIPAM and NetBox servers (`tests/conftest.py`),
so they need no network access. Tests for known bugs are marked
`xfail(strict=True)`: when a fix makes one pass, the run fails until the
marker is removed in the same change.

Lint (settings are in `pyproject.toml`):

    .venv/bin/pylint src/ipam_migrator

Build source and wheel distributions into `dist/`:

    .venv/bin/python -m build


phpIPAM Configuration
---------------------

1. Enable the phpIPAM API: Administration | phpIPAM settings | API = ON
2. Enable pretty links: Administration | phpIPAM settings | Prettify links = Yes
3. Ensure that Apache mod_rewrite is set up so that the pretty links work (`AllowOverride all`)
4. Add a phpIPAM API Key: Administration | API | Create API key
  * The App ID is used as a reference in the input endpoint URL, so set it
    to something short and relevant, e.g. `ipamexport`
  * Set App security to be `SSL with User token`
5. Ensure that http basic auth is disabled entirely for phpIPAM. If basic auth is configured in Apache, then ipam-migrator will not work.
6. Create a new username for API which has read access to all objects

Running
-------

Once ipam-migrator is installed and configured, it can be executed by simply running the `ipam-migrator` command if it is located in the `PATH` environment variable, or by running the executable directly if it is not.

The command `ipam-migrator --help` documents the optional arguments which can be used.

```
usage: ipam-migrator [-h] [-l FILE] [-ll LEVEL] [-iasv | -naisv]
                     [-oasv | -noasv]
                     INPUT-API-ENDPOINT,TYPE,AUTH-METHOD,KEY|TOKEN|USER,PASSWORD
                     [OUTPUT-API-ENDPOINT,TYPE,AUTH-METHOD,KEY|TOKEN|USER,PASSWORD]

Transfer IPAM information between two (possibly differing) systems

positional arguments:
  INPUT-API-ENDPOINT,TYPE,AUTH-METHOD,KEY|TOKEN|(USER,PASSWORD)
                        input database API endpoint, type, authentication
                        method and required information
  OUTPUT-API-ENDPOINT,TYPE,AUTH-METHOD,KEY|TOKEN|(USER,PASSWORD)
                        output database API endpoint, type, authentication
                        method and required information

optional arguments:
  -h, --help            show this help message and exit
  -l FILE, --log FILE   log output to FILE
  -ll LEVEL, --log-level LEVEL
                        use LEVEL as the logging level parameter
  -iasv, --input-api-ssl-verify
                        verify the input API endpoint SSL certificate
                        (default)
  -naisv, --no-input-api-ssl-verify
                        do NOT verify the input API endpoint SSL certificate
  -oasv, --output-api-ssl-verify
                        verify the output API endpoint SSL certificate
                        (default)
  -noasv, --no-output-api-ssl-verify
                        do NOT verify the output API endpoint SSL certificate
```

Specifying both an input and output API endpoint will migrate all data from the input to the output. Specifying just an input API endpoint will make ipam-migrator read all data from the input and output it to the logger, which is useful for verifying that the information being migrated to an output is correct before actually sending it.

ipam-migrator exits with status 0 on success, and 1 if reading or writing failed (the error is logged). Invalid command line arguments exit with status 2.

For input from phpIPAM, assuming that phpIPAM is installed at https://www.example.com/phpipam/, and the App ID configured in phpIPAM is set to be `ipamexport`, use the following values:
  * INPUT-API-ENDPOINT: https://www.example.com/phpipam/api/ipamexport/
  * TYPE: `phpipam`
  * AUTH-METHOD: `login`
  * USER: the username that you created for this application
  * PASSWORD: the password for this username

A sample command line to test this configuration with username `phpipamapi` might look like this:

```
ipam-migrator --log-level DEBUG https://www.example.com/phpipam/api/ipamexport,phpipam,login,phpipamapi,mysecur3passw0rd
```

Or to execute an import:

```
ipam-migrator --log-level DEBUG https://www.example.com/phpipam/api/ipamexport,phpipam,login,phpipamapi,mysecur3passw0rd https://www.example.com/netbox/api/,netbox,key,mynetboxapikey
```
