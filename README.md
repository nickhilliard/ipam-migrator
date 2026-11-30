ipam-migrator
=============

IPAM data migration tool for between phpIPAM and NetBox. Currently supports reading from phpIPAM and writing to NetBox.

Reading from NetBox isn't supported, and writing to phpIPAM isn't implemented: `--input-type netbox` and `--output-type phpipam` are rejected.


Prerequisites
-------------

* **Python**, version **3.9** or later (tested on 3.9 to 3.14), including
  the `venv` module (on Debian/Ubuntu: `apt install python3-venv`)
* **phpIPAM**, version **1.3** or later, to read from

ipam-migrator is a standard Python package (configured entirely in
`pyproject.toml`), so its runtime dependency (**requests** 2.32.4 or later)
and build dependency (**setuptools**) are fetched automatically by pip.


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

### Changelog and releases

`CHANGELOG.md` is generated from the git history with
[git-cliff](https://git-cliff.org/) (configured in `cliff.toml`), in the
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format, so don't
edit it by hand. Versions are git tags named `vX.Y.Z`, following
[Semantic Versioning](https://semver.org/). The first release is
0.1.0: the commit that first packaged ipam-migrator with `pyproject.toml`
(which still said version 1.0.0 there). The changelog needs its tag:

    git tag -a v0.1.0 48712068bef4aa0e861a6ef7a73923022f5d8a29 -m "ipam-migrator 0.1.0"

Each commit is listed by its subject line, in a section chosen by the
subject's first word: "Add ..." is Added, "Fix ..." (also "Handle",
"Don't", ...) is Fixed, "Remove ..." is Removed, "Deprecate ..." is
Deprecated, and anything else is Changed. So write subjects as a short
sentence describing the change for users. A `Changelog:` trailer in the
commit message chooses the section instead (`added`, `changed`,
`deprecated`, `removed`, `fixed` or `security`), or leaves the commit
out (`skip`), e.g. for changes that only affect the tests:

    Changelog: skip

Update the changelog with the unreleased changes:

    .venv/bin/git-cliff -o CHANGELOG.md

To release version X.Y.Z, set it in `pyproject.toml`, then turn the
unreleased changes into that version, commit, and tag the commit:

    .venv/bin/git-cliff --tag vX.Y.Z -o CHANGELOG.md
    git commit -am "Release X.Y.Z"
    git tag -a vX.Y.Z -m "ipam-migrator X.Y.Z"

These commands work the same in a GitHub workflow, e.g. with
[git-cliff-action](https://github.com/orhun/git-cliff-action).


phpIPAM Configuration
---------------------

ipam-migrator needs phpIPAM 1.3 or later, and is tested with phpIPAM 1.9.2.
The phpIPAM API doesn't give its version, so ipam-migrator reads VLANs and
VRFs first: listing all VLANs was added in phpIPAM 1.3, and if it fails
that way, ipam-migrator stops with an error before reading anything else.

1. Enable the phpIPAM API: Administration | phpIPAM settings | API = ON
2. Enable pretty links: Administration | phpIPAM settings | Prettify links = Yes
3. Ensure that Apache mod_rewrite is set up so that the pretty links work (`AllowOverride all`)
4. Add a phpIPAM API Key: Administration | API | Create API key
  * The App ID is used as a reference in the input endpoint URL, so set it
    to something short and relevant, e.g. `ipamexport`
  * Set App security to be `SSL with User token`
5. Ensure that http basic auth is disabled entirely for phpIPAM. If basic auth is configured in
   your web server for phpIPAM, then ipam-migrator will not work.
6. Create a new username for API which has read access to all objects

NetBox Configuration
--------------------

Create an API token for ipam-migrator in NetBox (in the user menu, under
API Tokens), with "Write enabled" set, for a user with these permissions
(in NetBox, an object permission for each line, under Admin |
Permissions):

* view, add and change: IPAM VRFs, VLAN groups, VLANs, prefixes and IP
  addresses
* view, add and change: Extras custom fields (or only view, if an
  administrator creates the custom fields below)
* delete: the same IPAM object types, only to use `--prune`

ipam-migrator keeps phpIPAM data that NetBox has no field for in NetBox
custom fields, and creates them if they are missing, shown in a "phpIPAM"
group, and not editable in the NetBox UI:

| Custom field      | Type    | Object types                                      |
|-------------------|---------|---------------------------------------------------|
| `phpipam_id`      | Integer | VRF, VLAN group, VLAN, prefix, IP address         |
| `phpipam_section` | Text    | prefix                                            |
| `phpipam_tag`     | Text    | IP address                                        |
| `phpipam_mac`     | Text    | IP address                                        |
| `phpipam_owner`   | Text    | IP address                                        |
| `phpipam_gateway` | Boolean | IP address                                        |

`phpipam_id` is the ID of the phpIPAM object each NetBox object was
written from: it is how a re-run finds the objects it wrote (see
[Running again](#running-again)). An administrator can create the custom
fields instead (Customization | Custom Fields | Add, with those names,
types and object types, filter logic Exact, and UI editable No). If one is
missing, and the token can't create it, ipam-migrator stops before writing
anything, with an error that says so.

NetBox 4.5 and later create v2 tokens, which look like
`nbt_<key>.<token>`: use the whole value, including `nbt_` and the key, as
the output secret. ipam-migrator sends v2 tokens as `Bearer` tokens, and
older (v1) tokens as `Token` tokens. NetBox deprecated v1 tokens in 4.5,
and plans to remove them in NetBox 5.0, so create a v2 token if your
NetBox supports them.

Ensure that http basic auth is disabled entirely for NetBox. If basic auth is configured in
your web server for NetBox, then ipam-migrator will not work. For NetBox on
Apache, you can do this with the following (assuming that the API handle is
at /netbox/api):

```
<Location /netbox/api/>
    Require all granted
</Location>
```

Note that the same trick doesn't work with phpIPAM, which has a complex URI
rewriting mechanism.

Running
-------

Once ipam-migrator is installed and configured, it can be executed by simply running the `ipam-migrator` command if it is located in the `PATH` environment variable, or by running the executable directly if it is not.

Each endpoint is configured with its own options: `--input-*` for the database to read, and `--output-*` for the database to write to. `ipam-migrator --help` documents them:

```
usage: ipam-migrator [-h] [--input-type {phpipam}] [--input-url URL]
                     [--input-user USER] [--input-secret SECRET]
                     [--input-verify-tls | --no-input-verify-tls]
                     [--input-ca-bundle FILE] [--input-timeout SECONDS]
                     [--input-cert FILE] [--output-type {netbox}]
                     [--output-url URL] [--output-user USER]
                     [--output-secret SECRET]
                     [--output-verify-tls | --no-output-verify-tls]
                     [--output-ca-bundle FILE] [--output-timeout SECONDS]
                     [--output-cert FILE] [--dry-run] [--prune] [-l FILE]
                     [-ll LEVEL]

Transfer IPAM information between two (possibly differing) systems. Reads the
input database, and writes it to the output database.

options:
  -h, --help            show this help message and exit
  --dry-run             read and log the input database, and don't write
                        anything
  --prune               delete output objects that an earlier migration wrote,
                        and that are no longer in the input
  -l, --log FILE        log output to FILE
  -ll, --log-level LEVEL
                        use LEVEL as the logging level (default: INFO)

input endpoint:
  required

  --input-type {phpipam}
                        input backend type
  --input-url URL       input API endpoint URL
  --input-user USER     input user name (phpipam only)
  --input-secret SECRET
                        input password (phpipam) or API token (netbox);
                        default: $IPAM_MIGRATOR_INPUT_SECRET
  --input-verify-tls, --no-input-verify-tls
                        verify the input endpoint's TLS certificate
  --input-ca-bundle FILE
                        verify the input endpoint's TLS certificate with the
                        CA certificates in FILE (PEM), or in a directory of
                        hashed CA certificates, instead of the default CAs
  --input-timeout SECONDS
                        wait at most SECONDS for the input endpoint to accept
                        a connection, and then between bytes of each response
                        (default: 60)
  --input-cert FILE     present the TLS client certificate in FILE to the
                        input endpoint: a PEM file with the certificate and
                        its unencrypted private key

output endpoint:
  required, unless --dry-run is given

  --output-type {netbox}
                        output backend type
  --output-url URL      output API endpoint URL
  --output-user USER    output user name (phpipam only)
  --output-secret SECRET
                        output password (phpipam) or API token (netbox);
                        default: $IPAM_MIGRATOR_OUTPUT_SECRET
  --output-verify-tls, --no-output-verify-tls
                        verify the output endpoint's TLS certificate
  --output-ca-bundle FILE
                        verify the output endpoint's TLS certificate with the
                        CA certificates in FILE (PEM), or in a directory of
                        hashed CA certificates, instead of the default CAs
  --output-timeout SECONDS
                        wait at most SECONDS for the output endpoint to accept
                        a connection, and then between bytes of each response
                        (default: 60)
  --output-cert FILE    present the TLS client certificate in FILE to the
                        output endpoint: a PEM file with the certificate and
                        its unencrypted private key

The secret (password or API token) for an endpoint can also be set in the
environment variable IPAM_MIGRATOR_INPUT_SECRET or
IPAM_MIGRATOR_OUTPUT_SECRET. --input-secret and --output-secret take
precedence over these.
```

The endpoint options are:
  * `--input-type`: the input backend type, `phpipam`
  * `--output-type`: the output backend type, `netbox`
  * `--input-url` / `--output-url`: the API endpoint URL
  * `--input-user` / `--output-user`: the user name, for phpIPAM only
  * `--input-secret` / `--output-secret`: the password (phpIPAM) or API token (NetBox, see [NetBox Configuration](#netbox-configuration))
  * `--no-input-verify-tls` / `--no-output-verify-tls`: don't verify the endpoint's TLS certificate
  * `--input-ca-bundle` / `--output-ca-bundle`: verify the endpoint's TLS certificate with the CA certificates in this PEM file (or directory of hashed CA certificates), instead of the default CAs, e.g. for a server with a certificate from a private CA
  * `--input-cert` / `--output-cert`: present the TLS client certificate in this file to the endpoint, for servers that require one (mutual TLS). The file is PEM, and holds the certificate followed by its unencrypted private key, e.g. `cat client.crt client.key > client.pem`
  * `--input-timeout` / `--output-timeout`: how many seconds to wait for the endpoint to accept a connection, and then between bytes of each response, before giving up (default: 60)

The CA bundle and client certificate files are checked before connecting.

Without `--dry-run`, all data is read from the input and written to the output, and the output options are required. With `--dry-run`, the input is read and logged, and nothing is written, which is useful for checking what would be migrated before actually sending it. Output options given with `--dry-run` are still checked, so `--dry-run` can be added to a full command line.

ipam-migrator exits with status 0 on success, and 1 if reading or writing failed (the error is logged). Invalid command line arguments exit with status 2.

If NetBox rejects an object (e.g. because some of its data isn't valid in NetBox), the error is logged, the object is skipped, and the rest of the data is still written; ipam-migrator then exits with status 1. Objects in a skipped VRF or VLAN group are skipped too, and prefixes in a skipped VLAN are written without it. Once the cause is fixed, running ipam-migrator again updates the objects it already wrote and adds the missing ones.

### Running again

ipam-migrator can be run again to bring NetBox up to date with phpIPAM: it adds new objects, and updates existing objects that differ from phpIPAM. Each NetBox object is found by the phpIPAM ID in its `phpipam_id` custom field, so changes that alter what identifies an object in NetBox (a VRF's RD, an L2 domain's name, a subnet's VRF or size) update the same NetBox object, instead of adding another one. An object without a phpIPAM ID (written by an earlier version of ipam-migrator, or added in NetBox) is found by its RD, VID and group, prefix and VRF, or address and VRF, as before, and gets the ID.

Objects that are already up to date aren't written, so a re-run doesn't trigger NetBox event rules (e.g. webhooks) for them. Text is written, and compared, the way NetBox stores it: without whitespace at either end, and with DNS names in lowercase. The log shows how many objects of each type were written, and how many were unchanged.

NetBox objects with a phpIPAM ID that is no longer in phpIPAM (e.g. a deleted address) are logged as warnings ("... is no longer in the input"). With `--prune`, they are deleted instead: IP addresses first, then prefixes, VLANs, VLAN groups and VRFs. NetBox objects without a phpIPAM ID are never deleted; if NetBox won't delete an object (e.g. a VRF that still has other prefixes), the error is logged, and ipam-migrator exits with status 1. Use one NetBox for one phpIPAM: objects with phpIPAM IDs from another phpIPAM would be taken as deleted. Duplicates written by versions before phpIPAM IDs were kept have no ID, so they aren't found: delete them in NetBox.

### What is migrated

| phpIPAM                              | NetBox                                                    |
|--------------------------------------|-----------------------------------------------------------|
| L2 domain (except the default)       | VLAN group                                                |
| VLAN                                 | VLAN, in the VLAN group of its L2 domain                  |
| VRF                                  | VRF                                                       |
| subnet                               | prefix, in its VRF, with its VLAN                         |
| subnet with nested subnets           | prefix with status Container                              |
| subnet "Is pool"                     | prefix "Is a pool"                                        |
| subnet "Mark as full"                | prefix "Mark utilized"                                    |
| subnet's section                     | prefix custom field `phpipam_section`                     |
| address                              | IP address, with its subnet's mask and VRF                |
| address hostname                     | IP address DNS name (see below)                           |
| address note                         | IP address comments                                       |
| address tag Used, Reserved, DHCP, Offline | IP address status Active, Reserved, DHCP, Deprecated (other tags: Active); the tag is kept in `phpipam_tag` |
| address MAC, owner, "is gateway"     | IP address custom fields `phpipam_mac`, `phpipam_owner`, `phpipam_gateway` |

Folders aren't migrated (their subnets are). Not migrated either: sections
themselves, customers, locations, devices and ports, nameservers, NAT,
circuits, scanning and DNS settings, and phpIPAM's own custom fields.

phpIPAM's hostname field is free text, but NetBox only accepts a valid DNS name as the DNS name of an address. An address whose hostname isn't one (e.g. `John's laptop`) is written without a DNS name, with `Hostname: ...` added to its comments, and a warning is logged.

phpIPAM accepts VLAN numbers NetBox doesn't: 0, and up to its "Highest VLAN number" setting (4096 by default), where NetBox accepts 1 to 4094. These VLANs are skipped, with a warning, and their prefixes are written without a VLAN. `--dry-run` lists them ("would be skipped: ...").

Some phpIPAM text fields can be longer than NetBox allows: descriptions (NetBox allows 200 characters) and VLAN names (NetBox allows 64). Text that is too long is shortened to fit, ending with `...`, and a warning is logged. The full text is added to the object's comments (`Description: ...`, `Name: ...`), except for L2 domain descriptions, as older NetBox versions have no comments for VLAN groups: the warning shows the full text instead. ipam-migrator only writes the comments of a VRF, VLAN or prefix when it has text to put there, so comments added to them in NetBox are otherwise kept.

For input from phpIPAM, assuming that phpIPAM is installed at https://www.example.com/phpipam/, and the App ID configured in phpIPAM is set to be `ipamexport`, use:
  * `--input-type phpipam`
  * `--input-url https://www.example.com/phpipam/api/ipamexport/`
  * `--input-user`: the username that you created for this application
  * `--input-secret`: the password for this username

A sample command line to test this configuration with username `phpipamapi` might look like this:

```
ipam-migrator --log-level DEBUG --dry-run \
  --input-type phpipam --input-url https://www.example.com/phpipam/api/ipamexport \
  --input-user phpipamapi --input-secret mysecur3passw0rd
```

Or to execute an import:

```
ipam-migrator --log-level DEBUG \
  --input-type phpipam --input-url https://www.example.com/phpipam/api/ipamexport \
  --input-user phpipamapi --input-secret mysecur3passw0rd \
  --output-type netbox --output-url https://www.example.com/netbox/api \
  --output-secret mynetboxapitoken
```

A secret that starts with `-` has to be given with an equals sign, e.g. `--input-secret=-secret`.

### Keeping secrets off the command line

Passwords and API tokens on the command line can be seen by other users in the process list, and end up in shell history. To avoid that, leave out `--input-secret` and `--output-secret`, and set the environment variables `IPAM_MIGRATOR_INPUT_SECRET` and `IPAM_MIGRATOR_OUTPUT_SECRET` instead, for example by reading them without echoing them:

```
read -rs IPAM_MIGRATOR_INPUT_SECRET && export IPAM_MIGRATOR_INPUT_SECRET
read -rs IPAM_MIGRATOR_OUTPUT_SECRET && export IPAM_MIGRATOR_OUTPUT_SECRET
ipam-migrator \
  --input-type phpipam --input-url https://www.example.com/phpipam/api/ipamexport \
  --input-user phpipamapi \
  --output-type netbox --output-url https://www.example.com/netbox/api
```

`--input-secret` and `--output-secret` take precedence over the environment variables.

### Overlapping address space

phpIPAM allows the same subnet more than once outside a VRF, e.g. in
different sections (such as one section per customer), and the same
address in more than one subnet. NetBox doesn't: within a VRF (and in the
global table, by default), a prefix or an IP address exists only once, so
these would be merged into one NetBox object, keeping the data of only one
of them.

Similarly, phpIPAM allows more than one VRF with the same route
distinguisher, but in NetBox a VRF's RD is unique, so these VRFs (and
their prefixes and addresses) would be merged into one NetBox VRF. And
phpIPAM can have more than one VLAN with the same number in the same L2
domain (with "VLAN duplicate" enabled in its settings, or added through
its API), which would be merged into one NetBox VLAN (L2 domains become
NetBox VLAN groups).

So before writing anything, ipam-migrator checks the input for VRFs with
the same RD, VLANs with the same number in the same L2 domain, prefixes
with the same prefix in the same VRF, and IP addresses with the same
address in the same VRF. If it finds any, it logs each one as an error,
with the phpIPAM IDs of the VRFs, VLANs, subnets or addresses involved
(and their names, sections or subnets, and descriptions), writes nothing,
and exits with status 1. `--dry-run` does the same check, so run it first to get the
list:

    ... [ERROR] would be merged: prefix 10.0.0.0/24 in the global table: 2 input prefixes: ID 10 (section 1) 'Customer A LAN'; ID 20 (section 2) 'Customer B LAN'

Fix these in phpIPAM, so that phpIPAM stays the source of truth:

1. Enable VRFs in phpIPAM (Administration | phpIPAM settings), if they
   aren't already.
2. For each set of subnets that reuse the same address space (e.g. each
   customer's section), create a VRF in phpIPAM, with its route
   distinguisher if it has one, and set it as the VRF of each of those
   subnets. Their IP addresses are migrated into the same VRF (IP
   addresses take the VRF of their subnet).
3. For VRFs with the same RD, correct the RD of the wrong ones, or, if
   they really are the same VRF, move the subnets of all but one of them
   into that one, and delete the others.
4. For VLANs with the same number in the same L2 domain, delete the
   duplicates, or move them to another L2 domain (create one for each
   separate layer 2 network that reuses VLAN numbers, e.g. each site).
5. For the same address in more than one subnet in the same VRF (e.g. in
   a subnet and a subnet nested in it), remove the duplicate address.
6. Run ipam-migrator with `--dry-run` again, until it finds nothing to
   merge.

### Upgrading from the ENDPOINT,TYPE,AUTH-METHOD,... arguments

Earlier versions took each endpoint as one argument, `ENDPOINT,TYPE,AUTH-METHOD,KEY|TOKEN|USER,PASSWORD`, and used `-iasv`, `-naisv`, `-oasv` and `-noasv` for SSL verification. These were replaced by the options above; the authentication method is no longer needed, as it follows from the backend type. Running ipam-migrator with the old arguments fails, with an error that shows the equivalent options. Reading the input without an output now needs `--dry-run`.
