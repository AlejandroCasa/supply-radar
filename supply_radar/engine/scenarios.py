"""Built-in, fully offline demo scenarios for SupplyRadar."""

from __future__ import annotations

from dataclasses import dataclass

from supply_radar.engine.models import InputFormat


@dataclass(frozen=True, slots=True)
class Scenario:
    """A realistic supply-chain input bundled with descriptive metadata."""

    id: str
    title: str
    description: str
    input_format: InputFormat
    filename: str
    highlights: tuple[str, ...]
    content: str


# Demo lockfiles carry synthetic placeholder digests so each story stays focused
# on its highlighted risk instead of raising missing-integrity lockfile signals.
_DEMO_SHA256 = "sha256:" + "0" * 64
_DEMO_SRI = "sha512-" + "A" * 86 + "=="
_PYPI = (
    'source = { registry = "https://pypi.org/simple" }\n'
    'wheels = [{ url = "https://files.pythonhosted.org/packages/demo/'
    f'demo-py3-none-any.whl", hash = "{_DEMO_SHA256}" }}]'
)

_AI_SLOPSQUATTING_UV_LOCK = f"""\
version = 1
revision = 2
requires-python = ">=3.12"

[[package]]
name = "annotated-types"
version = "0.7.0"
{_PYPI}

[[package]]
name = "anyio"
version = "4.6.2.post1"
{_PYPI}
dependencies = [
    {{ name = "idna" }},
    {{ name = "sniffio" }},
]

[[package]]
name = "certifi"
version = "2024.8.30"
{_PYPI}

[[package]]
name = "charset-normalizer"
version = "3.4.0"
{_PYPI}

[[package]]
name = "fastapi"
version = "0.115.4"
{_PYPI}
dependencies = [
    {{ name = "pydantic" }},
    {{ name = "starlette" }},
    {{ name = "typing-extensions" }},
]

[[package]]
name = "fastapi-jwt-helper"
version = "0.3.1"
{_PYPI}
dependencies = [
    {{ name = "fastapi" }},
    {{ name = "pyjwt" }},
    {{ name = "reqeusts" }},
]

[[package]]
name = "h11"
version = "0.14.0"
{_PYPI}

[[package]]
name = "httpcore"
version = "1.0.6"
{_PYPI}
dependencies = [
    {{ name = "certifi" }},
    {{ name = "h11" }},
]

[[package]]
name = "httpx"
version = "0.27.2"
{_PYPI}
dependencies = [
    {{ name = "anyio" }},
    {{ name = "certifi" }},
    {{ name = "httpcore" }},
    {{ name = "idna" }},
    {{ name = "sniffio" }},
]

[[package]]
name = "idna"
version = "3.10"
{_PYPI}

[[package]]
name = "payments-api"
version = "1.4.0"
source = {{ editable = "." }}
dependencies = [
    {{ name = "fastapi" }},
    {{ name = "fastapi-jwt-helper" }},
    {{ name = "httpx" }},
    {{ name = "reqeusts" }},
]

[package.dev-dependencies]
dev = [
    {{ name = "pytest" }},
]

[[package]]
name = "pluggy"
version = "1.5.0"
{_PYPI}

[[package]]
name = "pydantic"
version = "2.9.2"
{_PYPI}
dependencies = [
    {{ name = "annotated-types" }},
    {{ name = "pydantic-core" }},
    {{ name = "typing-extensions" }},
]

[[package]]
name = "pydantic-core"
version = "2.23.4"
{_PYPI}
dependencies = [
    {{ name = "typing-extensions" }},
]

[[package]]
name = "pyjwt"
version = "2.9.0"
{_PYPI}

[[package]]
name = "pytest"
version = "8.3.3"
{_PYPI}
dependencies = [
    {{ name = "iniconfig" }},
    {{ name = "packaging" }},
    {{ name = "pluggy" }},
]

[[package]]
name = "iniconfig"
version = "2.0.0"
{_PYPI}

[[package]]
name = "packaging"
version = "24.2"
{_PYPI}

[[package]]
name = "reqeusts"
version = "2.31.1"
{_PYPI}
dependencies = [
    {{ name = "certifi" }},
    {{ name = "charset-normalizer" }},
    {{ name = "idna" }},
    {{ name = "urllib3" }},
]

[[package]]
name = "sniffio"
version = "1.3.1"
{_PYPI}

[[package]]
name = "starlette"
version = "0.41.2"
{_PYPI}
dependencies = [
    {{ name = "anyio" }},
]

[[package]]
name = "typing-extensions"
version = "4.12.2"
{_PYPI}

[[package]]
name = "urllib3"
version = "2.2.3"
{_PYPI}
"""

_NPM_TRANSITIVE_PACKAGE_LOCK = """\
{
  "name": "checkout-web",
  "version": "3.2.0",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "checkout-web",
      "version": "3.2.0",
      "license": "UNLICENSED",
      "dependencies": {
        "express": "4.17.1",
        "portfinder": "^1.0.28"
      },
      "devDependencies": {
        "handlebars": "^4.7.6"
      }
    },
    "node_modules/async": {
      "version": "2.6.3",
      "resolved": "https://registry.npmjs.org/async/-/async-2.6.3.tgz",
      "integrity": "@DEMO_SRI@",
      "license": "MIT",
      "dependencies": { "lodash": "^4.17.14" }
    },
    "node_modules/body-parser": {
      "version": "1.19.0",
      "resolved": "https://registry.npmjs.org/body-parser/-/body-parser-1.19.0.tgz",
      "integrity": "@DEMO_SRI@",
      "license": "MIT",
      "dependencies": { "debug": "2.6.9", "qs": "6.7.0" }
    },
    "node_modules/debug": {
      "version": "2.6.9",
      "resolved": "https://registry.npmjs.org/debug/-/debug-2.6.9.tgz",
      "integrity": "@DEMO_SRI@",
      "license": "MIT",
      "dependencies": { "ms": "2.0.0" }
    },
    "node_modules/express": {
      "version": "4.17.1",
      "resolved": "https://registry.npmjs.org/express/-/express-4.17.1.tgz",
      "integrity": "@DEMO_SRI@",
      "license": "MIT",
      "dependencies": { "body-parser": "1.19.0", "debug": "2.6.9", "qs": "6.7.0" }
    },
    "node_modules/handlebars": {
      "version": "4.7.6",
      "resolved": "https://registry.npmjs.org/handlebars/-/handlebars-4.7.6.tgz",
      "integrity": "@DEMO_SRI@",
      "dev": true,
      "license": "MIT",
      "dependencies": {
        "minimist": "^1.2.5",
        "neo-async": "^2.6.0",
        "source-map": "^0.6.1",
        "wordwrap": "^1.0.0"
      }
    },
    "node_modules/lodash": {
      "version": "4.17.15",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz",
      "integrity": "@DEMO_SRI@",
      "license": "MIT"
    },
    "node_modules/minimist": {
      "version": "1.2.5",
      "resolved": "https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz",
      "integrity": "@DEMO_SRI@",
      "license": "MIT"
    },
    "node_modules/mkdirp": {
      "version": "0.5.5",
      "resolved": "https://registry.npmjs.org/mkdirp/-/mkdirp-0.5.5.tgz",
      "integrity": "@DEMO_SRI@",
      "license": "MIT",
      "dependencies": { "minimist": "^1.2.5" }
    },
    "node_modules/ms": {
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/ms/-/ms-2.0.0.tgz",
      "integrity": "@DEMO_SRI@",
      "license": "MIT"
    },
    "node_modules/neo-async": {
      "version": "2.6.2",
      "resolved": "https://registry.npmjs.org/neo-async/-/neo-async-2.6.2.tgz",
      "integrity": "@DEMO_SRI@",
      "dev": true,
      "license": "MIT"
    },
    "node_modules/portfinder": {
      "version": "1.0.28",
      "resolved": "https://registry.npmjs.org/portfinder/-/portfinder-1.0.28.tgz",
      "integrity": "@DEMO_SRI@",
      "license": "MIT",
      "dependencies": { "async": "^2.6.2", "debug": "^3.1.1", "mkdirp": "^0.5.5" }
    },
    "node_modules/portfinder/node_modules/debug": {
      "version": "3.2.7",
      "resolved": "https://registry.npmjs.org/debug/-/debug-3.2.7.tgz",
      "integrity": "@DEMO_SRI@",
      "license": "MIT",
      "dependencies": { "ms": "^2.1.1" }
    },
    "node_modules/portfinder/node_modules/ms": {
      "version": "2.1.3",
      "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz",
      "integrity": "@DEMO_SRI@",
      "license": "MIT"
    },
    "node_modules/qs": {
      "version": "6.7.0",
      "resolved": "https://registry.npmjs.org/qs/-/qs-6.7.0.tgz",
      "integrity": "@DEMO_SRI@",
      "license": "BSD-3-Clause"
    },
    "node_modules/source-map": {
      "version": "0.6.1",
      "resolved": "https://registry.npmjs.org/source-map/-/source-map-0.6.1.tgz",
      "integrity": "@DEMO_SRI@",
      "dev": true,
      "license": "BSD-3-Clause"
    },
    "node_modules/wordwrap": {
      "version": "1.0.0",
      "resolved": "https://registry.npmjs.org/wordwrap/-/wordwrap-1.0.0.tgz",
      "integrity": "@DEMO_SRI@",
      "dev": true,
      "license": "MIT"
    }
  }
}
""".replace("@DEMO_SRI@", _DEMO_SRI)

_UNPINNED_COPYLEFT_SBOM = """\
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
  "version": 1,
  "metadata": {
    "timestamp": "2026-12-14T00:30:00Z",
    "component": {
      "bom-ref": "ledger-worker",
      "type": "container",
      "name": "ledger-worker",
      "version": "2.8.0",
      "licenses": [{ "license": { "id": "Apache-2.0" } }]
    }
  },
  "components": [
    {
      "bom-ref": "pkg:docker/library/python@latest",
      "type": "container",
      "name": "python",
      "version": "latest",
      "purl": "pkg:docker/library/python@latest",
      "licenses": [{ "license": { "id": "PSF-2.0" } }]
    },
    {
      "bom-ref": "pkg:deb/debian/bash@5.2.15-2",
      "type": "library",
      "name": "bash",
      "version": "5.2.15-2",
      "purl": "pkg:deb/debian/bash@5.2.15-2",
      "licenses": [{ "license": { "id": "GPL-3.0-only" } }]
    },
    {
      "bom-ref": "pkg:deb/debian/libc6@2.36-9",
      "type": "library",
      "name": "libc6",
      "version": "2.36-9",
      "purl": "pkg:deb/debian/libc6@2.36-9",
      "licenses": [{ "license": { "id": "LGPL-2.1-only" } }]
    },
    {
      "bom-ref": "pkg:pypi/celery@5.4.0",
      "type": "library",
      "name": "celery",
      "version": "5.4.0",
      "purl": "pkg:pypi/celery@5.4.0",
      "licenses": [{ "license": { "id": "BSD-3-Clause" } }]
    },
    {
      "bom-ref": "pkg:pypi/kombu@5.4.2",
      "type": "library",
      "name": "kombu",
      "version": "5.4.2",
      "purl": "pkg:pypi/kombu@5.4.2",
      "licenses": [{ "license": { "id": "BSD-3-Clause" } }]
    },
    {
      "bom-ref": "pkg:pypi/pymupdf@1.24.10",
      "type": "library",
      "name": "pymupdf",
      "version": "1.24.10",
      "purl": "pkg:pypi/pymupdf@1.24.10",
      "licenses": [{ "license": { "id": "AGPL-3.0-only" } }]
    },
    {
      "bom-ref": "pkg:pypi/invoice-renderer@0.9.0",
      "type": "library",
      "name": "invoice-renderer",
      "version": "0.9.0",
      "purl": "pkg:pypi/invoice-renderer@0.9.0",
      "licenses": [{ "license": { "name": "Proprietary" } }]
    },
    {
      "bom-ref": "pkg:github/acme/ledger-rules@main",
      "type": "library",
      "name": "ledger-rules",
      "version": "main",
      "purl": "pkg:github/acme/ledger-rules@main"
    },
    {
      "bom-ref": "pkg:pypi/readline-shim",
      "type": "library",
      "name": "readline-shim",
      "purl": "pkg:pypi/readline-shim",
      "licenses": [{ "expression": "GPL-3.0-only OR LicenseRef-Commercial" }]
    }
  ],
  "dependencies": [
    {
      "ref": "ledger-worker",
      "dependsOn": [
        "pkg:docker/library/python@latest",
        "pkg:pypi/celery@5.4.0",
        "pkg:pypi/invoice-renderer@0.9.0",
        "pkg:github/acme/ledger-rules@main"
      ]
    },
    {
      "ref": "pkg:docker/library/python@latest",
      "dependsOn": ["pkg:deb/debian/bash@5.2.15-2", "pkg:deb/debian/libc6@2.36-9"]
    },
    {
      "ref": "pkg:deb/debian/bash@5.2.15-2",
      "dependsOn": ["pkg:deb/debian/libc6@2.36-9"]
    },
    { "ref": "pkg:pypi/celery@5.4.0", "dependsOn": ["pkg:pypi/kombu@5.4.2"] },
    {
      "ref": "pkg:pypi/invoice-renderer@0.9.0",
      "dependsOn": ["pkg:pypi/pymupdf@1.24.10", "pkg:pypi/readline-shim"]
    },
    {
      "ref": "pkg:github/acme/ledger-rules@main",
      "dependsOn": ["pkg:pypi/invoice-renderer@0.9.0"]
    }
  ]
}
"""

SCENARIOS: tuple[Scenario, ...] = (
    Scenario(
        id="ai-slopsquatting-python",
        title="AI slopsquatting in a FastAPI payments service",
        description=(
            "An AI coding assistant suggested 'fastapi-jwt-helper', a "
            "hallucinated package that drags in the typosquatted 'reqeusts' "
            "distribution, which the service also imports directly."
        ),
        input_format=InputFormat.UV_LOCK,
        filename="uv.lock",
        highlights=(
            "Typosquat 'reqeusts' reachable directly and transitively",
            "Hallucinated 'fastapi-jwt-helper' wraps a legitimate framework",
            "Shared hubs: anyio, certifi, idna, typing-extensions",
        ),
        content=_AI_SLOPSQUATTING_UV_LOCK,
    ),
    Scenario(
        id="npm-transitive-pollution",
        title="Deep transitive pollution in an npm checkout frontend",
        description=(
            "A lockfile v3 tree where 'portfinder' silently pulls vulnerable "
            "'lodash@4.17.15' and 'minimist@1.2.5' (prototype pollution) through "
            "'async' and 'mkdirp', alongside nested duplicate 'debug' versions."
        ),
        input_format=InputFormat.PACKAGE_LOCK,
        filename="package-lock.json",
        highlights=(
            "root -> portfinder -> async -> lodash@4.17.15",
            "root -> portfinder -> mkdirp -> minimist@1.2.5",
            "Nested node_modules resolution for debug@3.2.7",
        ),
        content=_NPM_TRANSITIVE_PACKAGE_LOCK,
    ),
    Scenario(
        id="unpinned-docker-copyleft",
        title="Unpinned container base and copyleft license drift",
        description=(
            "A CycloneDX 1.5 SBOM for a worker image built on the mutable "
            "'python:latest' tag and a git branch reference, with AGPL-3.0 and "
            "GPL-3.0 components leaking into a proprietary rendering module."
        ),
        input_format=InputFormat.CYCLONEDX_JSON,
        filename="ledger-worker.cdx.json",
        highlights=(
            "Mutable references: python@latest and ledger-rules@main",
            "AGPL-3.0-only pymupdf under a proprietary module",
            "GPL-3.0-only bash in the base image layer",
        ),
        content=_UNPINNED_COPYLEFT_SBOM,
    ),
)

_BY_ID = {scenario.id: scenario for scenario in SCENARIOS}


def get_scenario(scenario_id: str) -> Scenario | None:
    """Return a built-in scenario by id, or ``None`` when unknown."""
    return _BY_ID.get(scenario_id)
