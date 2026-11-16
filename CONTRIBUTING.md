# Contributing and verification

[English](CONTRIBUTING.md) | [简体中文](CONTRIBUTING_cn.md)

Use Python 3.11+ and a virtual environment. Run from the repository root. In commands below, replace `python` with `.\.venv\Scripts\python.exe` on Windows or `./.venv/bin/python` on Linux/macOS unless the environment is activated.

## Local checks

```sh
python -m pip install -e '.[http,mcp,langgraph,identity,otel,adk,postgres,test,dev]'
python -m ruff check src tests demos
python -m ruff format --check src tests demos
python -m unittest discover -s tests -v
python -m demos.security_pipeline
python -m demos.security_attack --auto
python -m demos.security_attack --mode naive --auto
python -m pip check
python -m build
```

The root README's core-only installation runs the offline demos. Adapter tests skip when their optional dependencies are absent. The commands above enable adapter coverage; they still do not call Google Model Armor or a real IdP. Test fixtures sign JWTs locally and invoke the real ADK/OTel SDKs without model requests. Demos must remain outside `src/abloex` and packaged wheels.

## Optional integration tests

Set these variables only for a development environment you intend the tests to modify. PowerShell uses `$env:NAME = "value"`; bash/zsh uses `export NAME="value"`; Command Prompt uses `set NAME=value`.

| Variable | Enables | Resource behavior |
| --- | --- | --- |
| `ABLOEX_TEST_IMAGE` | Real Docker runner checks | Reviewed, locally available image pinned by SHA-256; tests create/remove their own containers |
| `ABLOEX_K8S_CONTEXT` | Local Kubernetes network qualification | Also needs pinned image and kubectl; creates/removes a uniquely labeled namespace; local cluster only |
| `ABLOEX_TEST_POSTGRES_DSN` | PostgreSQL concurrency checks | Dedicated disposable database; creates/drops unique `abloex_test_*` schemas |

Run `python -m unittest tests.test_postgres -v` for PostgreSQL. The test DB role must be allowed to create/drop its test schemas. Never point these tests at production. Do not put credentials in source files or commit them.

MicroVM tests exercise qualification contracts with mocks; they do not qualify real Kata hardware. Kubernetes NetworkPolicy tests do not constitute a Kubernetes execution runner. Hosted CI is configured in `.github/workflows/tests.yml`; inspect the actual GitHub run before claiming it passed.

## Changes and documentation

- Add regression tests for authorization, disclosure, replay, concurrency or recovery changes. Preserve no-blind-retry behavior.
- Keep default English documentation and matching `_cn.md` translations consistent. Distinguish implemented behavior, local tests and deployment assumptions.
- Use reason codes and metadata in security observations; avoid raw credentials, prompts and exception messages.
- Keep examples fictional and reproducible. Cite primary sources for external factual claims; do not describe a mock as a verified incident or a production security benchmark.
- State the concrete behavior changed and relevant validation in pull requests. Include dependency, schema or policy-version compatibility impacts.

## Before the first GitHub submission

Run the checks above and inspect the files selected for commit. Exclude `.venv`, `.abloex_data`, `.docs`, IDE settings, generated mock vaults, databases, keys, `.env` files, logs and build artifacts. `.gitignore` covers these paths, but cannot untrack files that were already committed elsewhere. Review the staged diff for credentials and personal data.

The wheel should contain `abloex` and distribution metadata, including the full Apache-2.0 license and NOTICE. A repository checkout is needed for examples. No remote URL, release tag, commit or publication is created by these instructions.
