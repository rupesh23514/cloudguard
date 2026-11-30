# Adding a rule

A rule is one Python file plus its tests. You do not need to touch the CLI,
the orchestrator, or any registry: rules register themselves.

## 1. Pick an ID

Use `CG-<SERVICE>-<NNN>`, taking the next free number for the service
(`cloudguard rules list` shows what exists). IDs are permanent: once released,
an ID is never changed or reused.

## 2. Check the data you need is collected

Rules never call AWS. Look at the collector for your service in
`src/cloudguard/collectors/` and the resource shapes in
[architecture.md](architecture.md#normalized-resource-shapes).

- **The data is already there:** go to step 3.
- **A field is missing:** add it to the collector's normalized dictionary.
  Use only `Describe*`, `List*` or `Get*` calls, handle pagination with
  `get_paginator`, and turn `ClientError` into a `CollectionError` (see
  `client_error_to_collection_error` in `collectors/base.py`).
- **A new service:** create a `Collector` subclass with `service` and
  `is_global`, and add it to `COLLECTORS` in `collectors/__init__.py`.

Add any new IAM permission to [iam-policy.md](iam-policy.md).

## 3. Write the rule

Create `src/cloudguard/rules/<service>/<topic>.py`. The package must have an
`__init__.py`; any module under `cloudguard.rules` is imported automatically.

```python
from typing import Any, ClassVar

from cloudguard.models import Finding, Severity, Status
from cloudguard.rules.base import Rule
from cloudguard.rules.registry import register_rule


@register_rule
class RDSStorageEncryptionRule(Rule):
    """Detect RDS instances without storage encryption."""

    rule_id: ClassVar[str] = "CG-RDS-002"
    title: ClassVar[str] = "RDS instance storage not encrypted"
    severity: ClassVar[Severity] = Severity.HIGH
    service: ClassVar[str] = "rds"

    description: ClassVar[str] = (
        "Checks whether RDS DB instances have storage encryption enabled."
    )
    remediation: ClassVar[str] = (
        "Encryption cannot be enabled in place. Snapshot the instance, copy "
        "the snapshot with encryption, and restore from the encrypted copy."
    )
    compliance: ClassVar[list[str]] = ["CIS AWS Foundations Benchmark 2.3.1"]

    def evaluate(
        self,
        resources: list[dict[str, Any]],
        region: str,
    ) -> list[Finding]:
        findings = []

        for resource in resources:
            if resource.get("resource_type") != "db_instance":
                continue

            db_id = resource["db_instance_id"]
            encrypted = resource.get("storage_encrypted")

            if encrypted is None:
                status = Status.ERROR
                description = f"Unable to determine encryption for {db_id}."
            elif encrypted:
                status = Status.PASS
                description = f"DB instance {db_id} storage is encrypted."
            else:
                status = Status.FAIL
                description = f"DB instance {db_id} storage is not encrypted."

            findings.append(
                self.make_finding(
                    status=status,
                    region=region,
                    resource_id=db_id,
                    description=description,
                )
            )

        return findings
```

Guidelines:

- **One finding per resource**, PASS or FAIL, so reports show coverage.
- **Unknown is `ERROR`, not PASS.** If a field is `None`, the collector could
  not read it.
- **Skip other resource types** with an early `continue`.
- `make_finding()` fills in the rule metadata and uses "No action required."
  as the remediation for PASS findings.
- Keep descriptions specific: name the resource and the exact problem.
- Never put secret values or object contents into a finding.

(This example also needs `storage_encrypted` added to `RDSCollector`, from
the `StorageEncrypted` field of `DescribeDBInstances`.)

## 4. Write tests

Every rule needs **at least one failing and one passing case**. Add an
`ERROR` case if the rule handles unknown data, plus edge cases such as an
empty list.

```python
# tests/unit/test_rds_encryption.py
from cloudguard.models import Status
from cloudguard.rules.rds.encryption import RDSStorageEncryptionRule


def db(encrypted):
    return {
        "resource_type": "db_instance",
        "db_instance_id": "orders-db",
        "storage_encrypted": encrypted,
    }


def test_unencrypted_instance_fails():
    [finding] = RDSStorageEncryptionRule().evaluate([db(False)], "us-east-1")
    assert finding.status == Status.FAIL


def test_encrypted_instance_passes():
    [finding] = RDSStorageEncryptionRule().evaluate([db(True)], "us-east-1")
    assert finding.status == Status.PASS


def test_unknown_encryption_is_error():
    [finding] = RDSStorageEncryptionRule().evaluate([db(None)], "us-east-1")
    assert finding.status == Status.ERROR
```

If you changed a collector, add a moto test in `tests/integration/` that
creates the resource and checks the normalized output.

## 5. Document it

- Add a row to the **Supported checks** table in the README.
- Add an entry under **Unreleased** in CHANGELOG.md.
- Add the expected rule ID to `test_rules_list_shows_full_catalog` in
  `tests/integration/test_cli_scan_end_to_end.py`.

## 6. Check everything

```bash
pytest --cov
ruff check . && ruff format --check . && mypy
cloudguard rules show CG-RDS-002
```
