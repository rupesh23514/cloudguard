# Architecture

CloudGuard is a pipeline with three independent layers: **collectors** fetch
data from AWS, **rules** judge that data, and **reporters** present the result.
An **orchestrator** wires them together, and the **CLI** handles configuration
and exit codes.

```text
+---------------------------------------------------------+
|                       CLI (cli.py)                      |
|        scan | rules list | rules show | version         |
+----------------------------+----------------------------+
                             | config.py: file + env + flags
+----------------------------v----------------------------+
|              Scan Orchestrator (engine/)                |
|  resolve regions -> collect (parallel) -> evaluate      |
|  -> aggregate (ScanResult)                              |
+-----+------------------+-------------------+------------+
      |                  |                   |
+-----v------+    +------v------+     +------v-------+
| Collectors |--->| Rules       |---->|  Reporters   |
| (boto3)    |    | (plain data)|     | console/json |
|            |    |             |     | html         |
+-----+------+    +-------------+     +--------------+
      |
+-----v------------------+
| AWS account (read-only)|
+------------------------+
```

## Design principles

1. **Separation of concerns.** Collectors only fetch, rules only judge,
   reporters only present.
2. **Rules never call AWS.** They receive plain dictionaries, so every rule is
   unit-tested with hand-written data.
3. **Fail soft.** A denied API call becomes a `CollectionError`; a crashing
   rule becomes an error entry. Neither aborts the scan.
4. **Read-only.** Only `Describe*`, `List*` and `Get*` APIs (plus
   `GenerateCredentialReport`; see [iam-policy.md](iam-policy.md)).
5. **Plugin-style rules.** A rule registers itself with `@register_rule`.
   Adding one needs no change to core code.
6. **Deterministic output.** Collection runs in parallel, but results are
   processed in a fixed order, so the same account gives the same report.

## Data flow for one scan

1. `cloudguard scan --profile dev --region ap-south-1`
2. `config.load_config()` reads `cloudguard.yaml` and `CLOUDGUARD_*` variables;
   CLI flags override both. The config is validated with Pydantic.
3. The CLI picks rules (`--rules`, or all rules minus `rules.disabled`) and
   derives the collectors it needs from each rule's `service`.
4. `session.ScanSession` wraps a boto3 session: adaptive retries
   (5 attempts), thread-safe client creation. `resolve_regions()` expands
   `all` with `ec2:DescribeRegions`.
5. The orchestrator builds one task per (collector, region); global services
   (S3, IAM, CloudTrail) run once. Tasks run in a `ThreadPoolExecutor`
   (default 8 workers).
6. Each collector returns a `CollectionResult` of normalized dictionaries plus
   any `CollectionError`s. Every rule for that service evaluates the same
   data, so each AWS list call happens once per scan.
7. The CLI applies exclusions, filters the report by `--severity`, renders
   each output format, prints a summary, and sets the exit code from
   `--fail-on`.

## Key modules

| Module | Responsibility |
|---|---|
| `models.py` | `Severity`, `Status`, `Finding`, `CollectionResult`, `ScanResult` |
| `session.py` | Credential chain, retry config, region resolution |
| `collectors/` | One class per service; pagination; `ClientError` to `CollectionError` |
| `rules/` | `Rule` base class, registry, one module per check |
| `engine/orchestrator.py` | Parallel collection, rule evaluation, error isolation |
| `config.py` | YAML + env loading, validation, exclusions |
| `reporters/` | Console (Rich), JSON (versioned schema), HTML (self-contained) |
| `utils/` | Logging setup, friendly AWS error messages, timestamp parsing |

## Normalized resource shapes

Collectors return dictionaries with a `resource_type` key so one collector can
serve several rules.

| Collector | `resource_type` values |
|---|---|
| `S3Collector` | (one shape per bucket: `bucket_name`, `encryption_enabled`, `block_public_access`, `versioning_status`) |
| `EC2Collector` | `security_group`, `ebs_volume`, `elastic_ip` |
| `IAMCollector` | `iam_user`, `root_account`, `password_policy` |
| `CloudTrailCollector` | `cloudtrail_account` (one per account, with a `trails` list and a `complete` flag) |
| `RDSCollector` | `db_instance` |

A value of `None` means "could not be determined" (usually a permission
error). Rules turn that into an `ERROR` finding instead of guessing PASS or
FAIL.

## Error handling

| Where | What happens |
|---|---|
| A single API call is denied | Collector records a `CollectionError`, keeps going |
| A collector raises unexpectedly | Orchestrator records an error for that service and region |
| A rule raises or returns bad data | Orchestrator records `Rule X failed: ...`, other rules still run |
| Credentials missing or expired, network down | CLI prints a specific hint and exits 3 |
| Invalid config | CLI prints each validation problem and exits 2 |

## JSON report schema

The JSON report carries `schema_version` (currently `1.0`). Adding fields is
not a breaking change; renaming or removing one bumps the major version.

```json
{
  "schema_version": "1.0",
  "tool": {"name": "cloudguard", "version": "1.0.0"},
  "account_id": "123456789012",
  "started_at": "...", "finished_at": "...",
  "regions": ["us-east-1"],
  "summary": {
    "total_findings": 0, "passed_checks": 0, "failed_checks": 0,
    "error_checks": 0, "collection_errors": 0,
    "failed_by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
  },
  "findings": [{"rule_id": "...", "title": "...", "severity": "...", "status": "...",
                "service": "...", "region": "...", "resource_id": "...",
                "description": "...", "remediation": "...", "compliance": ["..."]}],
  "errors": ["..."]
}
```
