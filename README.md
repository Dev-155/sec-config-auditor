# SecConfig Auditor — Container & IaC Security Scanner

A zero-dependency Python static security scanner for **Dockerfiles**, **Docker Compose** manifests, and **configuration/environment files**. Maps findings to **CIS Docker Benchmark** and **OWASP** controls, computes a weighted **0–100 security score (Grade A–F)**, and exports **Text**, **JSON**, **Markdown**, and **SARIF 2.1.0** reports for CI/CD gates.

---

## Implemented Rules

| Rule ID | Category | Severity | Control / Reference | Description |
| :--- | :--- | :--- | :--- | :--- |
| `DOCKER-001` | Dockerfile | High | CIS 4.1 | Container runs as `root` or lacks a non-root `USER` in the final stage |
| `DOCKER-002` | Dockerfile | Medium | CIS 4.7 | Unpinned base image (`:latest` or missing tag) |
| `DOCKER-003` | Dockerfile | Low | CIS 4.9 | `ADD` instruction used instead of `COPY` |
| `DOCKER-004` | Dockerfile | Low | CIS 4.6 | Missing `HEALTHCHECK` in final stage |
| `DOCKER-005` | Dockerfile | Critical | CIS 4.10 | Secret-like variable (`PASSWORD`, `TOKEN`, `KEY`) hardcoded in `ENV`/`ARG` |
| `DOCKER-006` | Dockerfile | High | OWASP Docker | Remote script piped directly into a shell (`curl ... \| sh`) |
| `COMPOSE-001` | Compose | Critical | CIS 5.4 | Container runs with `privileged: true` |
| `COMPOSE-002` | Compose | High | CIS 5.3 / 5.9 | `network_mode: host` or dangerous `cap_add` (`SYS_ADMIN`, `NET_ADMIN`, `ALL`) |
| `COMPOSE-003` | Compose | High | OWASP Docker | Database/cache ports (`5432`, `3306`, `27017`, `6379`) exposed without `127.0.0.1:` |
| `COMPOSE-004` | Compose | Critical | CIS 5.31 | Host Docker socket (`/var/run/docker.sock`) mounted into container |
| `SECRET-001` | Secrets | Critical | CWE-798 | Known credential signatures (AWS keys, GitHub PATs, private keys, JWTs, Stripe/Slack) |
| `SECRET-002` | Secrets | High | CWE-798 | High Shannon-entropy (`>= 3.8`) secrets assigned to credential-named keys |

---

## Quickstart

```bash
# Audit an insecure directory (returns exit code 1 with --fail-on high)
python -m secaudit --path examples/vulnerable --format text --fail-on high

# Audit a hardened directory (scores 100/100, Grade A)
python -m secaudit --path examples/hardened --format text --fail-on low

# Export GitHub Code Scanning SARIF 2.1.0 report
python -m secaudit --path examples/vulnerable --format sarif --output results.sarif
```

---

## Running Tests

```bash
python -m pip install pytest
python -m pytest -v
```
