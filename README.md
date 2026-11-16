# DEADFALL

Python implementation of the ARTEX autonomous security-assessment platform, with DEADFALL's skill policy/library, request pacing, manual HTTP Repeater, coverage ledger and task-specific model-chain controls.

Start the local container deployment:

```sh
docker compose up -d --build --wait
```

Open `http://localhost:9999/setup/` and use the setup token in `docker compose logs deadfall`. Configure a model in System → LLM, then create a task for an authorized target and scope.

- [Docker quick start](DOCKER.md)
- [Source/Compose lifecycle, configuration, backups, migrations and releases](docs/operations.md)
- [Offline benchmarks, provider posture and report review](docs/evaluation-workflows.md)
- [Skill-policy rollout](docs/skill-policy-rollout.md)
- [ARTEX parity evidence and implementation queue](docs/artex-parity/)

ARTEX supplies the minimum functional reference; DEADFALL additions remain supported. The parity artifacts distinguish implemented behavior, executed tests and outstanding environment validation. Original FIX-005 credential encryption remains excluded; original FIX-012 does not replace DEADFALL's existing chains, quotas and rotation. Original FIX-013 includes host vulnerability screening, without bundled exploits or vulnerable lab applications.

Required checks use tracked `tests/`, the Python/npm lockfiles, and Dockerfile-specific build-context exclusions. Local ignored integration overlays remain optional. Evaluation scripts produce local artifacts and do not submit reports automatically.

The project is distributed under the repository's AGPL-3.0 license. Upstream-derived benchmark, review and posture scripts retain their documented ARTEX provenance.
