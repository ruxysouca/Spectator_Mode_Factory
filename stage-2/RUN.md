# Running Exposure (Stage 2)

Requires Docker only. No outbound network is needed at run time (standard-library Python, no
dependencies to download).

## Build and start (one command, from `stage-2/`)

```
docker build -t exposure-s2 . && docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-s2-data:/data exposure-s2
```

Verify: `curl http://localhost:8080/health` returns `200`, and
`curl -i http://localhost:8080/dashboard` returns `200` with `text/html; charset=utf-8`
(no token needed to load the page).

Stop: `docker stop <container>` (SIGTERM; SIGKILL is also safe).

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8080` | TCP port, bound on `0.0.0.0` |
| `DATA_DIR` | `/data` | directory holding the SQLite database (`exposure.db`) |

## What Stage 2 adds

- **Ecosystems.** Packages are identified by `(ecosystem, name)`. Ecosystems are `plain`
  (default when omitted), `wren`, `heron` and `crane`, each with its own version ordering;
  an equivalent spelling of a version is the same version. Every package in a response carries
  its `ecosystem`; `GET /exposures` accepts an `ecosystem` filter (invalid value: `422`).
  A plan counts one slot per distinct (package, version) for non-plain ecosystems, so one
  upgrade slot can serve several deployments.
- **Yanks.** `POST /yanks` (feed token) withdraws a release: it is never chosen as a plan
  target, while deployments may still report running it.
- **Freezes.** Ops or the owning team can freeze a deployment for an inclusive day interval;
  frozen deployments get no upgrades on those days.
- **Import.** `POST /_test/import` accepts Stage 1 (v1) exports as well as v2 ones.
- **Dashboard.** `GET /dashboard` serves a single self-contained page (inline CSS/JS, no
  external requests). Enter the ops token to view the summary and exposures.

## Persistence

All state lives in `/data` (declared as a `VOLUME`). Mount a named volume or host directory
(`-v exposure-s2-data:/data`) to keep it across replaced containers. Without a mount, state is
kept in the container's writable layer and survives `docker restart` / `docker kill` +
`docker start` of the same container. Every response is committed to disk before it is sent.

To start from scratch: `docker volume rm exposure-s2-data`.

## Restart check

```
docker run -d --name exp -p 8080:8080 -e PORT=8080 -v exposure-s2-data:/data exposure-s2
docker kill exp && docker start exp
curl http://localhost:8080/health
```

## Tests

From `stage-2/`: `python -m unittest discover -s tests` and `python -m unittest discover`
(Python 3.12).

## Known limitation

State access is serialised (as in Stage 1). 50 concurrent `POST /plans` on distinct days over
a dense state take longer than 1 s in total, so the slowest of them can exceed the per-request
timeout. Other request types stay well under 1 s with 50 in flight.
