# Running Exposure (Stage 3)

Requires Docker only. No outbound network is needed at run time (standard-library Python, no
dependencies to download).

## Build and start (one command, from `stage-3/`)

```
docker build -t exposure-s3 . && docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-s3-data:/data exposure-s3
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

## What the service does

- **Ecosystems** (`plain`, `wren`, `heron`, `crane`): a package is its ecosystem and name; each
  ecosystem has its own version order; yanked releases and deployment freezes are honoured by
  plans; upgrades of one non-plain package to one version share a slot.
- **Requirements (stage 3).** A release may carry `requires` (up to 10 entries: another
  package of the same ecosystem and a version range). Release records always show `requires`.
  Every exposure carries `via`, the top-level packages that reach the exposed package.
  Plans move a deployment's packages together so that every requirement of, and on, an
  upgraded package holds; a plan takes fewer than `slots` slots only when no set of upgrades
  of one deployment could still close an open exposure.
- **History (stage 3).** `GET /exposures`, `GET /summary` and `GET /deployments/{id}` accept
  `as_of` (a day from the history floor to the highest accepted day) and show the fleet as it
  stood at the end of that day.
- **Import (stage 3).** `POST /_test/import` accepts stage-3, stage-2 and stage-1 exports.
  After a stage-2 import, `as_of` must be at least the highest day the export recorded.
- **Dashboard.** `GET /dashboard` serves a single self-contained page (inline CSS/JS, no
  external requests); enter the ops token to view the summary and exposures.

If the optimizer ever returns an invalid plan, the service falls back to the reference planner
and logs a `[plan-fallback]` line on stderr.

## Persistence

All state lives in `/data` (declared as a `VOLUME`). Mount a named volume or host directory
(`-v exposure-s3-data:/data`) to keep it across replaced containers. Without a mount, state is
kept in the container's writable layer and survives `docker restart` / `docker kill` +
`docker start` of the same container. Every response is committed to disk before it is sent.

To start from scratch: `docker volume rm exposure-s3-data`.

## Restart check

```
docker run -d --name exp -p 8080:8080 -e PORT=8080 -v exposure-s3-data:/data exposure-s3
docker kill exp && docker start exp
curl http://localhost:8080/health
```

## Tests

From `stage-3/`: `python -m unittest discover -s tests` and `python -m unittest discover`
(Python 3.12).

## Known limitation

State access is serialised, as in earlier stages. 50 simultaneous `POST /plans` on distinct
days over a dense state (about 180k exposures) complete in roughly 2.7 to 3.6 s in total, so
the later ones in the burst exceed the 1 s request limit. Plans on the same day, reads, scans
and summaries stay well under 1 s with 50 in flight.
