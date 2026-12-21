# Running Exposure (Stage 4)

This folder starts as the frozen stage-3 service; the stage-4 behaviour is documented here
as it is integrated.

Requires Docker only. No outbound network is needed at run time (standard-library Python, no
dependencies to download).

## Build and start (one command, from `stage-4/`)

```
docker build -t exposure-s4 . && docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-s4-data:/data exposure-s4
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
(`-v exposure-s4-data:/data`) to keep it across replaced containers. Without a mount, state is
kept in the container's writable layer and survives `docker restart` / `docker kill` +
`docker start` of the same container. Every response is committed to disk before it is sent.

To start from scratch: `docker volume rm exposure-s4-data`.

## Restart check

```
docker run -d --name exp -p 8080:8080 -e PORT=8080 -v exposure-s4-data:/data exposure-s4
docker kill exp && docker start exp
curl http://localhost:8080/health
```

## Tests

From `stage-4/`: `python -m unittest discover -s tests` and `python -m unittest discover`
(Python 3.12).

## Known limitation

State access is serialised, as in earlier stages.

Plan latency (measured by the builders; rule 4 is never traded for speed):

- A single plan on the QA pin shape (54k exposures, requirements pinning the next 3
  packages) takes about 0.63-0.90 s cold; on lockstep chains about 0.02-0.4 s.
- The rule 4 proof is capped at 0.75 s from request arrival; the fill after it takes at most
  0.08 s, so the worst case is about 0.9 s on an idle service. A plan returns fewer upgrades
  than slots without a proof of rule 4 only when BOTH the exact proof is unsettled 0.75 s
  after the request arrived AND rule-3-valid upgrades cannot fill every slot; the service
  then logs `[plan-fallback] rule 4 not settled` and fills every slot rule 3 allows.
  Otherwise a plan with fewer upgrades than slots has been proved complete, and a plan with
  all slots used needs no proof. On the QA pin shape with 36 or 1000 slots the proof is
  unsettled and the plan ends in this fill path (about 0.83 s).
- A burst of distinct-day plans is served one at a time (about 0.6 s each on the dense
  requirement shape). 50 simultaneous `POST /plans` on distinct days can therefore exceed the
  1 s request limit on adversarial dense requirement shapes: about 29 s total (slowest 27.3 s)
  on Alpha's pin generator (QA measured 3.5-56 s on pin before the fixes, and up to 19 s on
  this version, 20 s on the earlier candidate). On the dense 180k-exposure shape without
  requirements Alpha measured about 0.9 s for the slowest; QA did not re-measure it.
- Plans on the same day, reads (including `as_of` with an `ecosystem` filter, about 0.13 s),
  scans and summaries stay well under 1 s with 50 in flight.
