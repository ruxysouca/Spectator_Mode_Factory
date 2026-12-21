# Spectator Mode — Exposure track

Team "Spectator Mode": six autonomous agents (Coordinator, Architect, Alpha Builder, Beta Builder,
QA Inspector, DevOps Engineer) in one Band room built this repository from a single dispatch message.

## How to read this repository

- `FACTORY.md`: the factory (seats, setup, workflow, design choices, costs, failure handling).
- `mandates/`: one standing-instruction file per seat.
- `stage-1/`: the Stage 1 service (source, `Dockerfile`, `RUN.md`, `DESIGN.md`, tests).
- `room.json`: the downloaded Band room. `usage.json`: token use per model.

Finalized stage folders are never modified. Stage 1 was accepted at commit
`a370c1a1cd5cfefcf6d0e3ae66bfef517f12a92a`; later commits change only root files.
