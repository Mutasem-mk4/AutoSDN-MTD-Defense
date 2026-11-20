# AutoSDN-MTD Defense

AutoSDN-MTD explores moving target defense for software-defined networks. The RDA detects suspicious activity from telemetry. The MSA proposes a `MutationIntent`, and a deterministic compiler translates it into OpenFlow rules. The QVA verifies the rules and their effect on protected resources and legitimate forwarding. The controller admits and applies approved changes, and the AEA records the outcome.

The three defense strategies are decoy redirection, IP mutation, and path rerouting. Rule-based strategy selection runs locally. The optional LLM adapter produces an intent and leaves rule generation and verification to the deterministic components.

## Project handoff

- [Working instructions](AGENTS.md)
- [Project history](PROJECT_HISTORY.md)
- [Architecture](ARCHITECTURE.md)
- [Current status and next steps](CURRENT_STATUS.md)
- [Reviewed technical conversation excerpts](CODEX_HISTORY/README.md)

## Run the local simulation

Use Python 3.12 and `uv` from the repository root.

```sh
uv venv --python 3.12
uv pip install -r requirements.txt
uv run pytest tests/ -q
uv run python run_simulation.py
```

The simulation feeds synthetic telemetry to the defense pipeline. It prints the proposed strategy and the verifier verdict. For an interactive walkthrough, start the visual lab:

```sh
uv run python -m visual_lab --open-browser
```

The lab serves on `http://127.0.0.1:8765`. It displays forwarding and defense decisions computed by the compiler and verifier for a simulated network. Stop it with Ctrl+C.

## Topology and controller

`topology/model.py` defines the three-switch reference topology. `AUTOSDN_TOPOLOGY=gns3-expanded` selects the five-switch, 15-device model in `topology/profiles.py` for the compatible runtime components. The live controller entry point is `controller/ryu_app.py`. Live network emulation requires Linux, Open vSwitch, and a compatible controller environment. Use the legacy Ryu runtime in an isolated lab.
