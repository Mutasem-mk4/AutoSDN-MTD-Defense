# AutoSDN-MTD Defense

## Codex onboarding

رابط هالقسم هو نقطة البداية لتجهيز المشروع على لابتوب عضو الفريق. الهدف هو تنزيل نسخة محلية، تجهيز بيئة المشروع، وفتح شبكة GNS3 لفحص السويتشات والكونفيغ.

1. Reuse the matching local checkout or clone `https://github.com/Mutasem-mk4/AutoSDN-MTD-Defense.git` into the team member's workspace. Read [AGENTS.md](AGENTS.md) from the repository root.
2. Follow the [Windows quick start](#quick-start-for-the-graduation-team-windows). Use [SETUP.cmd](SETUP.cmd) to prepare Python and run the [local simulation](#run-the-local-simulation). Record the observed result.
3. Use [OPEN-GNS3.cmd](OPEN-GNS3.cmd) for the [portable five-switch project](network/Five-Switch-Topology.gns3project). Check the five switch nodes against the [port and VLAN reference](network/SWITCH-CONFIG.md).
4. For the VMware layout, check that Workstation, the local VMware adapters, and the authorized guest files are present. Report each missing prerequisite and distinguish the standalone GNS3 check from the live VMware check. Guest VM disks come from the team through a separate channel.

The setup result should tell the team which checks ran successfully on this laptop and which still need attention.

AutoSDN-MTD explores moving target defense for software-defined networks. The RDA detects suspicious activity from telemetry. The MSA proposes a `MutationIntent`, and a deterministic compiler translates it into OpenFlow rules. The QVA verifies the rules and their effect on protected resources and legitimate forwarding. The controller admits and applies approved changes, and the AEA records the outcome.

The three defense strategies are decoy redirection, IP mutation, and path rerouting. Rule-based strategy selection runs locally. The optional LLM adapter produces an intent and leaves rule generation and verification to the deterministic components.

## Quick start for the graduation team (Windows)

1. Install [GNS3 All-in-One](https://docs.gns3.com/docs/getting-started/installation/windows) and [VMware Workstation](https://www.vmware.com/products/desktop-hypervisor/workstation-and-fusion). Enable virtualization on the host if needed. The portable files were saved with GNS3 2.2.61; use that version for the initial team checks. The built-in GNS3 Ethernet switches and VPCS are supplied by the GNS3 installation.
2. Download this repository using **Code → Download ZIP** and extract it, or clone it with Git.
3. Open [the five-switch GNS3 project](network/Five-Switch-Topology.gns3project) using **File → Import portable project**. On Windows, `OPEN-GNS3.cmd` opens the same portable project in the installed GNS3 application. The network and switch configuration are included.
4. For the Python simulation, double-click `SETUP.cmd` once. It finds or installs uv using Windows Package Manager and prepares a Python 3.12 virtual environment using [requirements.txt](requirements.txt). If Windows Package Manager is unavailable, install [uv](https://docs.astral.sh/uv/getting-started/installation/) manually, then retry.

### GNS3 project files

| File | Purpose |
| --- | --- |
| [Five-Switch-Topology.gns3project](network/Five-Switch-Topology.gns3project) | Five built-in Ethernet switches, 15 VPCS hosts and the saved port/VLAN configuration. |
| [VMware-Connectivity.gns3project](network/VMware-Connectivity.gns3project) | The same switch layout, with three host connections represented by VMware interfaces. |
| [Switch configuration reference](network/SWITCH-CONFIG.md) | Saved port numbers, VLANs and link endpoints for both files. |

To open the VMware layout, import its portable file from GNS3 or run `OPEN-GNS3.cmd vmware` from a Windows terminal. The VMware project requires the separately prepared Ubuntu and Kali guests and locally configured VMware adapters. On the existing lab PC, the switch setup and the Kali-to-Ubuntu health response were checked. The Windows client path, operation on the three team laptops, and live OpenFlow control inside this GNS3 topology still need acceptance tests. Keep the legacy controller isolated in the lab. Guest disks and credentials are distributed separately through an authorized project channel.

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
