# Live Junos Lab Testing (Containerlab + vrnetlab)

This directory provides local [Containerlab](https://containerlab.dev/) topologies for running opt-in live integration tests (`@pytest.mark.live_lab`) against real Junos OS virtual switches using [srl-labs/vrnetlab](https://github.com/srl-labs/vrnetlab).

## Topologies
* [vjunos-smoke.clab.yml](vjunos-smoke.clab.yml) — 2-node spine/leaf **vJunos-switch** (23.x/24.x, free from [Juniper Support Downloads](https://support.juniper.net/support/downloads/) without a support contract). Validates LLDP topology discovery, leaf-first waves, SSH/AAA fallback user creation, backup/rescue config, `/tmp` staging + checksums, and reboot/reconnect.
* [vqfx18-smoke.clab.yml](vqfx18-smoke.clab.yml) — 1-node **vQFX 18.x** for testing legacy Junos 18.x SSH/Paramiko algorithms, ELS `ethernet-switching`, and older CLI output parsing.

> **Note:** Virtual images are x86_64 and will not install EX2300/EX3400 ARM `.tgz` firmware bundles. Keep EX-specific `request system software add` install validation in the offline mocked/replay unit test suite.

## 1. Build the `vrnetlab` Docker Image(s)
```bash
git clone https://github.com/srl-labs/vrnetlab.git

# Modern vJunos-switch (23.x / 24.x):
cd vrnetlab/juniper/vjunosswitch
# Copy your downloaded vJunos-switch-*.qcow2 here, then:
make docker-image

# Optional legacy 18.x vQFX:
cd ../vqfx
# Copy vqfx10k-re-18.*.qcow2 and vqfx10k-pfe-*.qcow2 here, then:
make docker-image
```

Update the `image:` tag in `lab/vjunos-smoke.clab.yml` or `lab/vqfx18-smoke.clab.yml` if your built tag differs from `latest` / `18.1R1.9`.

## 2. Deploy the Topology
```bash
sudo clab deploy -t lab/vjunos-smoke.clab.yml
# Wait ~3-5 minutes for Junos RE/PFE to finish booting and SSH to open
```

## 3. Run the Opt-In Live Smoke Suite
Default `pytest` skips `live_lab` tests automatically. Pass `-m live_lab` and credentials via environment variables (never hardcode credentials in repo files):

```bash
export JUNOS_LAB_HOSTS="198.51.100.11,198.51.100.12"
export JUNOS_LAB_USER="admin"
export JUNOS_LAB_PASSWORD="admin@123"   # Default vrnetlab password; inject via Bitwarden/env in real use

# Safe read/staging/backup smoke tests:
pytest -m live_lab -v

# Also exercise configure_local_fallback_user() (commits a temporary test user):
JUNOS_LAB_TEST_FALLBACK=1 pytest -m live_lab -v
```

## 4. Tear Down
```bash
sudo clab destroy -t lab/vjunos-smoke.clab.yml --cleanup
```
