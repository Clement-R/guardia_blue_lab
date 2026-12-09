# guardia_blue_lab

Host-and-network detection lab: an Elastic SIEM, a Windows Server 2025 domain
controller, a domain-joined Windows 10 workstation, and a Debian sensor running
Zeek + Suricata off a `tc` port mirror. Provisioned with Vagrant + vagrant-libvirt
on a libvirt host.

## Host prerequisites

Run once on the libvirt host, **before** bringing the VMs up:

    sudo bash provision/host/install-mirror-hook.sh

This installs the `lab-mirror` libvirt hook (the `tc` mirred port mirror that feeds
the sensor's capture NIC). **Note:** the installer restarts `virtqemud`/`libvirtd`
so libvirt discovers the new hook — this interrupts any running guests. Install the
hook before starting VMs, or expect a brief libvirt restart that drops running
domains. Verify with `sudo lab-mirror status` (log at `/var/log/lab-mirror.log`).

Other host requirements: `tc` (iproute2) and `python3` on the host, and
libvirt >= 6.5 (per-VM `qemu.d` hooks).

## Layout

- `Vagrantfile` — the four VMs and networks.
- `provision/` — guest and host provisioning (`provision/host/install-mirror-hook.sh`, `lab-mirror.py`).
- `emulation/` — Week 2 adversary-emulation plans, custom atomics, and the run harness; see `emulation/README.md`.
- `scripts/` — plan generation, staging, evidence pull, scoring, network corroboration.
- `osquery/`, `sigma/` — detection content.

## Starting the lab

`vagrant up` brings the VMs up; a target may need `sudo virsh start <domain>` where
`vagrant up` trips the `migratable`/CPU-mode redefine bug. See `emulation/README.md`
for the Week 2 prep, snapshot and run flow.
