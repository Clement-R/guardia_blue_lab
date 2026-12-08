# Lab Detection Engineering - libvirt network "detlab" (10.77.77.0/24)
#   siem    10.77.77.10  Debian 13, Elastic stack in Docker
#   dc      10.77.77.20  Windows Server 2025 Core, domain controller lab.local + Elastic Agent
#   ws01    10.77.77.30  Windows 10 workstation, member of lab.local + Elastic Agent; Atomic Red Team runs here
#   sensor  10.77.77.40  Debian 13, Zeek + Suricata + Elastic Agent; capture NIC on "detcap"
# "detcap" (10.77.78.0/24 on the host side only) is an isolated network holding the sensor's
# capture NIC. The libvirt hook provision/host/lab-mirror.py copies detlab traffic onto it with
# tc mirred (install once: sudo bash provision/host/install-mirror-hook.sh).
# Host requirements: vagrant-libvirt and rsync; a libvirt storage pool "labpool" for ws01.
# Order: siem (exports the enrollment bundle to .lab/), then dc, then sensor and ws01.

NET = "10.77.77"
CAP = "10.77.78"
LABPOOL = ENV.fetch("LAB_POOL", "labpool")
# Windows 10 Enterprise eval: BIOS boot, no UEFI/Secure Boot/TPM setup needed on libvirt
WS_BOX = ENV.fetch("WS_BOX", "peru/windows-10-enterprise-x64-eval")

Vagrant.configure("2") do |config|
  config.vm.boot_timeout = 600

  # --- SIEM: Linux ---
  config.vm.define "siem" do |m|
    m.vm.box = "cloud-image/debian-13"
    m.vm.hostname = "siem"
    m.vm.network "private_network", ip: "#{NET}.10", libvirt__network_name: "detlab"
    m.vm.synced_folder ".", "/vagrant", type: "rsync",
      rsync__exclude: [".git/", ".vagrant/", ".lab/"]

    m.vm.provider "libvirt" do |libvirt|
      libvirt.driver = "kvm"
      libvirt.uri = 'qemu:///system'
      libvirt.memory = 10240  # 3 GB Elasticsearch heap + Kibana + Fleet Server; at 6 GB the guest OOM-killed Elasticsearch (8 Dec, abuse.ch first sync)
      libvirt.cpus = 2
      libvirt.machine_virtual_size = 60
    end

    m.vm.provision "shell", path: "provision/linux-base.sh"
    m.vm.provision "shell", path: "provision/elk.sh"
    # Week 2: Fleet policy for the network sensor (Zeek + Suricata) and its enrollment token
    #   vagrant provision siem --provision-with fleet-sensor
    m.vm.provision "fleet-sensor", type: "shell", path: "provision/fleet-sensor.sh"

    # Copy the lab CA, enrollment token, stack version and Fleet URL to .lab/ on the host,
    # for the Windows provisioners. Uses plain ssh to avoid nesting vagrant commands.
    m.trigger.after [:up, :provision, :reload] do |t|
      t.name = "Export Windows enrollment bundle to .lab/"
      t.run = { inline: "bash -c 'cd #{__dir__} && mkdir -p .lab && ssh -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null " \
                        "-i .vagrant/machines/siem/libvirt/private_key vagrant@#{NET}.10 " \
                        "sudo tar -C /opt/elk/windows -cf - . | tar -C .lab -xf -'" }
    end
  end

  # --- Domain controller + monitored endpoint: Windows Server 2025 Core ---
  config.vm.define "dc" do |m|
    m.vm.box = "gusztavvargadr/windows-server-core"
    m.vm.box_version = "2607.0.0"
    m.vm.hostname = "dc01"
    m.vm.guest = :windows
    m.vm.communicator = "winrm"
    # After promotion "vagrant" is the domain account LAB\vagrant; the default Negotiate
    # login stalls. Basic auth over HTTP on the host-only management network (lab shortcut).
    m.winrm.transport = :plaintext
    m.winrm.basic_auth_only = true
    m.winrm.username = "vagrant"
    m.winrm.password = "vagrant"
    m.vm.boot_timeout = 900
    # Static IP is set by win-dc.ps1, which finds this NIC by its fixed MAC
    m.vm.network "private_network", ip: "#{NET}.20", libvirt__network_name: "detlab",
      mac: "52:54:00:77:77:20", auto_config: false
    m.vm.synced_folder ".", "/vagrant", disabled: true

    m.vm.provider "libvirt" do |libvirt|
      libvirt.driver = "kvm"
      libvirt.uri = 'qemu:///system'
      libvirt.memory = 4096
      libvirt.cpus = 2
    end

    %w[ca.crt enrollment-token stack-version fleet-url].each do |f|
      m.vm.provision "bundle-#{f}", type: "file", source: File.join(__dir__, ".lab", f), destination: "C:/lab/#{f}"
    end
    m.vm.provision "dc", type: "shell", path: "provision/win-dc.ps1", args: ["-Ip", "#{NET}.20", "-Gateway", "#{NET}.1"], reboot: true
    # Week 2: internet through detlab so the sensor sees north-south (vagrant provision dc --provision-with route)
    m.vm.provision "route", type: "shell", path: "provision/win-route.ps1", args: ["-Mac", "52-54-00-77-77-20", "-Gateway", "#{NET}.1"]
    m.vm.provision "dc-post", type: "shell", path: "provision/win-dc-post.ps1", args: ["-Ip", "#{NET}.20", "-Forwarder", "#{NET}.1"]
    m.vm.provision "telemetry", type: "shell", path: "provision/win-telemetry.ps1"
    m.vm.provision "agent", type: "shell", path: "provision/win-agent.ps1"
    # Week 2: audit baseline and hardening as domain GPOs (A9)
    m.vm.provision "gpo", type: "shell", path: "provision/win-gpo.ps1"
    # Run explicitly, after the "clean" snapshot: vagrant provision dc --provision-with art
    m.vm.provision "art", type: "shell", path: "provision/win-art.ps1", run: "never"
    m.vm.provision "yara", type: "shell", path: "provision/win-yara.ps1"
    # Emulation harness + plans (copied to the DC; runs are launched manually over SSH, see emulation/README.md)
    m.vm.provision "emu-harness", type: "file", source: File.join(__dir__, "provision", "win-emulate.ps1"), destination: "C:/AtomicRedTeam/win-emulate.ps1"
    m.vm.provision "emu-plan-ec", type: "file", source: File.join(__dir__, "emulation", "evilcorp-plan.csv"), destination: "C:/AtomicRedTeam/plans/evilcorp.csv"
    m.vm.provision "emu-plan-ws", type: "file", source: File.join(__dir__, "emulation", "wizardspider-plan.csv"), destination: "C:/AtomicRedTeam/plans/wizardspider.csv"
  end

  # --- Network sensor: Linux, Zeek + Suricata, capture NIC fed by tc mirroring ---
  config.vm.define "sensor" do |m|
    m.vm.box = "cloud-image/debian-13"
    m.vm.hostname = "sensor"
    m.vm.network "private_network", ip: "#{NET}.40", libvirt__network_name: "detlab",
      mac: "52:54:00:77:77:40"
    # Capture NIC: isolated network (no DHCP, no forwarding); the guest leaves it without an IP
    m.vm.network "private_network", ip: "#{CAP}.40", auto_config: false,
      libvirt__network_name: "detcap", libvirt__forward_mode: "none", libvirt__dhcp_enabled: false,
      mac: "52:54:00:77:78:40"
    m.vm.synced_folder ".", "/vagrant", disabled: true

    m.vm.provider "libvirt" do |libvirt|
      libvirt.driver = "kvm"
      libvirt.uri = 'qemu:///system'
      libvirt.memory = 4096
      libvirt.cpus = 2
      libvirt.machine_virtual_size = 20   # OS + Zeek logs + 2 GB pcap ring
      # Default pool (/): labpool is kept for ws01, whose Windows base image alone is ~19 GiB
    end

    %w[ca.crt sensor-enrollment-token stack-version fleet-url].each do |f|
      m.vm.provision "bundle-#{f}", type: "file", source: File.join(__dir__, ".lab", f), destination: "/tmp/lab/#{f}"
    end
    m.vm.provision "sensor", type: "shell", path: "provision/sensor.sh", args: ["52:54:00:77:78:40", "#{NET}.0/24"]
  end

  # --- Workstation: Windows, member of lab.local; the kill chains run here ---
  config.vm.define "ws01" do |m|
    m.vm.box = WS_BOX
    m.vm.hostname = "ws01"
    m.vm.guest = :windows
    m.vm.communicator = "winrm"
    m.winrm.transport = :plaintext
    m.winrm.basic_auth_only = true
    m.winrm.username = "vagrant"
    m.winrm.password = "vagrant"
    m.vm.boot_timeout = 900
    # Static IP, DNS and domain join are set by win-ws.ps1, which finds this NIC by its fixed MAC
    m.vm.network "private_network", ip: "#{NET}.30", libvirt__network_name: "detlab",
      mac: "52:54:00:77:77:30", auto_config: false
    m.vm.synced_folder ".", "/vagrant", disabled: true

    m.vm.provider "libvirt" do |libvirt|
      libvirt.driver = "kvm"
      libvirt.uri = 'qemu:///system'
      libvirt.memory = 4096
      libvirt.cpus = 2
      libvirt.storage_pool_name = LABPOOL
    end

    %w[ca.crt enrollment-token stack-version fleet-url].each do |f|
      m.vm.provision "bundle-#{f}", type: "file", source: File.join(__dir__, ".lab", f), destination: "C:/lab/#{f}"
    end
    m.vm.provision "ws", type: "shell", path: "provision/win-ws.ps1",
      args: ["-Ip", "#{NET}.30", "-Gateway", "#{NET}.1", "-Dns", "#{NET}.20"], reboot: true
    m.vm.provision "route", type: "shell", path: "provision/win-route.ps1", args: ["-Mac", "52-54-00-77-77-30", "-Gateway", "#{NET}.1"]
    m.vm.provision "telemetry", type: "shell", path: "provision/win-telemetry.ps1"
    m.vm.provision "agent", type: "shell", path: "provision/win-agent.ps1"
    # Run explicitly, after the "clean" snapshot: vagrant provision ws01 --provision-with art
    m.vm.provision "art", type: "shell", path: "provision/win-art.ps1", run: "never"
    m.vm.provision "emu-harness", type: "file", source: File.join(__dir__, "provision", "win-emulate.ps1"), destination: "C:/AtomicRedTeam/win-emulate.ps1"
  end
end
