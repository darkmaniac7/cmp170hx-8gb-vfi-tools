# Copying a bench drive

If you already have a working Ubuntu bench SSD or NVMe drive and want to clone it to bring up a second bench quickly, several machine-unique files must be reset before the cloned bench joins your network. Leaving them identical to Bench 1 causes DHCP IP collisions, breaks SSH strict host-key protection, and triggers CiMP's hardware identity refusals.

## Step 0: Identify the source and target drives first

Never run a blind copy command from memory. Before launching any disk-cloning tool, list every attached drive with its model, serial number, size, and mountpoints:

```bash
lsblk -o NAME,SIZE,MODEL,SERIAL,FSTYPE,MOUNTPOINT
```

**What you should see:** A table showing your existing bench OS drive (with `/` mounted) and your new blank target drive (no mounted partitions, matching the exact model and size of the drive you just installed).

Double-check which device is source and which is target before imaging with a dedicated cloning tool (such as Clonezilla live USB or GNOME Disks).

## First boot on the second bench

**Never boot with both the original drive and the cloned drive connected in the same machine.** A cloned drive has identical filesystem UUIDs (`PARTUUID` and `UUID`), so the bootloader or kernel can mount the wrong root partition when both disks are attached at once. Disconnect the target drive after cloning and install it into Bench 2 by itself.

**Motherboard UEFI note:** A different motherboard will not have Bench 1's NVRAM boot entry. On first boot in Bench 2, open the motherboard's UEFI boot menu (typically `F8`, `F11`, or `F12`) to select the cloned drive, or add its UEFI boot entry in BIOS/UEFI setup.

Boot Bench 2 **with its Ethernet cable unplugged first** (using a local monitor and keyboard). Resetting the unique items below before plugging Bench 2 into the LAN prevents IP and SSH collisions with Bench 1.

---

## What must be unique per bench (and what each clash looks like)

| Item | Path on bench | What a clash looks like |
|---|---|---|
| **Hostname** | `/etc/hostname`, `/etc/hosts` | Both benches advertise the same name on the LAN and in shell prompts, making it easy to run commands on the wrong bench. |
| **Machine ID** | `/etc/machine-id`, `/var/lib/dbus/machine-id` | Ubuntu `systemd-networkd` derives its DHCP client ID from `/etc/machine-id`. Two benches with the same ID request the same DHCP lease and steal each other's IP address. |
| **SSH host keys** | `/etc/ssh/ssh_host_*` | Both benches present the identical SSH host-key fingerprint. Strict host-key pinning (`ssh_host_keys=strict`) can no longer tell Bench 1 apart from Bench 2 if addresses swap. |
| **MAC-bound network config** | `/etc/netplan/*.yaml`, router DHCP lease | A pinned Bench 1 NIC MAC stops Bench 2's NIC from getting a link, or a copied static IP collides directly with Bench 1 on the LAN. |
| **Bench identity anchor & bench state** | `/opt/vfi/bench_id`, `/var/lib/cimp`, `/opt/vfi/snaps`, `/opt/vfi/plans` | CiMP refuses commands with `REFUSED: bench_id '...' was previously recorded in anchor-cache.json on disjoint physical NIC MAC(s) ... (cloned image or moved drive)`, or blocks burns due to Bench 1's copied `/var/lib/cimp` hold markers. |
| **Controller CiMP profile** | `~/.config/cimp/` (on your laptop/controller) | Reusing Bench 1's profile against Bench 2 fails `Host key verification failed`, `bench_mac is a live NIC of the bench`, and `bench identity matches profile`, protecting Bench 1's `bench-burnstate.json`. |

---

## Step 1: Reset hostname on Bench 2

On Bench 2's local console, assign a distinct hostname (for example `bench-2`):

```bash
sudo hostnamectl set-hostname bench-2
sudo nano /etc/hosts
```

In `/etc/hosts`, update the `127.0.1.1` line to `bench-2`, save (`Ctrl+O`, Enter), and exit (`Ctrl+X`).

Verify:

```bash
hostnamectl --static
```

**What you should see:** `bench-2`.

---

## Step 2: Regenerate `/etc/machine-id` on Bench 2

Clear the cloned machine ID and generate a fresh one so DHCP and systemd identify Bench 2 separately from Bench 1:

```bash
sudo truncate -s 0 /etc/machine-id
sudo rm -f /var/lib/dbus/machine-id
sudo systemd-machine-id-setup
cat /etc/machine-id
```

**What you should see:** A new 32-character hexadecimal string different from Bench 1's `/etc/machine-id`.

---

## Step 3: Regenerate SSH host keys on Bench 2

Remove Bench 1's copied host keys and generate a fresh keypair for Bench 2:

```bash
sudo rm -f /etc/ssh/ssh_host_*
sudo dpkg-reconfigure openssh-server
sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

**What you should see:** A fresh `256 SHA256:... root@bench-2 (ED25519)` fingerprint. Write this `SHA256:...` fingerprint down so you can confirm it during `./cimp setup` in Step 6.

---

## Step 4: Fix MAC-bound network config on Bench 2

List Bench 2's actual network interfaces and inspect Netplan:

```bash
ip -br link
sudo ls -la /etc/netplan/
```

Open each `.yaml` file in `/etc/netplan/` (`sudo nano /etc/netplan/<file>.yaml`):
- Replace any hardcoded Bench 1 `macaddress:` (for example `00:00:5e:00:53:01`) or interface name with Bench 2's NIC from `ip -br link` (for example `00:00:5e:00:53:02`).
- If Bench 1 used a static IP (such as `192.0.2.10/24`), switch Bench 2 to `dhcp4: true` or pick a different unused IP (such as `192.0.2.11/24`).
- If using Wake-on-LAN, keep `wakeonlan: true` on Bench 2's onboard Ethernet interface.

Test the Netplan change safely:

```bash
sudo netplan try
```

Press Enter to accept once validated. Now plug Bench 2's Ethernet cable into the LAN, and optionally reserve a separate static DHCP IP on your router for Bench 2's permanent NIC MAC.

---

## Step 5: Archive copied `/opt/vfi/bench_id` and bench state on Bench 2

`/var/lib/cimp` stores 10 GB partial-burn holds and burn-in-progress crash markers. If a card with an unfinished burn moved with this drive into Bench 2, clearing `/var/lib/cimp` would erase its hold. **Do this step only when no card with an unfinished burn is seated in Bench 2.**

First confirm you are on the **new cloned Bench 2** and inspect what was copied over:

```bash
hostnamectl --static
ip -br link
cat /opt/vfi/bench_id 2>/dev/null || true
ls -la /var/lib/cimp /var/lib/cimp/holds /var/lib/cimp/in_progress /opt/vfi/snaps /opt/vfi/plans 2>/dev/null || true
```

**What you should see:** Hostname `bench-2`, Bench 2's MAC address, and confirmation that no unfinished-burn card moved into Bench 2. Move the copied Bench 1 identity and state paths into a dated backup folder (instead of deleting them with `rm -rf`) while keeping `/opt/vfi/venv` and installed tools intact:

```bash
BACKUP="/root/bench1-clone-backup-$(date +%Y%m%d-%H%M%S)"
sudo mkdir -p "$BACKUP"
for p in /opt/vfi/bench_id /opt/vfi/snaps /opt/vfi/plans /var/lib/cimp; do
  [ -e "$p" ] && sudo mv "$p" "$BACKUP/"
done
ls -la "$BACKUP"
```

**What you should see:** The moved Bench 1 files listed safely inside your dated backup folder, with `/opt/vfi/venv` still in place.

Reboot Bench 2 once into its driverless boot entry so the new hostname, `machine-id`, network lease, and SSH host keys are active cleanly:

```bash
sudo reboot
```

Check Bench 2's assigned IP after reboot:

```bash
ip -4 -o addr show scope global
```

---

## Step 6: Register Bench 2 as a new profile with `./cimp setup`

Back on your controller laptop or workstation, create a **new** profile for Bench 2 (never overwrite Bench 1's profile):

```bash
cd ~/cimp
./cimp --profile bench2 setup
```

During setup:
1. Pick Bench 2's new IP address (for example `192.0.2.11`).
2. Compare the SSH host-key `SHA256:...` fingerprint shown by setup against the new fingerprint you recorded in Step 3 before accepting it.
3. Let setup auto-read Bench 2's permanent onboard NIC MAC and Pico port (for 8 GB cards) and save.

Verify Bench 2 (read-only):

```bash
./cimp --profile bench2 config --test
./cimp --profile bench2 doctor
```

**What you should see:** All checks `PASS` (or `OK` in `doctor`), with `bench_mac is a live NIC of the bench: PASS` and `bench identity matches profile: PASS`.

Optional: write a fresh hardware-bound `/opt/vfi/bench_id` anchor on Bench 2:

```bash
./cimp --profile bench2 config --init-bench-id
```

Type the exact confirmation word printed on the interactive terminal.

Finally, confirm Bench 1's original profile still passes untouched:

```bash
./cimp --profile <bench1-profile> config --test
```
