# CiMP on Windows from scratch

Step-by-step guide to running CiMP from a Windows 11 laptop or PC using WSL2 and Ubuntu. No prior Linux or WSL experience is assumed. Every step gives the exact command to run and what you should see before moving on.

## What runs where

CiMP splits work across two machines so the controller stays awake while the bench powers off and back on between glitch boots:

| Machine | What runs here | What it needs |
|---|---|---|
| **Windows laptop (controller, inside WSL2 Ubuntu)** | `./cimp start`, `./cimp setup`, `./cimp demo`, `./cimp observe` (opens in your normal Windows browser), `./cimp doctor`, `./cimp config`, `./cimp plan`, `./cimp hunt`, `./cimp cycle`, `./cimp update`. Stores your profiles in `~/.config/cimp/` and logs in `~/cimp/hunt-logs/` (`hunt-logs` inside the checkout). | Windows 11 22H2 or newer (required by Microsoft for WSL2 `networkingMode=mirrored`), Ubuntu-24.04 in WSL2, a few small Ubuntu packages. No GPU, no Pico USB cable, no root required. |
| **Linux bench machine (holds the CMP 170HX card)** | Driverless Ubuntu boot entry (no `nvidia` or `nouveau` driver loaded during glitching/burning), OpenSSH server (`sshd`), `/opt/vfi` (Python venv, `ga100vfi`, Node.js for burn cross-checks), and the RP2350 Pico 2 USB connection (`/dev/ttyACM0`, 8 GB cards only). | Ubuntu Linux, Ethernet on the same LAN as the Windows laptop. See [GUIDE.md](GUIDE.md) for bench preparation. |

---

## Step 1: Install WSL2 and Ubuntu 24.04

1. Press the **Windows** key, type **PowerShell**, right-click **Windows PowerShell** (or **Terminal**), and click **Run as administrator**.
2. Run:
   ```powershell
   wsl --install -d Ubuntu-24.04
   ```
   **What you should see:** Windows downloads and enables the Virtual Machine Platform, WSL2 kernel, and Ubuntu 24.04. If Windows says a restart is required, restart your PC now.
3. After the restart (or automatically if WSL was already enabled), an Ubuntu window opens and asks you to create a Linux username and password:
   - Pick any simple lowercase username (for example `bench`).
   - Type a password and press Enter. Nothing appears on screen while you type a password in Linux; that is normal.
   - Confirm the password.
4. When you see a prompt like `bench@laptop:~$`, close or leave that window open and verify from a normal PowerShell window:
   ```powershell
   wsl --list --verbose
   ```
   **What you should see:** A table listing `Ubuntu-24.04` with `STATE` equal to `Running` (or `Stopped`) and `VERSION` equal to `2`.

---

## Step 2: Turn on WSL mirrored networking (and why it matters)

By default, WSL2 puts Ubuntu behind a virtual NAT network (`172.x.x.x`). In default NAT mode, Ubuntu cannot see the real Ethernet MAC addresses of other computers on your LAN. That prevents `./cimp setup` LAN scanning, `./cimp config --find-bench`, Wake-on-LAN, and automatic DHCP recovery during `./cimp cycle` from matching your bench.

Switching WSL2 to **mirrored networking** shares Windows's real network interfaces with Ubuntu so LAN ARP and Wake-on-LAN work normally.

**Windows version requirement:** Microsoft requires **Windows 11 22H2 or newer** for `networkingMode=mirrored`. On Windows 10, WSL2 stays in NAT mode, so `./cimp setup` LAN scanning, `./cimp config --find-bench`, and automatic DHCP recovery during `./cimp cycle` will not work.

1. In a normal PowerShell window, open `%USERPROFILE%\.wslconfig` in Notepad (if Notepad asks whether to create a new file, click **Yes**):
   ```powershell
   notepad "$env:USERPROFILE\.wslconfig"
   ```
2. Add these two lines (if the file already has a `[wsl2]` section, add `networkingMode=mirrored` under it without deleting your existing lines):
   ```ini
   [wsl2]
   networkingMode=mirrored
   ```
3. Save the file (`Ctrl+S`) and close Notepad.
4. Restart WSL from PowerShell so the new setting takes effect:
   ```powershell
   wsl --shutdown
   ```
   **What you should see:** The command returns cleanly with no output after a few seconds.
5. Open **Ubuntu 24.04** from the Start menu and check your IP address inside Ubuntu:
   ```bash
   ip -4 -o addr show scope global
   ```
   **What you should see:** Your Windows laptop's real local network address on the same subnet as your bench (for example `192.0.2.20/24`), not only an internal `172.x.x.x` address.

Notes for smooth bench networking:
- Set your bench or travel router network profile in Windows Settings (**Network & internet**) to **Private** so Windows Firewall does not block local SSH or Wake-on-LAN replies.
- Disconnect any full-tunnel VPN while running bench commands so traffic to the local LAN does not disappear down the VPN tunnel.

---

## Step 3: Install the packages CiMP needs inside Ubuntu

Inside your Ubuntu 24.04 window, update the package index and install the small set of standard tools CiMP calls:

```bash
sudo apt update
sudo apt install -y git python3 openssh-client nodejs iproute2 iputils-ping
```

Enter the Linux password you created in Step 1 when `sudo` asks.

What each required package does:
- `git`, `python3`, `openssh-client`, `iproute2`, `iputils-ping`: core repository cloning, CiMP runtime (Python standard library only, including built-in Python Wake-on-LAN packets), SSH to the bench, and LAN neighbor lookup.
- `nodejs`: local offline cross-check used by `./cimp plan` and `./cimp burn check`.

Optional packages (install only if your bench uses them):
- Password SSH instead of SSH keys:
  ```bash
  sudo apt install -y sshpass
  ```
- IPMI BMC power control (`power=ipmi`):
  ```bash
  sudo apt install -y ipmitool
  ```

Verify the tools are installed:

```bash
python3 --version && node -v && ssh -V && git --version
```

**What you should see:** Four version lines (Python 3.x, Node v18/v20/v22, OpenSSH, and git) with no "command not found" errors.

---

## Step 4: Clone CiMP inside WSL

Always clone inside your Ubuntu home folder (`~/cimp`), not on `C:\` (`/mnt/c/...`). Cloning with Git for Windows (`core.autocrlf=true`) converts `./cimp` to Windows CRLF line endings, which Linux cannot execute directly.

Inside Ubuntu, run:

```bash
git clone https://github.com/darkmaniac7/cmp170hx-8gb-vfi-tools.git ~/cimp
cd ~/cimp
./cimp --version
```

**What you should see:** A line beginning with `CiMP v2.2.0` and a build number.

Optional safe first test (zero hardware required):

```bash
./cimp demo --open-browser
```

**What you should see:** The real CiMP terminal console opens with a `[SIMULATED EXAMPLE]` banner across the top, and the Mission Control Observer dashboard opens in your Windows web browser. Press `N` to step through the simulated scenes and `Q` to quit.

---

## Step 5: Connect to your bench with `./cimp setup`

Make sure your Linux bench is powered on, booted into its driverless boot entry, and connected to the same router or switch as your Windows laptop.

Inside Ubuntu, run:

```bash
cd ~/cimp
./cimp setup
```

**What `./cimp setup` walks you through:**
1. **Profile name:** Press Enter for `default`, or type a short name such as `bench1`.
2. **Bench address:** Setup sweeps your local subnet for SSH hosts and lists candidates, or lets you enter the bench IP directly (for example `192.0.2.10`).
3. **SSH login:** Enter the bench user (typically `root`) and choose SSH key auth (recommended) or password auth (saved in a `0600` file on disk).
4. **Strict host-key fingerprint:** Setup shows the bench's SSH host-key `SHA256:...` fingerprint and asks you to confirm it before pinning it into your profile's private `known_hosts`.
5. **Power control:** Choose `wol` (Wake-on-LAN), `ipmi` (server BMC), or `manual` (you press the bench power button yourself).
6. **Read-only auto-fill:** Setup connects once over strict SSH to read the bench's permanent onboard NIC MAC address and check the Pico serial port (for 8 GB cards), then prints a reminder to add a static DHCP reservation on your router for that MAC so the bench IP stays fixed across power cycles.

---

## Step 6: Run your first `./cimp config --test`

At the end of setup (or anytime later), run the read-only health check:

```bash
cd ~/cimp
./cimp --profile <profile> config --test
```

Replace `<profile>` with the profile name you chose in Step 5 (or omit `--profile <profile>` if you used `default`).

**What you should see:** A list of `PASS` lines confirming:
- `settings complete`
- `generated ssh_config, shims, bench.conf`
- `config file private (0600)`
- `ssh to the bench`
- `GA100 GPU detected on bench`
- `Pico port present on the bench` (`PASS` for 8 GB cards, or `SKIP` when a 10 GB card is detected)
- `bench python present` and `bench node present`
- `no nvidia/nouveau driver on bench`
- `bench identity matches profile`

If any check reports `FAIL`, run the read-only diagnostic for one concrete next step:

```bash
./cimp --profile <profile> doctor
```

---

## Step 7: Create Windows desktop shortcuts (Start and Demo)

Once your checkout lives inside WSL at `~/cimp`, you can launch CiMP directly from your Windows desktop without typing Linux commands each time.

Open **Windows Terminal** (recommended) and resize it to at least **120 columns by 40 rows** so all panels fit comfortably.

### Shortcut 1: CiMP Start

1. Right-click an empty area of your Windows desktop -> **New** -> **Shortcut**.
2. Paste this into **Type the location of the item**:
   ```text
   wsl.exe -d Ubuntu-24.04 --cd ~/cimp -- ./cimp start
   ```
3. Click **Next**, name it `CiMP Start`, and click **Finish**.

### Shortcut 2: CiMP Offline Demo

1. Right-click your desktop -> **New** -> **Shortcut**.
2. Paste this into **Type the location of the item**:
   ```text
   wsl.exe -d Ubuntu-24.04 --cd ~/cimp -- ./cimp demo --open-browser
   ```
3. Click **Next**, name it `CiMP Demo`, and click **Finish**.

If you ever check out the repository on a Windows drive instead of inside WSL, double-clicking `cimp.cmd` in that folder opens the interactive Windows/WSL menu launcher (`Start`, `Demo`, `Setup`, `Observer`, `Health Check`) and checks WSL, Ubuntu, and CRLF line endings before running.

---

## Step 8: How to update CiMP

To check whether a newer build is available without modifying any files:

```bash
cd ~/cimp
./cimp update --check
```

**What you should see:** Your current build number and either "already up to date" or the newer build available on GitHub.

To pull the latest build cleanly:

```bash
./cimp update
```

**What you should see:** A clean fast-forward (`git pull --ff-only`) to the latest commit. Your saved profiles, SSH host keys, and burnstate under `~/.config/cimp/` stay untouched.

**Upgrading from `b127` through `b130` (non-root WSL user):** Those earlier builds refuse `./cimp update` when run without root. Close CiMP first, then update once with plain git:

```bash
cd ~/cimp
git pull --ff-only
```

From `b131` onward, `./cimp update` works directly as your normal WSL user whenever the controller has no local NVIDIA PCI cards or local bench locks. Do not run `sudo ./cimp update` on the laptop, because `root` uses a different home directory and git ownership context than your WSL user.

---

## Step 9: How to undo everything

**Safety check before deleting config:** `~/.config/cimp/` stores `bench-burnstate.json`, SSH host-key trust (`known_hosts`), and saved card records. CiMP warns never to delete burnstate by hand while a burn, cold cycle, or verification is owed.

1. **Check burnstate for every saved profile first:**
   ```bash
   cd ~/cimp
   ./cimp config --list
   ./cimp --profile <profile> burnstate show
   ```
   Run `burnstate show` for each profile listed by `config --list`. **Stop here** if any profile reports an active `armed_boot_id`, `verify_required`, `partial_pending`, or `suspect` state; finish that cold cycle, verification, or owner resolution before removing CiMP.
2. **Back up `~/.config/cimp` to a dated folder before removing the checkout:**
   Once every profile is clean, archive your config (instead of blindly deleting it) and remove the checkout (which also contains `~/cimp/hunt-logs/`):
   ```bash
   mv ~/.config/cimp "$HOME/cimp-config-backup-$(date +%Y%m%d-%H%M%S)"
   rm -rf ~/cimp
   ```
   Keep the dated backup until you are certain you no longer need the saved snapshots, plans, or host keys.
3. **Revert mirrored networking (optional):** Open `%USERPROFILE%\.wslconfig` in Notepad, remove `networkingMode=mirrored` (or delete the file if CiMP was the only reason you created it), then run in PowerShell:
   ```powershell
   wsl --shutdown
   ```
4. **Remove the Ubuntu 24.04 WSL distro completely (optional, erases everything inside that Ubuntu install):** Make sure no bench burnstate is owed first, then in PowerShell run:
   ```powershell
   wsl --unregister Ubuntu-24.04
   ```
5. Delete the `CiMP Start` and `CiMP Demo` shortcuts from your Windows desktop.
