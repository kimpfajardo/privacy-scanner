# Privacy Scanner

See which devices are visible on your network, review privacy settings and follow nearby Bluetooth signals on a Windows, macOS or Linux computer.

## Install

After [installing uv](README.md#1-install-uv), open a new terminal or PowerShell window and run both commands.

```sh
uv tool install --python 3.12 --reinstall https://github.com/kimpfajardo/privacy-scanner/releases/download/v1.0.0/privacy_scanner-1.0.0-py3-none-any.whl
privacy-scanner
```

If your shell cannot find the command, run `uv tool update-shell` and open a new terminal. The scanner uses Python 3.11 or newer. Run it as your usual user. Some checks may be unavailable due to local permissions.

## Choose a mode

![Privacy Scanner menu](https://github.com/kimpfajardo/privacy-scanner/releases/download/v1.0.0/menu.png)

| Mode | Use it to |
|---|---|
| 1. Live radar | Watch devices join and leave |
| 2. Quick scan | Get a one-time report with suggested fixes |
| 3. Find router | Follow the signal from your Wi-Fi access point |
| 4. Find Bluetooth device | Track a device by name |
| 5. Locate device | Compare signal strength in four directions |

Press **m** or **Esc** to return to the main menu and choose another mode. Your last choice stays highlighted.
If a scan or finder can't run, use the same keys to return and try again.

| Key | What it does |
|---|---|
| **↑** / **↓**, then **Enter** | Choose a mode or a device |
| **m** or **Esc** | Return to the main menu, even while paused or reading a report |
| **q** or **Ctrl-C** | Quit Privacy Scanner |
| **Space** | Pause or resume Live radar or either finder |
| **r** | Rescan now in Live radar |
| **n** | Name a device in Live radar |
| **w** | Review devices in Live radar and toggle **WATCH** |
| **l** | Locate a Bluetooth device from Live radar |
| **f** | On macOS, open System Settings for the top issue when a shortcut is available |

While typing a device name, **m** and **q** are letters. Press **Enter** to confirm or **Esc** to cancel without saving.


- **Live radar** shows the privacy verdict first. On the sweep, ★ marks your computer, ⌂ marks your router, and numbers match the nearby Bluetooth list. Distance from the center estimates range. Dots ignore small signal changes and move only after two readings confirm a larger change. Each device ID picks a fixed angle for display. The sweep has no physical north. Narrow windows switch to a list to keep alerts and controls visible.

  The network list counts other devices. The total at the bottom includes your computer. Recent changes appear above the controls.
- **Quick scan** takes about 4 seconds, then prints the full report below, with a fix for each problem.

## Terminal display

The radar grows with your window. Direct Warp, iTerm2 and Kitty sessions can show the sunset banner, radar sweep and finder meters as inline PNGs. Privacy Scanner draws these in memory with Pillow. Device names, addresses and privacy findings stay selectable text.

Other terminals, SSH, tmux, screen and redirected output use Unicode. Narrow windows switch to device lists and stacked report rows. If your terminal hides images, run with `RADAR_TEXT=1`. Use `NO_COLOR=1` for monochrome text.

```bash
RADAR_TEXT=1 privacy-scanner
```

## Platform setup

Use a laptop or desktop with an IPv4 address and a local gateway. Network scans work over Ethernet or Wi-Fi. The router finder needs a connected Wi-Fi adapter that reports signal strength. Bluetooth tools need a Bluetooth Low Energy adapter and permission to use it.

### Windows

Use PowerShell in Windows Terminal. For Bluetooth, use [Windows 11](https://bleak.readthedocs.io/en/stable/). The scanner reads network settings with Windows PowerShell, CIM and built-in network commands. If Wi-Fi details are missing, check your location permissions for desktop apps. Some localized Windows installations may omit the Wi-Fi security check. Turn on Bluetooth in Settings to use the finder.

### Linux

The scanner reads the default IPv4 route and neighbor table from `/proc`. Additional checks depend on the tools your distribution provides.

| Feature | What it uses |
|---|---|
| Wi-Fi security, DNS and DHCP | NetworkManager (`nmcli`) |
| Listening services | `ss` from iproute2 |
| Firewall status | UFW or firewalld, when readable |
| Wi-Fi signal | `/proc/net/wireless` or `iw` |
| Bluetooth | [BlueZ 5.55 or newer](https://bleak.readthedocs.io/en/stable/) and access to the system D-Bus |

### macOS

When macOS asks for access, allow the features you want to use.

- **Local Network**: needed to find devices.
- **Bluetooth**: needed to list nearby Bluetooth devices. Optional.

If you clicked Don't Allow, go to **System Settings › Privacy & Security**, open **Local Network** or **Bluetooth**, turn on your terminal app, then run again.

## What the quick scan shows

![Network and Bluetooth results with sample devices](https://github.com/kimpfajardo/privacy-scanner/releases/download/v1.0.0/devices.png)

If a check was unavailable, the verdict flags the incomplete section. Review the lines marked **?** before relying on the result.

- **Devices**: ★ is you, ⌂ is the router, and ◆ means the network address doesn't reveal the maker.
- **Hidden maker** means the device uses a local address that doesn't identify its maker. **Unknown maker** means Privacy Scanner has no maker match. Neither is a warning.
- **Device hints** show a possible type and its source. For example, `? Camera` can come from a device name or a HomeKit category announced through Bonjour. Privacy Scanner also checks advertised models and Bluetooth services. It skips guesses when clues conflict or are missing. Saved names take priority.
- **Bluetooth** lists watched devices and review clues first, then other nearby devices by signal strength.
- **Privacy check**: problems with the network or your computer. Each problem has a → line telling you how to fix it.
- **The answer**: one plain sentence at the top, such as "Network looks fine. Your Mac has 1 thing to fix."

Distances are rough guesses from signal strength (very near, near, far, very far), not exact meters.

## Review a device

**REVIEW** highlights possible cameras, microphones, recorders, doorbells, baby monitors, intercoms, smart speakers, smart displays and trackers. It appears even when Privacy Scanner knows the maker or you saved a name. The count includes separate network and Bluetooth sightings, so one device can appear twice.

- **? Camera** can come from a name, model or HomeKit camera category.
- **? Mic control** means the device advertises a Bluetooth microphone mute control. Headsets can do this too. General audio support alone doesn't trigger review.

Privacy Scanner can't tell whether a device is recording, following you or being used maliciously. It can miss devices that are offline, on other networks or silent. An empty review list doesn't rule out a hidden device.

In Live radar, press **w**. Check the name, type clue and address against devices you recognize. Nearby Bluetooth devices may be on a different network.

Select a device and press **Enter** to mark it **WATCH**. It moves up the live list and keeps its flag in Quick scan. Select it again to remove the flag, even while it's away. **Esc** cancels.

**WATCH** is your reminder. It doesn't change the privacy verdict. A device can advertise any name, and a device that changes its address can appear again without its flag.

## Find something nearby

Choose **3** (router) or **4** (Bluetooth device) in the menu, then walk around and watch a hotter/colder meter.

To skip the menu:

```bash
privacy-scanner --find router
privacy-scanner --find airpods
```

Use `router`, or part of any Bluetooth device's name. **m** and **Esc** open the menu even when you start with `--find`.

## Estimate Bluetooth direction

![Sample directional estimate](https://github.com/kimpfajardo/privacy-scanner/releases/download/v1.0.0/locate.png)

Choose **5** or press **l** in Live radar. Pick a signal with **↑** or **↓** and press **Enter**. The list includes unnamed devices. The short ID distinguishes devices with the same name.

In this guide, **12 o'clock points past the hinge**, beyond the back of the display. **6 o'clock points toward the trackpad**. Keep the laptop facing the same way at the same height throughout.

1. Choose a clear starting spot. Hold still and press **Enter**. Wait for five fresh readings.
2. Measure two steps ahead, back, left and right of that same spot. Return through the center before moving to each new side.
3. Measure at the starting spot again. Read the arrow relative to that spot.

**r** rescans in the picker or restarts a measurement. **d** returns to the device list. If readings stop, press **Enter** when prompted to retry. The guide stays on the selected ID even if another device has the same name.

The arrow estimates where the signal got stronger. Confidence reflects the contrast between sides, variation at each stop and how closely the center readings agree. **Direction unclear** means the evidence was weak or inconsistent. Walls, reflections and moving devices can mislead even a strong result. Repeat from another spot to check.

Wi-Fi-only devices won't appear here. The Wi-Fi finder measures your connected access point. Direction readings stay in memory for the current run.

## Problems?

| You see | Do this |
|---|---|
| `Scan blocked` | Check your connection and the local network permissions in [Platform setup](#platform-setup) |
| `Bluetooth unavailable` | Turn on Bluetooth and check the permissions for your system |
| `Not connected to a network` | Connect to Wi-Fi or Ethernet with an IPv4 gateway, then retry |
| A device is missing | It may be asleep. Run again |
| Only you and the router show | Some networks isolate connected devices. Others may be asleep. |

## Good to know

Saved data stays in the `.privacy-scanner` folder in your home directory. In Windows File Explorer, open `%USERPROFILE%\.privacy-scanner`. On macOS and Linux, use `~/.privacy-scanner`.

- Device hints stay on your computer and disappear when you quit. Live radar can pick up announcements that a short scan misses.
- Only devices you flag go in `~/.privacy-scanner/watch.json` on your computer. It stores the network address or Bluetooth ID and which list it came from.
- It remembers the devices it has seen and the names you gave them, in `~/.privacy-scanner/devices.json` on your computer only. A device it has never seen is marked **NEW**. Delete that file to make it forget.
- The scanner sends local discovery traffic and reads your settings. It never changes them. The **f** shortcut opens settings on macOS.
- It can't see traffic between other people's devices.
- Only scan networks you own or have permission to use.

## Uninstall

Run `uv tool uninstall privacy-scanner`. Saved names and watch entries remain in `~/.privacy-scanner/` until you remove them.

## Development

From the repository root with uv installed, run `uv run scanner.py` to open the menu. Build a wheel and source archive with `uv build`.

Run `uv run --no-project --with . python -m unittest discover -v` from the repository root for the full offline suite. The tests use synthetic devices and capture terminal output without scanning a network.
