[![Privacy Scanner by monokim](https://raw.githubusercontent.com/kimpfajardo/privacy-scanner/main/.github/assets/privacy-scanner.png)](https://github.com/kimpfajardo)

# Privacy Scanner

See what’s on your network, review your computer’s privacy settings and find nearby Bluetooth devices from the terminal.

## Which devices work?

Run Privacy Scanner on a **Windows, macOS or Linux laptop or desktop**. Phones and tablets can appear in a scan, but they can’t run the app.

- **Network scans** find devices on the same local IPv4 network over Wi-Fi or Ethernet.
- **Find router** needs a Wi-Fi adapter that reports signal strength.
- **Bluetooth tools** need Bluetooth Low Energy. Use a laptop for direction estimates so you can move between readings.

![Live Radar showing five nearby Bluetooth devices and five other network devices](https://github.com/kimpfajardo/privacy-scanner/releases/download/v1.0.0/live-radar.png)

## Install Privacy Scanner

### 1. Install uv

[uv](https://docs.astral.sh/uv/getting-started/installation/) sets up Python for you. Already have it? [Skip to step 2](#2-install-or-update-privacy-scanner).

**macOS or Linux** · Terminal

```sh
curl -LsSf https://astral.sh/uv/install.sh | sh
```

**Windows** · PowerShell

```powershell
winget install --id=astral-sh.uv -e
```

### 2. Install or update Privacy Scanner

Open a new terminal or PowerShell window. Run the same command on all three systems.

```sh
uv tool install --python 3.12 --reinstall https://github.com/kimpfajardo/privacy-scanner/releases/download/v1.0.0/privacy_scanner-1.0.0-py3-none-any.whl
```

Run this whenever you want to open the scanner.

```sh
privacy-scanner
```

If your shell can’t find `privacy-scanner`, run `uv tool update-shell` and open a new window.

## Start a scan

Press **Enter** for Live radar or **2** then **Enter** for a quick scan. Press **m** to return to the menu and **q** to quit.

Only scan networks you own or have permission to scan. Allow local network access if prompted. Bluetooth is optional.

See the [setup guide for your operating system](GUIDE.md#platform-setup) if a check is unavailable.

## Review a privacy alert

Quick scan explains what it found and where to change the setting. If a check can’t finish, the report marks it incomplete. A device name can suggest a camera or microphone, but it can’t tell you whether anything is recording.

![Quick scan showing a disabled firewall and Screen Sharing with suggested fixes](https://github.com/kimpfajardo/privacy-scanner/releases/download/v1.0.0/privacy-check.png)

## Find a nearby device

Choose **4** and enter part of a Bluetooth device’s name. Walk slowly and watch the signal change. Choose **5** to compare readings in four directions. Distance and direction are estimates.

![Bluetooth finder showing a stronger signal as the user approaches a pair of earbuds](https://github.com/kimpfajardo/privacy-scanner/releases/download/v1.0.0/finder.png)

*Screenshots show macOS with fictional devices and sample readings.*

[Controls, permissions and local storage](GUIDE.md) · [Release downloads](https://github.com/kimpfajardo/privacy-scanner/releases/tag/v1.0.0)
