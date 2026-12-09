# S-UI Fast Liseck

A Linux control panel based on [S-UI](https://github.com/alireza0/s-ui) and sing-box. It supports Fast Liseck WireGuard, Shadowsocks, MASQUE, Hysteria 2, AnyTLS and Snell 6, with S-UI client management, routing, subscriptions and traffic accounting.

[Download the latest Linux release](https://github.com/alirezasj7/s-ui-fast-liseck/releases/latest) · [Install or upgrade](#install-on-linux) · [Set up MASQUE Worker](#cloudflare-worker-profiles) · [Set up Shadowsocks 2022](#shadowsocks-2022-udp-padding)

## Install on Linux

On a fresh **amd64 or arm64** server, run as root:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/alirezasj7/s-ui-fast-liseck/main/install.sh)
```

The installer verifies the release archive, starts the service and prints the panel address and a random first-login password. The panel defaults to port 2095 and the /app/ path. Use HTTPS for panel access and for downloading client profiles.

For an existing Fast Liseck installation, back up the panel database and use the in-panel update when it appears, or run the same installer command to upgrade.

## Shadowsocks 2022 UDP padding

1. Open **Inbounds → Add → Shadowsocks** or edit an existing Shadowsocks inbound. Choose a **Shadowsocks 2022** method and set the listen port.
2. Set **UDP reply size (bytes)** and save. Enter **0** to disable padding, **1400** to keep a padded IPv4 reply below a 1500-byte MTU, or **1510** to reproduce the earlier fixed size. An inbound with the old switch enabled still uses 1510 until you edit its size. AES-128 and AES-256 support individual client credentials. The 2022 ChaCha20 method uses a single inbound key.
3. Use any available listen port from 1 to 65535 and allow the required TCP and UDP traffic. On a server with port forwarding, set **Public port** under **Client side** to the forwarded port. Leaving it blank makes exported configurations follow the listen port.

The target includes the Shadowsocks headers and authentication tag. Replies already above the target retain their original size. The inbound's UDP socket permits fragmentation where the path MTU requires it. The numeric field uses [SIP022 padding](https://shadowsocks.org/doc/sip022.html#_3-2-3-main-header), which is specific to Shadowsocks 2022. TCP uses its standard framing.

Shadowsocks follows the panel's routing rules and default outbound. If a port accepts the connection and the client still gets a failed ping or HTTP error, check the effective outbound in the panel logs. For WARP, test an HTTPS endpoint such as `https://www.gstatic.com/generate_204`.

## MASQUE

1. Add a **MASQUE** inbound and select an enabled TLS certificate. Set the listen port and public host. Set **Public port** if the provider forwards a different port.
2. Select **HTTP/2 (TCP)** and enter the **TLS server name (SNI)** covered by the certificate. Allow TCP on the selected port. HTTP/2 carries the tunnel over TLS with no UDP framing.
3. Assign the inbound to a user under **Clients** and download their MASQUE JSON. Import it into [Throne Fast Liseck for Windows](https://github.com/alirezasj7/s-ui-fast-liseck/releases/download/fast-liseck-v1.6.25/Throne-Fast-Liseck-MASQUE-H2-Windows-x64.zip), select the profile, and click **Connect**. Keep the JSON private.

**HTTP/3 (UDP)** uses a UDP listen port and supports optional **1510-byte UDP framing**. Framing requires the path to carry fragmented UDP when the IPv4 path MTU is below 1538 bytes. The Windows build above and the command-line MASQUE helper support HTTP/3.

Both transports carry IPv4 CONNECT-IP traffic and follow the panel's inbound rules, outbound selection, and per-user traffic accounting.

Existing MASQUE HTTP/2 profiles and installed Throne clients work after upgrading the panel to 1.6.26. Reconnect to use the faster server. Download a fresh JSON profile if you change the transport, public endpoint, or SNI.

### Cloudflare Worker profiles

1. Activate `workers.dev` on your Cloudflare account. Create an account API token with **Workers Scripts Write**.
2. In **Settings → MASQUE Worker**, enter the Account ID, token, and the panel's full public HTTPS base URL. Use a DNS hostname with a trusted TLS certificate and include the panel web path. You can forward just the `masque-worker/profile` route under that path through an HTTPS reverse proxy. S-UI checks the route before deployment and uses the token only during deployment.
3. Assign a MASQUE inbound to a user. In **Clients**, use the cloud download icon to create a private link with a 1, 7, or 30 day lifetime. On the Worker page, choose **Download profile** for the JSON file or **Open in Throne** for direct import. If the Throne link handler is unavailable, choose **Copy Throne subscription link** and paste it into Throne. All options require the client and inbound to be enabled and the account to have remaining validity and quota.

On `workers.dev`, the Worker delivers the profile over HTTPS and the MASQUE client connects to the configured inbound. The existing client row shows upload, download, and quota for both directly downloaded and Worker-delivered profiles. A download link expires independently of a JSON file that was previously downloaded. To stop the connection, disable the client in S-UI.

#### WebSocket relay on workers.dev

1. Create two MASQUE **HTTP/2** inbounds with reachable public TCP ports. Under **Routing**, route one to a Direct outbound and the other to a Cloudflare WARP endpoint. Assign both inbounds to the client who should receive both profiles.
2. In **Settings → MASQUE Worker**, select the two inbounds under **Worker WebSocket with panel IP** and **Worker WebSocket with Cloudflare WARP**. Deploy the Worker. In **Clients**, use the cloud button next to each inbound to get its profile link.
3. Import with an updated Throne Fast Liseck core that supports `worker_relay`. The client connects over WebSocket to the Worker. The Worker forwards the encrypted MASQUE session to the selected inbound. The same client row tracks the combined traffic and quota.

The WARP profile uses the public IP assigned to the WARP endpoint. Its reported country varies with that endpoint and Cloudflare's location mapping. Changes to an inbound's public host or port require redeploying the Worker.

#### Send MASQUE traffic through the Worker

1. Select an enabled MASQUE **HTTP/2** inbound in the Worker settings. Its public TCP endpoint must be reachable by Cloudflare and use a public IP or a DNS-only hostname. Change the inbound endpoint in S-UI first and redeploy the Worker whenever the origin host or port changes.
2. Enter the Spectrum hostname and edge port you intend to use, then deploy. In the same Cloudflare account, create a Spectrum **Workers (TCP)** application for that hostname and port, select the deployed Worker as the origin, and keep TLS passthrough. This requires an eligible Pro, Business, or Enterprise zone. [Cloudflare Spectrum setup](https://developers.cloudflare.com/spectrum/how-to/route-tcp-traffic-to-a-worker/)
3. Download a fresh profile through the Worker link. It connects to the Spectrum address and keeps the SNI, certificate validation, and credentials of the S-UI inbound. S-UI still routes the traffic and enforces the client's quota. The Spectrum route uses HTTP/2 over TCP.

The workflow draws on the MASQUE transports in [Aether](https://github.com/CluvexStudio/Aether), the subscription workflow in [BPB Worker Panel](https://github.com/bia-pain-bache/BPB-Worker-Panel), and the guided Worker deployment in [BPB VPN](https://github.com/bia-pain-bache/BPB-VPN/).

## Add a Fast Liseck user

1. Open **Inbounds → Add → Fast Liseck (WireGuard)**. Enter the public IP or hostname and the local UDP listen port (9091 by default). If your provider forwards a different external UDP port, enter it under **Public UDP port**. For a mapping of external 3528 to local 9091, the panel listens on 9091 and downloads advertise 3528. Allow UDP in the server and hosting firewall. Use a DNS-only record when a web proxy/CDN cannot forward UDP.
2. Open **Clients**, add or edit a client and select the Fast Liseck inbound. Set **WireGuard devices** to 1–4 for this account. Use the client's download icon to choose a device and a UDP padding size, then save the private `.conf` file. Import a different device profile on each device you want to connect at the same time. They share the account's traffic limit and expiration. Choose 1360 bytes for current Fast Liseck profiles or 1510 bytes for clients that use legacy framing.
3. Disable the client or unassign the inbound to revoke the peer. Keep the panel database backed up. Its WireGuard keys are needed to preserve previously downloaded profiles.

New Fast Liseck inbounds start with the built-in WireGuard listener. Select WARP as the outbound in the panel to use it for all clients routed to that outbound. The installer provisions the optional Linux kernel gateway on systemd when its dependencies are available. To use it, turn on **Linux kernel WireGuard** under **Inbounds → Fast Liseck**. The gateway picks the first enabled inbound with this option. Both paths accept standard WireGuard datagrams as well as 1360-byte and legacy 1510-byte frames, so clients can use the same profile even if their importer ignores the frame-size comment.

## Linux kernel gateway

Use the one-line installer above on an existing installation to set up the gateway. The panel updater refreshes gateway files when it is already installed. The core starts with built-in WireGuard if its kernel routing listener cannot bind. An OpenRC installation uses the built-in WireGuard listener. Set `SUI_KERNEL_GATEWAY=0` before the installer command to skip gateway provisioning.

On a systemd server with Linux WireGuard, `wireguard-tools`, `nftables`, and Python 3, a manual gateway can also target a specific inbound. From this checkout run as root:

```bash
bash scripts/install-kernel-fast-liseck.sh --panel-routing INBOUND_ID PUBLIC_IPV4 WAN_INTERFACE
```

Set the inbound’s public host to the server IP or hostname and download the profile from **Clients**. The kernel service follows peer creation, removal, quota and expiry changes, and updates client traffic totals in the panel database. With `--panel-routing`, including on automatic installations, TCP and UDP pass through the panel's DNS and routing. Rules tied to an inbound tag can use `fast-liseck-kernel-routing` for traffic from the gateway. The internal listener uses port 19094.

The optional fourth positional argument leaves a relay IPv4 on the regular S-UI listener. The kernel gateway uses UDP ports 19092 and 51824 internally. Stop it with `systemctl stop s-ui-fast-liseck-kernel` to return the public port to regular S-UI routing.

## Existing S-UI installations

A clean install is the default. If replacing an existing S-UI install, back up its database and config first and remove dependencies on unsupported inbounds from routing rules and client assignments. Then rerun the installer with `SUI_MIGRATE_EXISTING=1`. The fork leaves unsupported records in the database, and their listeners do not start. Do not reuse a UDP port already occupied by an existing Fast Liseck gateway or another service.

## Upstream

The sections below describe the upstream project and its wider protocol and platform support. For this fork use the installer above.

# S-UI
**An Advanced Web Panel • Built on SagerNet/Sing-Box**

![](https://img.shields.io/github/v/release/alireza0/s-ui.svg)
![S-UI Docker pull](https://img.shields.io/docker/pulls/alireza7/s-ui.svg)
[![Go Report Card](https://goreportcard.com/badge/github.com/alireza0/s-ui)](https://goreportcard.com/report/github.com/alireza0/s-ui)
[![Downloads](https://img.shields.io/github/downloads/alireza0/s-ui/total.svg)](https://img.shields.io/github/downloads/alireza0/s-ui/total.svg)
[![License](https://img.shields.io/badge/license-GPL%20V3-blue.svg?longCache=true)](https://www.gnu.org/licenses/gpl-3.0.en.html)

> **Disclaimer:** This project is only for personal learning and communication, please do not use it for illegal purposes, please do not use it in a production environment

**If you think this project is helpful to you, you may wish to give a**:star2:

**Want to contribute?** See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, coding conventions, testing, and the pull request process.

[!["Buy Me A Coffee"](https://www.buymeacoffee.com/assets/img/custom_images/orange_img.png)](https://www.buymeacoffee.com/alireza7)

<a href="https://nowpayments.io/donation/alireza7" target="_blank" rel="noreferrer noopener">
   <img src="https://nowpayments.io/images/embeds/donation-button-white.svg" alt="Crypto donation button by NOWPayments">
</a>

## Quick Overview
| Features                               |      Enable?       |
| -------------------------------------- | :----------------: |
| Multi-Protocol                         | :heavy_check_mark: |
| Multi-Language                         | :heavy_check_mark: |
| Multi-Client/Inbound                   | :heavy_check_mark: |
| Advanced Traffic Routing Interface     | :heavy_check_mark: |
| Client & Traffic & System Status       | :heavy_check_mark: |
| Subscription Link (link/json/clash + info)| :heavy_check_mark: |
| Dark/Light Theme                       | :heavy_check_mark: |
| API Interface                          | :heavy_check_mark: |

## Supported Platforms
| Platform | Architecture | Status |
|----------|--------------|---------|
| Linux    | amd64, arm64, armv7, armv6, armv5, 386, s390x | ✅ Supported |
| Windows  | amd64, 386, arm64 | ✅ Supported |
| macOS    | amd64, arm64 | 🚧 Experimental |

## Screenshots

!["Main"](https://github.com/alireza0/s-ui-frontend/raw/main/media/main.png)

[Other UI Screenshots](https://github.com/alireza0/s-ui-frontend/blob/main/screenshots.md)

## Documentation

Full documentation lives in the [Wiki](https://github.com/alireza0/s-ui/wiki):

| Page | Contents |
|------|----------|
| [Subscription Service](https://github.com/alireza0/s-ui/wiki/Subscription-Service) | Subscription URLs, the three formats, response headers |
| [Subscription JSON Template](https://github.com/alireza0/s-ui/wiki/Subscription-JSON-Template) | Structure and supported keys of the sing-box subscription template |
| [Subscription Clash Template](https://github.com/alireza0/s-ui/wiki/Subscription-Clash-Template) | The Clash.Meta template, proxy groups and filters |
| [API Documentation](https://github.com/alireza0/s-ui/wiki/API-Documentation) | The token-authenticated REST API (`/apiv2`) |
| [Configuration Objects](https://github.com/alireza0/s-ui/wiki/Configuration-Objects) | Shape of the objects read and written through the API |
| [Settings Reference](https://github.com/alireza0/s-ui/wiki/Settings-Reference) | Every panel setting and its default |

## Default Installation Information
- Panel Port: 2095
- Panel Path: /app/
- Subscription Port: 2096
- Subscription Path: /sub/
- User/Password: admin

## Install & Upgrade to Latest Version

### Linux/macOS
```sh
bash <(curl -Ls https://raw.githubusercontent.com/alireza0/s-ui/master/install.sh)
```

#### Installer language

The installer is available in the same six languages as the panel: `en` (default), `fa`, `ru`, `vi`, `zhcn`, `zhtw`. Choose one with the `SUI_LANG` environment variable (when unset, your system `$LANG` is used as a hint):

```sh
SUI_LANG=fa bash <(curl -Ls https://raw.githubusercontent.com/alireza0/s-ui/master/install.sh)
```

### Alpine Linux
Alpine uses `apk` and OpenRC instead of `apt`/systemd. The install script detects Alpine automatically and sets up an OpenRC service. Since Alpine has no `bash` by default, install it first:

```sh
apk add bash
bash <(curl -Ls https://raw.githubusercontent.com/alireza0/s-ui/master/install.sh)
```

Manage the service with OpenRC: `rc-service s-ui start|stop|restart` and `rc-update add s-ui default`.

### Windows
1. Download the latest Windows release from [GitHub Releases](https://github.com/alireza0/s-ui/releases/latest)
2. Extract the ZIP file
3. Run `install-windows.bat` as Administrator
4. Follow the installation wizard

## Install legacy Version

**Step 1:** To install your desired legacy version, add the version to the end of the installation command. e.g., ver `v1.5.0`:

```sh
VERSION=v1.5.0 && bash <(curl -Ls https://raw.githubusercontent.com/alireza0/s-ui/$VERSION/install.sh) $VERSION
```

## Manual installation

### Linux/macOS
1. Get the latest version of S-UI based on your OS/Architecture from GitHub: [https://github.com/alireza0/s-ui/releases/latest](https://github.com/alireza0/s-ui/releases/latest)
2. **OPTIONAL** Get the latest version of `s-ui.sh` [https://raw.githubusercontent.com/alireza0/s-ui/master/s-ui.sh](https://raw.githubusercontent.com/alireza0/s-ui/master/s-ui.sh)
3. **OPTIONAL** Copy `s-ui.sh` to /usr/bin/ and run `chmod +x /usr/bin/s-ui`.
4. Extract s-ui tar.gz file to a directory of your choice and navigate to the directory where you extracted the tar.gz file.
5. Copy *.service files to /etc/systemd/system/ and run `systemctl daemon-reload`.
6. Enable autostart and start S-UI service using `systemctl enable s-ui --now`
7. Start sing-box service using `systemctl enable sing-box --now`

### Windows
1. Get the latest Windows version from GitHub: [https://github.com/alireza0/s-ui/releases/latest](https://github.com/alireza0/s-ui/releases/latest)
2. Download the appropriate Windows package (e.g., `s-ui-windows-amd64.zip`)
3. Extract the ZIP file to a directory of your choice
4. Run `install-windows.bat` as Administrator
5. Follow the installation wizard
6. Access the panel at http://localhost:2095/app

## Uninstall S-UI

### systemd
```sh
sudo -i

systemctl disable s-ui  --now

rm -f /etc/systemd/system/sing-box.service
systemctl daemon-reload

rm -fr /usr/local/s-ui
rm /usr/bin/s-ui
```

### Alpine (OpenRC)
```sh
rc-service s-ui stop
rc-update del s-ui default
rm -f /etc/init.d/s-ui

rm -fr /usr/local/s-ui
rm /usr/bin/s-ui
```

## Install using Docker

<details>
   <summary>Click for details</summary>

### Usage

**Step 1:** Install Docker

```shell
curl -fsSL https://get.docker.com | sh
```

**Step 2:** Install S-UI

> Docker compose method

```shell
mkdir s-ui && cd s-ui
wget -q https://raw.githubusercontent.com/alireza0/s-ui/master/docker-compose.yml
docker compose up -d
```

> Use docker

```shell
mkdir s-ui && cd s-ui
docker run -itd \
    -p 2095:2095 -p 2096:2096 -p 443:443 -p 80:80 \
    -v $PWD/db/:/app/db/ \
    -v $PWD/cert/:/root/cert/ \
    --name s-ui --restart=unless-stopped \
    alireza7/s-ui:latest
```

> Build your own image

```shell
git clone https://github.com/alireza0/s-ui
git submodule update --init --recursive
docker build -t s-ui .
```

</details>

## Manual run ( contribution )

<details>
   <summary>Click for details</summary>

### Build and run whole project
```shell
./runSUI.sh
```

### Clone the repository
```shell
# clone repository
git clone https://github.com/alireza0/s-ui
# clone submodules
git submodule update --init --recursive
```


### - Frontend

Visit [s-ui-frontend](https://github.com/alireza0/s-ui-frontend) for frontend code

### - Backend
> Please build frontend once before!

To build backend:
```shell
# remove old frontend compiled files
rm -fr web/html/*
# apply new frontend compiled files
cp -R frontend/dist/ web/html/
# build
go build -o sui main.go
```

To run backend (from root folder of repository):
```shell
./sui
```

</details>

## Languages

- English
- Farsi
- Vietnamese
- Chinese (Simplified)
- Chinese (Traditional)
- Russian

## Features

- Supported protocols:
  - General:  Mixed, SOCKS, HTTP, HTTPS, Direct, Redirect, TProxy
  - V2Ray based: VLESS, VMess, Trojan, Shadowsocks
  - Other protocols: ShadowTLS, Hysteria, Hysteria2, Naive, TUIC
- Supports XTLS protocols
- An advanced interface for routing traffic, incorporating PROXY Protocol, External, and Transparent Proxy, SSL Certificate, and Port
- An advanced interface for inbound and outbound configuration
- Clients’ traffic cap and expiration date
- Displays online clients, inbounds and outbounds with traffic statistics, and system status monitoring
- Subscription service with ability to add external links and subscription
- HTTPS for secure access to the web panel and subscription service (self-provided domain + SSL certificate)
- Dark/Light theme

## Environment Variables

<details>
  <summary>Click for details</summary>

### Usage

| Variable       |                      Type                      | Default       |
| -------------- | :--------------------------------------------: | :------------ |
| SUI_LOG_LEVEL  | `"debug"` \| `"info"` \| `"warn"` \| `"error"` | `"info"`      |
| SUI_DEBUG      |                   `boolean`                    | `false`       |
| SUI_BIN_FOLDER |                    `string`                    | `"bin"`       |
| SUI_DB_FOLDER  |                    `string`                    | `"db"`        |
| SINGBOX_API    |                    `string`                    | -             |

</details>

## SSL Certificate

<details>
  <summary>Click for details</summary>

### Certbot

```bash
snap install core; snap refresh core
snap install --classic certbot
ln -s /snap/bin/certbot /usr/bin/certbot

certbot certonly --standalone --register-unsafely-without-email --non-interactive --agree-tos -d <Your Domain Name>
```

</details>

## Third-party Projects

Community-made projects built around S-UI. These are not affiliated with or maintained by S-UI — use them at your own discretion:

- [itning/reset-s-ui-traffic](https://github.com/itning/reset-s-ui-traffic) — periodic traffic reset for all users
- [zqh2333/s-ui-traffic-reset](https://github.com/zqh2333/s-ui-traffic-reset) — traffic reset tool
- [Sownix21/SUI-Bot](https://github.com/Sownix21/SUI-Bot) - telegram bot
- [Android App](https://github.com/Sownix21/SUI-Node) - multi panel controller

> Building something on top of S-UI (a Telegram bot, monitoring, automation, ...)? Open an issue/PR to get it listed here.

## Star History

<a href="https://www.star-history.com/?repos=alireza0%2Fs-ui&type=date&releases=&legend=bottom-right">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=alireza0/s-ui&type=date&theme=dark&legend=bottom-right" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=alireza0/s-ui&type=date&legend=bottom-right" />
   <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=alireza0/s-ui&type=date&legend=bottom-right" />
 </picture>
</a>
