# OpenWrt 25.12 for the Comtrend VG-8054u v2 (unofficial fork)

This branch is OpenWrt **v25.12.6** plus a few commits that add the **Comtrend VG-8054u v2**
(O2 CZ, BCM63169). It is not part of OpenWrt and not submitted upstream.

- Written with AI assistance (Claude), tested on two routers.
- No warranty. If an install goes wrong, a serial console (J305, 115200 8N1) is the way back in.
- Hobby project. Fixes happen when I get to them, no promises. Anyone may use, fix, rebase or upstream any of it (GPL-2.0).

## What the commits add

| | |
| --- | --- |
| Device | device tree, real WAN port, LAN/WAN/USB/FXS LEDs |
| Wi-Fi | on-chip 2.4 GHz (bcma host + brcmsmac core rev 22), WPA2 with hardware crypto |
| FAP | `kmod-fap`: hardware NAT offload through both cores of the SoC's packet processor (OpenWrt "Hardware flow offloading"), wired and towards Wi-Fi; flows from Wi-Fi take a short path in the driver |
| LuCI | Status › Packet Accelerator |

`git log v25.12.6..` lists every change.

## Install

From the stock O2 firmware, no serial console needed:

1. Give the PC the address 192.168.1.2/24 and connect it to a LAN port.
2. Power off. Hold the reset pinhole, power on, keep holding for about 20 seconds.
3. Open `http://192.168.1.1` (CFE's "Update Software" page) and upload the `...-squashfs-cfe.bin` image
   from the [releases page](https://github.com/k0nceptor/openwrt-vg8054u-v2/releases) or your own build.
4. Wait. The router restarts by itself; the first boot can sit quiet for a few minutes.

CFE writes the image into the flash slot the stock firmware is not running from, so the stock
firmware stays in the other one. Later upgrades from inside OpenWrt use the `sysupgrade.bin`.
Do not install through CFE a second time unless you mean to: that overwrites the stock slot.

## Broadcom firmware

The FAP firmware and the Wi-Fi microcode are Broadcom's and are not in this repo. On the first
boot OpenWrt mounts the stock firmware in the other slot read-only and cuts them out
(`vg8054u-v2-fwcut`, results checked against the tested build). They land in `/lib/firmware/`
and survive sysupgrade. Nothing to do by hand.

If the stock slot is gone, cut them on a PC from an unpacked stock rootfs and copy them over:

```
package/vg8054u-v2/firmware/vg8054u-v2-fwcutter -w fw path/to/stock-rootfs
```

Without the files the router works as plain OpenWrt: no Wi-Fi, no hardware offload.

## Back to the stock firmware

```
vg8054u-v2-stock -y
```

then pull the power plug and plug it back in. It makes CFE boot the stock firmware still sitting
in the other slot. To return to OpenWrt, install it again as above.

## Build

```
git clone -b vg8054u-v2-25.12 https://github.com/k0nceptor/openwrt-vg8054u-v2.git && cd openwrt-vg8054u-v2
./scripts/feeds update -a && ./scripts/feeds install -a
echo CONFIG_TARGET_bmips=y > .config
echo CONFIG_TARGET_bmips_bcm63268=y >> .config
echo CONFIG_TARGET_bmips_bcm63268_DEVICE_comtrend_vg-8054u-v2=y >> .config
make defconfig && make -j$(nproc)
```

## Newer OpenWrt releases

Rebase the commits onto the new tag: `git rebase --onto v25.12.N v25.12.6`.

## Known limits

- Tested on two units: one as the main router on a 500/500 PPPoE (VLAN) line, one for the install,
  first boot, sysupgrade and return to stock in both flash slot layouts.
- Only the O2 CZ firmware SB01-S412TO2-C02_R01_A03 was tried; the firmware cut refuses anything else.
- The phone (FXS) ports are not supported.
- IPv6 works (tried over PPPoE with a delegated prefix) but is not offloaded: it is routed in
  software, about 70-100 Mbit/s.
- The Internet LED follows the WAN port, not the PPPoE session.
- USB storage needs `kmod-usb-storage` and a filesystem package installed.
- The Wi-Fi `txpower` setting is ignored; the radio uses the power from the board's SROM data.
- A few hundred offloaded flows per FAP core; anything beyond that takes the normal software path.
- The FAP matches flows by arrival port and addresses only, and the four LAN jacks are one arrival
  port to it. If you split the LAN jacks into separate networks, a wired device that forges another
  network's address can inject packets into that network's offloaded connections.
- If a FAP core stops answering, the other core takes over its traffic; if both stop, forwarding continues in software.

## For anyone who wants to upstream this

Everything here is GPL-2.0 and you are welcome to take it, rework it and submit it under your
own sign-off. No need to ask. How I would rate the parts:

| Part | Chance | Notes |
| --- | --- | --- |
| Device tree, image, LEDs, board scripts | good | drop the fork-only packages from `DEVICE_PACKAGES` first |
| b53 port LED patch (950) | fair | belongs in Linux first |
| bcma SHIM host (951), brcmsmac rev 22 patches | fair | belong in Linux wireless first; tested on one board model, two units |
| `kmod-fap` | poor | needs Broadcom's firmware, was written from reverse engineering the stock driver, patches four instructions of the firmware in RAM to start the second core, and writes switch registers directly instead of going through DSA |

Bugs and questions: open an issue on this repo.

## License

GPL-2.0-only, like OpenWrt. Broadcom's FAP and Wi-Fi firmware is not part of this repo and not covered.

One exception to "no vendor binaries": `package/vg8054u-v2/vg8054u-v2-cferam` holds the router's
second-stage bootloader (CFE RAM), unmodified from the stock firmware. Every image for this flash
layout has to carry one, OpenWrt ships them for other boards in `openwrt/bcm63xx-cfe`, and the
VG-8050 one does not accept this board's ID.
