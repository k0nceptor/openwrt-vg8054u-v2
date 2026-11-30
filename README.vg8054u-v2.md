# OpenWrt 25.12 for the Comtrend VG-8054u v2 (unofficial fork)

This branch is OpenWrt **v25.12.6** plus a few commits that add the **Comtrend VG-8054u v2**
(O2 CZ, BCM63169). It is not part of OpenWrt and not submitted upstream.

- Written with AI assistance (Claude), tested on one router.
- No warranty. Only flash it if you can recover over serial.
- Not maintained. Anyone may use, fix, rebase or upstream any of it (GPL-2.0).

## What the commits add

| | |
| --- | --- |
| Device | device tree, real WAN port, LAN/WAN/USB/FXS LEDs |
| Wi-Fi | on-chip 2.4 GHz (bcma host + brcmsmac core rev 22), WPA2 with hardware crypto |
| FAP | `kmod-fap`: hardware NAT offload through both cores of the SoC's packet processor (OpenWrt "Hardware flow offloading"), wired and towards Wi-Fi; flows from Wi-Fi take a short path in the driver |
| LuCI | Status › Packet Accelerator |

`git log v25.12.6..` lists every change.

## Firmware not included

The FAP firmware and the Wi-Fi microcode are Broadcom's, so they are not in this repo.
Cut them out of your own O2 stock firmware (unpacked rootfs, e.g. `binwalk -e`), the way
`b43-fwcutter` does for b43:

```
package/vg8054u-v2/firmware/vg8054u-v2-fwcutter -w fw path/to/stock-rootfs
```

It needs only python3, checks every file against the tested build and prints the `scp`
command. On the router the files live in `/lib/firmware/` and survive sysupgrade.
Without them the router works as plain OpenWrt: no Wi-Fi, no hardware offload.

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

- Tested on one unit, as the main router on a 500/500 PPPoE (VLAN) line. IPv6 was not tested.
- DSL modem and phone ports are not supported.
- The Wi-Fi `txpower` setting is ignored; the radio uses the power from the board's SROM data.
- A few hundred offloaded flows per FAP core; anything beyond that takes the normal software path.
- If a FAP core stops answering, the other core takes over its traffic; if both stop, forwarding continues in software.

## For anyone who wants to upstream this

Everything here is GPL-2.0 and you are welcome to take it, rework it and submit it under your
own sign-off. No need to ask. How I would rate the parts:

| Part | Chance | Notes |
| --- | --- | --- |
| Device tree, image, LEDs, board scripts | good | drop the fork-only packages from `DEVICE_PACKAGES` first |
| b53 port LED patch (950) | fair | belongs in Linux first |
| bcma SHIM host (951), brcmsmac rev 22 patches | fair | belong in Linux wireless first; tested on one board |
| `kmod-fap` | poor | needs Broadcom's firmware, was written from reverse engineering the stock driver, patches four instructions of the firmware in RAM to start the second core, and writes switch registers directly instead of going through DSA |

Bugs and questions: open an issue on this repo.

## License

GPL-2.0-only, like OpenWrt. Broadcom's FAP and Wi-Fi firmware is not part of this repo and not covered.

One exception to "no vendor binaries": `package/vg8054u-v2/vg8054u-v2-cferam` holds the router's
second-stage bootloader (CFE RAM), unmodified from the stock firmware. Every image for this flash
layout has to carry one, OpenWrt ships them for other boards in `openwrt/bcm63xx-cfe`, and the
VG-8050 one does not accept this board's ID.
