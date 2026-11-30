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
git clone -b vg8054u-v2-25.12 https://github.com/USER/openwrt.git && cd openwrt
./scripts/feeds update -a && ./scripts/feeds install -a
echo CONFIG_TARGET_bmips=y > .config
echo CONFIG_TARGET_bmips_bcm63268=y >> .config
echo CONFIG_TARGET_bmips_bcm63268_DEVICE_comtrend_vg-8054u-v2=y >> .config
make defconfig && make -j$(nproc)
```

## Newer OpenWrt releases

Rebase the commits onto the new tag: `git rebase --onto v25.12.N v25.12.6`.
