# luci-app-fap - status page for the BCM63268 FAP packet accelerator (fap.ko)
include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI status page for the FAP packet accelerator
LUCI_DEPENDS:=+luci-base +kmod-fap
LUCI_PKGARCH:=all
PKG_LICENSE:=GPL-2.0-only

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
