# Comtrend VG-8054u v2 board extras: first-boot defaults (FAP offload on), the
# first-boot cut of the Broadcom firmware from the stock flash slot, and a
# sysupgrade keep list for those files.
include $(TOPDIR)/rules.mk

PKG_NAME:=vg8054u-v2-base
PKG_RELEASE:=6
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/vg8054u-v2-base
  SECTION:=base
  CATEGORY:=Base system
  TITLE:=Comtrend VG-8054u v2 board defaults
  DEPENDS:=@TARGET_bmips_bcm63268 +ucode +ucode-mod-fs +ucode-mod-digest
endef

define Package/vg8054u-v2-base/description
 First-boot defaults for the Comtrend VG-8054u v2 (hardware flow offload on),
 vg8054u-v2-fwcut, which cuts the FAP and Wi-Fi firmware out of the stock
 firmware left in the other flash slot on first boot, vg8054u-v2-stock, which
 boots that stock firmware again, and a sysupgrade keep list so the firmware
 files survive upgrades.
endef

define Build/Compile
endef

define Package/vg8054u-v2-base/install
	$(INSTALL_DIR) $(1)/etc/uci-defaults $(1)/lib/upgrade/keep.d $(1)/etc/init.d $(1)/usr/sbin
	$(INSTALL_BIN) ./files/90-vg8054u-v2-defaults $(1)/etc/uci-defaults/90-vg8054u-v2-defaults
	$(INSTALL_DATA) ./files/vg8054u-v2.keep $(1)/lib/upgrade/keep.d/vg8054u-v2
	$(INSTALL_BIN) ./files/fwcut.init $(1)/etc/init.d/vg8054u-v2-fwcut
	$(INSTALL_BIN) ./files/vg8054u-v2-fwcut $(1)/usr/sbin/vg8054u-v2-fwcut
	$(INSTALL_BIN) ./files/vg8054u-v2-stock $(1)/usr/sbin/vg8054u-v2-stock
endef

$(eval $(call BuildPackage,vg8054u-v2-base))
