# Comtrend VG-8054u v2 board extras: first-boot defaults (FAP offload on) and a
# sysupgrade keep list for the Broadcom firmware files the owner extracted.
include $(TOPDIR)/rules.mk

PKG_NAME:=vg8054u-v2-base
PKG_RELEASE:=4
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/vg8054u-v2-base
  SECTION:=base
  CATEGORY:=Base system
  TITLE:=Comtrend VG-8054u v2 board defaults
  DEPENDS:=@TARGET_bmips_bcm63268
endef

define Package/vg8054u-v2-base/description
 First-boot defaults for the Comtrend VG-8054u v2 (hardware flow offload on),
 and a sysupgrade keep list so the FAP and Wi-Fi firmware files extracted
 from the stock firmware survive upgrades.
endef

define Build/Compile
endef

define Package/vg8054u-v2-base/install
	$(INSTALL_DIR) $(1)/etc/uci-defaults $(1)/lib/upgrade/keep.d
	$(INSTALL_BIN) ./files/90-vg8054u-v2-defaults $(1)/etc/uci-defaults/90-vg8054u-v2-defaults
	$(INSTALL_DATA) ./files/vg8054u-v2.keep $(1)/lib/upgrade/keep.d/vg8054u-v2
endef

$(eval $(call BuildPackage,vg8054u-v2-base))
