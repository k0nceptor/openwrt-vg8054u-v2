# Second-stage CFE (CFE RAM) of the Comtrend VG-8054u v2, unmodified, from the O2 CZ
# stock firmware SB01-S412TO2-C02_R01_A03 (CFE 1.0.38-112.118-47). The image must
# carry one; the VG-8050 one does not know board 963169P-1861N6 and stops at
# "Board is not initialized properly" on the first boot. Same role as the files in
# openwrt/bcm63xx-cfe, which has none for this board.
include $(TOPDIR)/rules.mk

PKG_NAME:=vg8054u-v2-cferam
PKG_RELEASE:=1

PKG_FLAGS:=nonshared

include $(INCLUDE_DIR)/package.mk

define Package/vg8054u-v2-cferam
  SECTION:=boot
  CATEGORY:=Boot Loaders
  DEPENDS:=@TARGET_bmips_bcm63268
  TITLE:=CFE RAM for the Comtrend VG-8054u v2
  DEFAULT:=y
endef

define Package/vg8054u-v2-cferam/description
  CFE RAM binary for the Comtrend VG-8054u v2 (Broadcom/Comtrend, not GPL).
endef

define Build/Compile
	true
endef

define Package/vg8054u-v2-cferam/install
	true
endef

define Build/InstallDev
	$(INSTALL_DIR) $(STAGING_DIR_IMAGE)/$(PKG_NAME)
	$(INSTALL_DATA) ./files/cferam.000 $(STAGING_DIR_IMAGE)/$(PKG_NAME)/
endef

$(eval $(call BuildPackage,vg8054u-v2-cferam))
