# BCM63268 FAP packet accelerator: own driver (fap.ko) + boot script + fapctl
include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=fap
PKG_RELEASE:=12
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define KernelPackage/fap
  SUBMENU:=Network Support
  TITLE:=BCM63268 FAP hardware flow offload
  DEPENDS:=@TARGET_bmips_bcm63268
  FILES:=$(PKG_BUILD_DIR)/fap.ko
endef

define KernelPackage/fap/description
 Drives the BCM63268 Forwarding Assist Processor (FAP) as an OpenWrt
 hardware flow offload target (nftables flowtable "Hardware flow offloading").
 Needs Broadcom's FAP firmware in /lib/firmware/fap4ke_image.bin, extracted
 from the device's own stock firmware (not included).
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)" modules
endef

define KernelPackage/fap/install
	$(INSTALL_DIR) $(1)/etc/init.d $(1)/usr/sbin $(1)/etc/hotplug.d/net
	$(INSTALL_BIN) ./files/fap.init $(1)/etc/init.d/fap
	$(INSTALL_BIN) ./files/fap.hotplug $(1)/etc/hotplug.d/net/30-fap-flowtable
	$(INSTALL_BIN) ./files/fapctl $(1)/usr/sbin/fapctl
endef

$(eval $(call KernelPackage,fap))
