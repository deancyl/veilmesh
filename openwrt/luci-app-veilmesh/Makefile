# SPDX-License-Identifier: MIT
# OpenWrt 23.05 / 24.10 & iStoreOS LuCI package Makefile for VeilMesh.

include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI support for VeilMesh
LUCI_DESCRIPTION:=Modern client-side JavaScript LuCI interface for VeilMesh private P2P mesh daemon with fw4 and OpenClash/PassWall coexistence diagnostics.
LUCI_DEPENDS:=+luci-base +veilmesh
LUCI_PKGARCH:=all

PKG_LICENSE:=MIT
PKG_MAINTAINER:=VeilMesh Contributors

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
