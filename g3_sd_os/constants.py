"""Build 35808 (01.00.1500) verification pins and layout constants.

This module contains only hashes, memory-layout constants, and stock file paths
used to fail-closed when verifying files extracted from the user's own goggles.
No proprietary DJI binaries or file contents are stored in this repository.
"""

from __future__ import annotations

# Target stock firmware identity (fail-closed on any other build)
BUILD_INCREMENTAL = "35808"
FIRMWARE_VERSION = "01.00.1500"
KERNEL_RELEASE = "5.4.123-rt59-g9f5c230d0af7-ab35808"
KERNEL_VERSION_PREFIX = "#4 SMP PREEMPT_RT "

# Kernel physical/virtual footprint on retail build 35808
PAGE_SIZE = 4096
KERNEL_PHYS_START = 0x00080000
KERNEL_IMAGE_SIZE = 30_068_736  # 0x1CAD000
INIT_OFFSET = 0x00E60000
INIT_PHYS_START = KERNEL_PHYS_START + INIT_OFFSET  # 0x00EE0000
INIT_SIZE = 0x00090000  # 576 KiB (144 pages)
INIT_TEXT_SIZE = 0x00036A1C  # _sinittext (0xe60000) .. _einittext (0xe96a1c)

# Retail kexec load window
KEXEC_MEM_MIN = "0x5000000"
KEXEC_MEM_MAX = "0x1dffffff"

# Hardware DT paths
DT_EMMC = "/soc/ahb@f0000000/dwmmc0@f9300000"
DT_SD = "/soc/ahb@f0000000/dwsd0@f9304000"
DT_VISUB = "/soc/scmi/protocol@11/vi_mctf_sub"
DT_CAMERA = "/soc/cam_loader"

# Reserved ramoops layout
RAMOOPS_ADDRESS = 0x3B900000
RAMOOPS_SIZE = 0x100000

# Stock verification hashes on retail build 35808
STOCK_SYSTEM_MAP_SHA256 = "a53f5d10b8807080ec1aceed7d1fa5f564125ba615f3b3bd7ff3ad7236133bde"
STOCK_INIT_TEXT_SHA256 = "53ace1085e18ef99ffba268dd0b4025ce18fa041ae6c51af29ff0758802206b5"
STOCK_FDT_SHA256 = "53f3a56ee0846ce0beaa56edd267f0030723ff1f603e8bd41eb500ad1b3dae64"
STOCK_INIT_BIN_SHA256 = "34ef4e4241b054e1f083e32265d7a5a4ec32c8aeed9297dc692c5bac883013bb"
STOCK_VENDOR_BUILD_PROP_SHA256 = "b7872c2f162acd1f13bf51193fa62bbadb2f378e3de631abd041389e0baf3170"
STOCK_GPS_HAL_SHA256 = "57a7043d91e83775ac792c641e122f5cfc61703ce01225d068bc6d34dda79cfe"
NATARTOS_GPS_PROXY_SHA256 = "64766260b132c66bfabacede76e7829a74d2c2b4ccafac9484ecf68ad96ef490"
STOCK_LOGO_SHA256 = "f97c84296cbff116ffea5ce8235460f4f44be7a20b58e68ed34f2a1dd37f06d6"
STOCK_VENDOR_UUID = "57f8f4bc-abf4-655f-bf67-946fc0f9f25b"

# Stock Iris display firmware hashes (extracted from user's /vendor/firmware/iris/)
STOCK_IRIS_FIRMWARE_SHA256 = {
    "iris6.fw": "a5a14e1fc1f9fd01f16e4c93bdabfe1fe9faac8921e5c823d728418145c3d858",
    "p11_iris6_ccf1b.fw": "2c3328904409f90765f0ea8fed4af3956f6b170647e19873112b4f1119afd6fb",
    "p11_iris6_ccf2b.fw": "2f67c4ec82d27c6b8700b235831b911074ef91000263ad8b8cb469ecd91b4f2e",
    "p11_iris6_ccf3b.fw": "85833ca56484c91f2539bb3d38b683d4fd4f3ebb2dc2cad149610e021e3495a7",
}

# Stock init / config files extracted from the user's goggles to generate sdsvc.x & DVR overlay
STOCK_ROOT_FILES = {
    "stock_init.rc": ("/init.rc", "c16011d67fb9c3db36f70e97b919a23ca333c26083f49567f89088c92d86f2b3"),
    "stock_init.devtmpfs.rc": ("/init.devtmpfs.rc", "440ada40e1fdd6385601b533f755790e0845ca49289cb6b459c787d78d0a0b42"),
    "stock_init.environ.rc": ("/init.environ.rc", "3ea9d09508e10ae4b0172302d4ad4554c786cc6ee7351f4c06fa2db73a80c7c7"),
}

STOCK_SYSTEM_INIT_FILES = {
    "logd.rc": "6d3fe9cb8cab00efe90645e9864d852e23c440ba4f0ba79b37d4886a80356db2",
    "servicemanager.rc": "044ab296b26ea962354c1f904ecffe49960f757f7d0c20c24c0426d8003ae4a2",
    "dji_glasses.rc": "0816e36e19ce10fec01efe0fb4cf3994f7b9307943ffd86d760d0349f200a181",
    "dji_media_server.rc": "d0a4209335fdb18769c9a49e0e28369a1db552694427376ec89e601083698ad2",
    "dji_system.rc": "f29b665b6c7bb1246ddeea31b7544421b254a0fa02764a82f96acc758dd5408c",
    "dji_media_player.rc": "013e038378d9adb07b0107f5fc361c4a331e64b50ed34331144b76d6142a7a97",
    "dji_camera3.rc": "d416babd88029a760480efab9ab2d6fa25ebeb5b21b439bf397d1a9b6d9ebd06",
    "dji_arhome.rc": "6f7f294385d1cabfbba5f00fc01d4e870ce93f89511e7d7a66948e125ceb2ffb",
    "init.e3t.rc": "27a78ffe3a4d7e9ef6c6327fd1f3467d00594dd5a1f04e09a5c97bb626e9eee0",
    "dji_audio.rc": "5630f9d9526c4af7cbfa90e0d99091425320973fdb5fa26fe87b31f34c844ae4",
    "dji_blackbox.rc": "86215558f9ac25810996b0d34f3f387c07d7ec0ef1ed3abb40fe11974d44f17e",
    "dji_charger.rc": "b3d6ee343712eb82893bbb94aab011932144b802af46af3e0a06748089bcc845",
    "cam_log_dump.rc": "e8e38f012702b01f38f009831becd39e31ca7c2a965860addef99cd98e59b197",
    "tombstoned.rc": "1224a6de9b2708d606d21ad52d61df0b03925252f09d983b5889940456e95f67",
    "android.hardware.configstore@1.1-service.rc": "479e8182b470ac2901414a0d27e4c3d3b7f9fc1afdbe80bc17db45feeab7d042",
    "dji_agent.rc": "ef1c923cee2d49bc82fb7306279daf1907c48848caa3bcee2ff39a5fdbc4be2c",
    "dji_ftpd.rc": "98e13b2123ba55deed4dc65c634f1b985240cfd15592f0891f6059972d7cad07",
    "vold.rc": "7be60d01709d6fd2fe6349d6b6af41c04608d81a982195d7f5febdc310d36f11",
    "init.log.rc": "11fc2d6d845736c84d050be875677a75dd7af140c472792a572c81984cf5ab45",
}

STOCK_CONFIG_FILES = {
    "product_config.sh": ("/system/bin/product_config.sh", "00de97f581aecf7b2b7c7442598a0fbc0582495d32ee2590966dd0a543e47c5b"),
    "dji.json": ("/system/etc/dji.json", "3d2858884dfb10e2d3d1f7af6b85f9204efb5ca7f8b6c819c4bdd85277eded95"),
    "fstab.e3t": ("/vendor/etc/fstab.e3t", "757ce6df4cf1b6cb55e167b244c91016bec699ba0c077452d263ffa8e754ba7e"),
    "media_storage_conf.json": ("/system/etc/media_storage_conf.json", "4c43620bcf1b32832ce7c59a4eaa2e914e6e073c8e9edb14d7e9935460e9d709"),
}

# Stock kernel modules loaded by sdsvc.x (hashed on device during extract and verified in initramfs)
STOCK_MODULES = (
    "icc_chnl", "camecg_drv", "ask_dsp_pm", "ask_dsp_driver", "vc_encoder_pm_jpeg",
    "codec_pm", "codec_h265e_e3t", "codec_cdma_e3t", "codec_r2t_e3t", "codec_h264e_e3t",
    "vc_encoder", "vc_decoder", "dji_wl", "snd-soc-simple-card-utils", "snd-soc-simple-card",
    "designware_i2s", "snd-soc-dji-dummy-codec", "snd-hwdep", "snd-rawmidi", "snd-usbmidi-lib",
    "cfg80211", "ecc", "ecdh_generic", "bluetooth", "hci_uart", "spi-nrf52810-rx",
    "spi-slave-nrf52810-rx", "snd-usb-audio",
)

STOCK_MODULE_OPTIONS = {
    "vc_encoder_pm_jpeg": "enable_auto_suspend=1 platform=e3t",
    "codec_h265e_e3t": "enable_auto_suspend=1",
    "codec_cdma_e3t": "enable_auto_suspend=1",
    "codec_r2t_e3t": "enable_auto_suspend=1",
    "codec_h264e_e3t": "enable_auto_suspend=1",
    "vc_decoder": "platform=e3t",
}

# Stock early mount RC hash on G3ROOT before SD provisioning
STOCK_EARLY_MOUNT_RC_SHA256 = "4b5346a79275137284d74718a9131e780c0d5dc04e17e8b096eeeb08fd6a1c4e"

# Upstream Alpine AArch64 initramfs (supplies open-source BusyBox + musl for initramfs)
ALPINE_INITRAMFS_URL = "https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/aarch64/netboot/initramfs-virt"
