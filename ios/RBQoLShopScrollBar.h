#ifndef RB_QOL_SHOP_SCROLLBAR_H
#define RB_QOL_SHOP_SCROLLBAR_H

#include <stdint.h>

/* Main executable bounds as RVAs from the Mach-O header. */
typedef struct rb_ios_qol_image {
    uintptr_t base;
    uint64_t text_rva;
    uint64_t text_size;
    uint64_t data_rva; /* RW __DATA; this binary keeps its vtables there */
    uint64_t data_size;
} rb_ios_qol_image;

/* Installs the optional "shop-scrollbar" QoL patch on the UUID-locked
 * LINEPlay_Store. Returns 0 on success; on failure nothing was written. */
int rb_ios_qol_shop_scrollbar_install(const rb_ios_qol_image *img);

#endif
