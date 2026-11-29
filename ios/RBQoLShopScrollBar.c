/*
 * iOS glue for the optional "shop-scrollbar" QoL patch. RVAs are pinned to the
 * UUID-locked LINEPlay_Store (the runtime refuses any other main image). Each
 * slot must hold its stock value before anything is written.
 */

#include "RBQoLShopScrollBar.h"

#include "qol_scrollbar.h"

#include <stdbool.h>
#include <string.h>

enum {
    FN_BAR_CREATE = 0,
    FN_BAR_SET_CALLBACK,
    FN_BAR_SET_GAP,
    FN_BAR_SET_PAGE_COUNT,
    FN_BAR_SET_PAGE,
    FN_TABLE_SET_PAGE,
    FN_TABLE_SHOW_BUILTIN_BAR,
    FN_MIN_OFFSET,
    FN_N
};

/* Same functions as native/qol_android.c, in the same order. */
static const uintptr_t k_fn_rva[FN_N] = {
    0xC0A858,  /* NaPageScrollBar::Create */
    0xC0BC1C,  /* NaPageScrollBar::SetCallFunction */
    0xC0BC14,  /* NaPageScrollBar::SetScrollBarTouchAreaGap */
    0xC0B738,  /* NaPageScrollBar::SetPage(int,int) */
    0xC0B1D4,  /* NaPageScrollBar::SetPage(int,bool) */
    0x1944164, /* arts::CTableView::SetPage(int,bool) */
    0x1944B8C, /* arts::CTableView::SetVisibleScrollBar(bool) */
    0x1556534, /* cocos2d::extension::CCScrollView::minContainerOffset */
};

enum { SLOT_INTERIOR = 0, SLOT_FASHION, SLOT_FACE, SLOT_TOUCH, SLOT_N };

/* __DATA,__const vtable slots: each shop's CCTableViewDelegate (+0x310)
 * scrollViewDidScroll (a shared empty function on iOS), and NaPageScrollBar's
 * CCTouchDelegate (+0x130) ccTouchBegan thunk. */
static const struct {
    uintptr_t slot_rva;
    uintptr_t expect_rva;
} k_slot[SLOT_N] = {
    {0x1E57FA0, 0x6C58},
    {0x1F848F0, 0x6C58},
    {0x1E5EA70, 0x6C58},
    {0x1F14028, 0xC0B46C},
};

static void *const k_hook[SLOT_N] = {
    (void *)rb_qsb_hook_interior,
    (void *)rb_qsb_hook_fashion,
    (void *)rb_qsb_hook_face,
    (void *)rb_qsb_hook_touch_began,
};

/* iOS layouts differ from Android: the table tail is 24 bytes shorter, the
 * bar 8 bytes longer, and the shop delegate sits at +0x310. */
static const rb_qsb_layout k_layout = {
    .tv_paging = 0x2D8,
    .tv_cur_page = 0x2EC,
    .tv_page_w = 0x2FC,
    .tv_dir = 0x358,
    .sb_target = 0x308,
    .sb_page = 0x350,
    .sb_count = 0x354,
    .sb_drag = 0x358,
    .sb_rect = 0x360,
    .sb_touch_sub = 0x130,
    .shop_delegate = 0x310,
    .shop_table = {0x348, 0x350, 0x340},
};

static int g_installed;

static bool inside(uint64_t lo, uint64_t size, uint64_t rva, uint64_t n) {
    return rva >= lo && n <= size && rva - lo <= size - n;
}

int rb_ios_qol_shop_scrollbar_install(const rb_ios_qol_image *img) {
    void *fn[FN_N];
    void *orig[SLOT_N];
    void **slot[SLOT_N];
    rb_qsb_stock stock;
    int i;

    if (!img || img->base == 0) {
        return -1;
    }
    if (__atomic_load_n(&g_installed, __ATOMIC_ACQUIRE)) {
        return 0;
    }
    for (i = 0; i < FN_N; i++) {
        if (!inside(img->text_rva, img->text_size, k_fn_rva[i], 4)) {
            return -1;
        }
        fn[i] = (void *)(img->base + k_fn_rva[i]);
    }
    for (i = 0; i < SLOT_N; i++) {
        if (!inside(img->data_rva, img->data_size, k_slot[i].slot_rva, sizeof(void *)) ||
            (k_slot[i].slot_rva % sizeof(void *)) != 0 ||
            !inside(img->text_rva, img->text_size, k_slot[i].expect_rva, 4)) {
            return -1;
        }
        slot[i] = (void **)(img->base + k_slot[i].slot_rva);
        orig[i] = (void *)(img->base + k_slot[i].expect_rva);
        if (__atomic_load_n(slot[i], __ATOMIC_ACQUIRE) != orig[i]) {
            return -1;
        }
    }

    memset(&stock, 0, sizeof stock);
    stock.bar_create = (void *(*)(int, int, float))fn[FN_BAR_CREATE];
    stock.bar_set_callback = (void (*)(void *, void *, rb_qsb_bar_cb, intptr_t))fn[FN_BAR_SET_CALLBACK];
    stock.bar_set_gap = (void (*)(void *, float))fn[FN_BAR_SET_GAP];
    stock.bar_set_page_count = (void (*)(void *, int, int))fn[FN_BAR_SET_PAGE_COUNT];
    stock.bar_set_page = (void (*)(void *, int, bool))fn[FN_BAR_SET_PAGE];
    stock.table_set_page = (void (*)(void *, int, bool))fn[FN_TABLE_SET_PAGE];
    stock.table_show_builtin_bar = (void (*)(void *, bool))fn[FN_TABLE_SHOW_BUILTIN_BAR];
    stock.min_offset = (rb_qsb_point_ret(*)(void *))fn[FN_MIN_OFFSET];
    stock.shop_scroll[RB_QSB_INTERIOR] = (void (*)(void *, void *))orig[SLOT_INTERIOR];
    stock.shop_scroll[RB_QSB_FASHION] = (void (*)(void *, void *))orig[SLOT_FASHION];
    stock.shop_scroll[RB_QSB_FACE] = (void (*)(void *, void *))orig[SLOT_FACE];
    stock.touch_began = (bool (*)(void *, void *, void *))orig[SLOT_TOUCH];
    rb_qsb_configure(&k_layout, &stock);

    /* Runs from the image constructor, before the game creates any shop. */
    for (i = 0; i < SLOT_N; i++) {
        __atomic_store_n(slot[i], k_hook[i], __ATOMIC_RELEASE);
    }
    __atomic_store_n(&g_installed, 1, __ATOMIC_RELEASE);
    return 0;
}
