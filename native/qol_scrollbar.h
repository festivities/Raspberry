#ifndef RASPBERRY_QOL_SCROLLBAR_H
#define RASPBERRY_QOL_SCROLLBAR_H

/*
 * Optional QoL patch "shop-scrollbar": put the Closet's draggable page bar
 * (the game's own NaPageScrollBar, "CURRENT / LAST") under the Interior,
 * Fashion and Face shop item grids. Platform-neutral core; the Android and
 * iOS glue fill the layout and stock pointers, publish them with
 * rb_qsb_configure, then point the game's slots at the rb_qsb_hook_* functions.
 *
 * Only the game thread calls the hooks. Nothing here changes compatibility,
 * routing, sign-in or server traffic.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { RB_QSB_INTERIOR = 0, RB_QSB_FASHION, RB_QSB_FACE, RB_QSB_SHOP_N };

/* Tag of our bar inside the grid's parent node ("RBSB"). */
#define RB_QSB_TAG 0x52425342

typedef struct rb_qsb_layout {
    size_t tv_paging;   /* arts::CTableView: u8 paging enabled */
    size_t tv_cur_page; /* i32 current page */
    size_t tv_page_w;   /* f32 paging width */
    size_t tv_dir;      /* i32 direction, 0 = horizontal */
    size_t sb_target;   /* NaPageScrollBar: callback target pointer */
    size_t sb_page;     /* i32 current page */
    size_t sb_count;    /* i32 page count */
    size_t sb_drag;     /* u8 touch in progress */
    size_t sb_rect;     /* CCRect of the track in bar space */
    size_t sb_touch_sub;  /* CCTouchDelegate subobject offset */
    size_t shop_delegate; /* shop's CCTableViewDelegate subobject offset */
    size_t shop_table[RB_QSB_SHOP_N]; /* shop's main item table pointer */
} rb_qsb_layout;

/*
 * CCPoint is returned through x8 on arm64 (non-trivial copy constructor). A
 * composite larger than 16 bytes makes a C caller do the same; the callee
 * writes only x and y.
 */
typedef struct rb_qsb_point_ret {
    float x;
    float y;
    unsigned char unused[16];
} rb_qsb_point_ret;

typedef void (*rb_qsb_bar_cb)(void *target, void *bar);

typedef struct rb_qsb_stock {
    void *(*bar_create)(int dir, int type, float width);
    void (*bar_set_callback)(void *bar, void *target, rb_qsb_bar_cb fn, intptr_t adj);
    void (*bar_set_gap)(void *bar, float gap);
    void (*bar_set_page_count)(void *bar, int page, int count);
    void (*bar_set_page)(void *bar, int page, bool animated);
    void (*table_set_page)(void *table, int page, bool animated);
    void (*table_show_builtin_bar)(void *table, bool visible);
    rb_qsb_point_ret (*min_offset)(void *scroll_view);
    /* Original slot values. */
    void (*shop_scroll[RB_QSB_SHOP_N])(void *delegate, void *view);
    bool (*touch_began)(void *sub, void *touch, void *event);
} rb_qsb_stock;

/* Copies and publishes the config. Call once, before patching any slot. */
void rb_qsb_configure(const rb_qsb_layout *layout, const rb_qsb_stock *stock);

/* Replacements for each shop's main-table scrollViewDidScroll slot. */
void rb_qsb_hook_interior(void *delegate, void *view);
void rb_qsb_hook_fashion(void *delegate, void *view);
void rb_qsb_hook_face(void *delegate, void *view);
/* Replacement for NaPageScrollBar's CCTouchDelegate ccTouchBegan slot. */
bool rb_qsb_hook_touch_began(void *sub, void *touch, void *event);

/* Stock arts::CTableView::SetPage page count, floored at 1. */
int rb_qsb_page_count(float min_offset_x, float page_w);

#endif
