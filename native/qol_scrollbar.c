#include "qol_scrollbar.h"

#include <string.h>

/*
 * cocos2d-x 2.2.5 CCNode vtable byte offsets and CCScrollView fields. Verified
 * identical in the locked Android arm64 libgame.so and iOS LINEPlay_Store.
 */
enum {
    VT_GET_SCALE_X = 104,
    VT_SET_POSITION = 152,
    VT_GET_POSITION = 160,
    VT_GET_CONTENT_SIZE = 280,
    VT_SET_VISIBLE = 288,
    VT_IS_VISIBLE = 296,
    VT_ADD_CHILD = 416,
    VT_GET_CHILD_BY_TAG = 424,
    VT_GET_PARENT = 456,
    VT_GET_TAG = 560,
    SV_VIEW_W = 472
};

#define QSB_Z 100
#define QSB_GAP 20.0f /* touch band around the track, as in the Closet */
#define QSB_MAX_PAGES 10000
#define QSB_MAX_DEPTH 64

static rb_qsb_layout g_l;
static rb_qsb_stock g_s;
static int g_ready;

#define AT(p, off, T) (*(T *)((char *)(p) + (off)))

static void *vfn(void *obj, size_t off) {
    return AT(AT(obj, 0, void *), off, void *);
}

static void *node_parent(void *n) {
    return ((void *(*)(void *))vfn(n, VT_GET_PARENT))(n);
}

static void *node_child(void *n, int tag) {
    return ((void *(*)(void *, int))vfn(n, VT_GET_CHILD_BY_TAG))(n, tag);
}

static int node_tag(void *n) {
    return ((int (*)(void *))vfn(n, VT_GET_TAG))(n);
}

static bool node_visible(void *n) {
    return ((bool (*)(void *))vfn(n, VT_IS_VISIBLE))(n);
}

static void node_set_visible(void *n, bool v) {
    ((void (*)(void *, bool))vfn(n, VT_SET_VISIBLE))(n, v);
}

static const float *node_pos(void *n) {
    return ((const float *(*)(void *))vfn(n, VT_GET_POSITION))(n);
}

static void node_set_pos(void *n, const float *p) {
    ((void (*)(void *, const float *))vfn(n, VT_SET_POSITION))(n, p);
}

static void node_add(void *parent, void *child, int z, int tag) {
    ((void (*)(void *, void *, int, int))vfn(parent, VT_ADD_CHILD))(parent, child, z, tag);
}

int rb_qsb_page_count(float min_offset_x, float page_w) {
    float n;
    if (!(page_w > 0.0f)) {
        return 1;
    }
    /* Same single-precision steps and truncation as arts::CTableView::SetPage. */
    n = 1.0f - min_offset_x / page_w;
    if (!(n >= 1.0f)) {
        return 1; /* also NaN */
    }
    if (n >= (float)QSB_MAX_PAGES) {
        return QSB_MAX_PAGES;
    }
    return (int)n;
}

static int table_pages(void *table) {
    rb_qsb_point_ret min = g_s.min_offset(table);
    return rb_qsb_page_count(min.x, AT(table, g_l.tv_page_w, float));
}

/*
 * Interior/Fashion: track directly under the grid, like the Closet's
 * L_SCROLL_AREA band. Face: its grid (CosmeticShop.plist TBV_SELECT) reaches
 * the bottom of the screen, so the track sits inside the grid's bottom edge
 * instead, one track height up; the knob (2.5 track heights, centered) then
 * stays inside the grid's empty bottom strip.
 */
static const bool k_inside[RB_QSB_SHOP_N] = {false, false, true};

static void place_bar(int shop, void *bar, void *table) {
    const float *tp = node_pos(table);
    const float *r = &AT(bar, g_l.sb_rect, float); /* x, y, w, h */
    const float *bp = node_pos(bar);
    float want[2];
    want[0] = tp[0] - r[0];
    want[1] = k_inside[shop] ? tp[1] + r[3] - r[1] : tp[1] - (r[1] + r[3]);
    if (bp[0] != want[0] || bp[1] != want[1]) {
        node_set_pos(bar, want);
    }
}

static void on_bar(void *table, void *bar);

static void *attach(int shop, void *table, void *parent) {
    void *bar = g_s.bar_create(0, 0, AT(table, SV_VIEW_W, float));
    if (!bar) {
        return NULL;
    }
    g_s.bar_set_callback(bar, table, on_bar, 0);
    g_s.bar_set_gap(bar, QSB_GAP);
    node_set_visible(bar, false);
    place_bar(shop, bar, table);
    node_add(parent, bar, QSB_Z, RB_QSB_TAG);
    g_s.table_show_builtin_bar(table, false);
    return bar;
}

static void sync(int shop, void *table) {
    void *parent;
    void *bar;
    int count;
    int cur;
    bool show;
    if (!AT(table, g_l.tv_paging, uint8_t) || AT(table, g_l.tv_dir, int32_t) != 0) {
        return;
    }
    parent = node_parent(table);
    if (!parent) {
        return;
    }
    bar = node_child(parent, RB_QSB_TAG);
    if (!bar) {
        bar = attach(shop, table, parent);
    } else if (AT(bar, g_l.sb_target, void *) != table) {
        bar = NULL;
    }
    if (!bar) {
        return;
    }
    count = table_pages(table);
    cur = AT(table, g_l.tv_cur_page, int32_t);
    if (cur < 0) {
        cur = 0;
    } else if (cur >= count) {
        cur = count - 1;
    }
    show = count > 1;
    if (AT(bar, g_l.sb_count, int32_t) != count) {
        g_s.bar_set_page_count(bar, cur, count);
    } else if (show && !AT(bar, g_l.sb_drag, uint8_t) && AT(bar, g_l.sb_page, int32_t) != cur) {
        g_s.bar_set_page(bar, cur, true);
    }
    place_bar(shop, bar, table);
    if (node_visible(bar) != show) {
        node_set_visible(bar, show);
    }
}

/* Bar dragged or tapped: same as NaClosetLayer::OnPageScrollBarSetPage, plus a range check. */
static void on_bar(void *table, void *bar) {
    int page;
    if (!__atomic_load_n(&g_ready, __ATOMIC_ACQUIRE) || !table || !bar ||
        node_tag(bar) != RB_QSB_TAG) {
        return;
    }
    page = AT(bar, g_l.sb_page, int32_t);
    /* An out-of-range page makes the stock table call its overscroll delegate
     * (the Face shop then switches category). */
    if (page < 0 || page >= table_pages(table)) {
        return;
    }
    g_s.table_set_page(table, page, false);
}

static void on_scroll(int shop, void *delegate, void *view) {
    void *table;
    if (!__atomic_load_n(&g_ready, __ATOMIC_ACQUIRE)) {
        return; /* stock slots are empty stubs */
    }
    g_s.shop_scroll[shop](delegate, view);
    if (!delegate || !view) {
        return;
    }
    table = AT((char *)delegate - g_l.shop_delegate, g_l.shop_table[shop], void *);
    if (table == view) {
        sync(shop, table);
    }
}

void rb_qsb_hook_interior(void *delegate, void *view) {
    on_scroll(RB_QSB_INTERIOR, delegate, view);
}

void rb_qsb_hook_fashion(void *delegate, void *view) {
    on_scroll(RB_QSB_FASHION, delegate, view);
}

void rb_qsb_hook_face(void *delegate, void *view) {
    on_scroll(RB_QSB_FACE, delegate, view);
}

static bool shown_on_screen(void *n) {
    int depth;
    for (depth = 0; n && depth < QSB_MAX_DEPTH; depth++, n = node_parent(n)) {
        if (!node_visible(n)) {
            return false;
        }
    }
    return true;
}

/*
 * CCLayer touch handlers ignore visibility, and a later-registered handler of
 * equal priority runs first. Keep a hidden bar (one page, or a shop step that
 * hides the grid) from swallowing taps meant for other controls.
 */
bool rb_qsb_hook_touch_began(void *sub, void *touch, void *event) {
    void *bar;
    if (!__atomic_load_n(&g_ready, __ATOMIC_ACQUIRE)) {
        return false;
    }
    if (sub) {
        bar = (char *)sub - g_l.sb_touch_sub;
        if (node_tag(bar) == RB_QSB_TAG && !shown_on_screen(bar)) {
            return false;
        }
    }
    return g_s.touch_began(sub, touch, event);
}

void rb_qsb_configure(const rb_qsb_layout *layout, const rb_qsb_stock *stock) {
    g_l = *layout;
    g_s = *stock;
    __atomic_store_n(&g_ready, 1, __ATOMIC_RELEASE);
}
