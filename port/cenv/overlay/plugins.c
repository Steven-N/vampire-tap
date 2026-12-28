/* plugins.c
 * plugin routines
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "config.h"
#define WS_LOG_DOMAIN LOG_DOMAIN_PLUGINS
#include "plugins.h"
#include "wsutil/array.h"

#include <time.h>

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gmodule.h>

#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/file_util.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>

#ifdef HAVE_VALGRIND_H
#include <valgrind/valgrind.h>
#endif

/* port: the plugins are part of the program. */
extern const char plugins_codecs_G711_plugin_version[]; extern void plugins_codecs_G711_plugin_register(void); extern uint32_t plugins_codecs_G711_plugin_describe(void);
extern const char plugins_codecs_G722_plugin_version[]; extern void plugins_codecs_G722_plugin_register(void); extern uint32_t plugins_codecs_G722_plugin_describe(void);
extern const char plugins_codecs_G726_plugin_version[]; extern void plugins_codecs_G726_plugin_register(void); extern uint32_t plugins_codecs_G726_plugin_describe(void);
extern const char plugins_codecs_G729_plugin_version[]; extern void plugins_codecs_G729_plugin_register(void); extern uint32_t plugins_codecs_G729_plugin_describe(void);
extern const char plugins_codecs_amrnb_plugin_version[]; extern void plugins_codecs_amrnb_plugin_register(void); extern uint32_t plugins_codecs_amrnb_plugin_describe(void);
extern const char plugins_codecs_amrwb_plugin_version[]; extern void plugins_codecs_amrwb_plugin_register(void); extern uint32_t plugins_codecs_amrwb_plugin_describe(void);
extern const char plugins_codecs_iLBC_plugin_version[]; extern void plugins_codecs_iLBC_plugin_register(void); extern uint32_t plugins_codecs_iLBC_plugin_describe(void);
extern const char plugins_codecs_l16_mono_plugin_version[]; extern void plugins_codecs_l16_mono_plugin_register(void); extern uint32_t plugins_codecs_l16_mono_plugin_describe(void);
extern const char plugins_codecs_l24_plugin_version[]; extern void plugins_codecs_l24_plugin_register(void); extern uint32_t plugins_codecs_l24_plugin_describe(void);
extern const char plugins_codecs_opus_dec_plugin_version[]; extern void plugins_codecs_opus_dec_plugin_register(void); extern uint32_t plugins_codecs_opus_dec_plugin_describe(void);
extern const char plugins_codecs_sbc_plugin_version[]; extern void plugins_codecs_sbc_plugin_register(void); extern uint32_t plugins_codecs_sbc_plugin_describe(void);
extern const char plugins_epan_dfilter_ipaddr_ipaddr_version[]; extern void plugins_epan_dfilter_ipaddr_ipaddr_register(void); extern uint32_t plugins_epan_dfilter_ipaddr_ipaddr_describe(void);
extern const char plugins_epan_ethercat_plugin_version[]; extern void plugins_epan_ethercat_plugin_register(void); extern uint32_t plugins_epan_ethercat_plugin_describe(void);
extern const char plugins_epan_gryphon_plugin_version[]; extern void plugins_epan_gryphon_plugin_register(void); extern uint32_t plugins_epan_gryphon_plugin_describe(void);
extern const char plugins_epan_irda_plugin_version[]; extern void plugins_epan_irda_plugin_register(void); extern uint32_t plugins_epan_irda_plugin_describe(void);
extern const char plugins_epan_mate_plugin_version[]; extern void plugins_epan_mate_plugin_register(void); extern uint32_t plugins_epan_mate_plugin_describe(void);
extern const char plugins_epan_opcua_plugin_version[]; extern void plugins_epan_opcua_plugin_register(void); extern uint32_t plugins_epan_opcua_plugin_describe(void);
extern const char plugins_epan_profinet_plugin_version[]; extern void plugins_epan_profinet_plugin_register(void); extern uint32_t plugins_epan_profinet_plugin_describe(void);
extern const char plugins_epan_stats_tree_plugin_version[]; extern void plugins_epan_stats_tree_plugin_register(void); extern uint32_t plugins_epan_stats_tree_plugin_describe(void);
extern const char plugins_epan_transum_plugin_version[]; extern void plugins_epan_transum_plugin_register(void); extern uint32_t plugins_epan_transum_plugin_describe(void);
extern const char plugins_epan_unistim_plugin_version[]; extern void plugins_epan_unistim_plugin_register(void); extern uint32_t plugins_epan_unistim_plugin_describe(void);
extern const char plugins_epan_wimax_plugin_version[]; extern void plugins_epan_wimax_plugin_register(void); extern uint32_t plugins_epan_wimax_plugin_describe(void);
extern const char plugins_epan_wimaxasncp_plugin_version[]; extern void plugins_epan_wimaxasncp_plugin_register(void); extern uint32_t plugins_epan_wimaxasncp_plugin_describe(void);
extern const char plugins_epan_wimaxmacphy_plugin_version[]; extern void plugins_epan_wimaxmacphy_plugin_register(void); extern uint32_t plugins_epan_wimaxmacphy_plugin_describe(void);
extern const char plugins_wiretap_usbdump_plugin_version[]; extern void plugins_wiretap_usbdump_plugin_register(void); extern uint32_t plugins_wiretap_usbdump_plugin_describe(void);
static const struct built_in {
    plugin_type_e type;
    const char *name;
    const char *version;
    plugin_register_func enroll;
    plugin_describe_func describe;
} built_in[] = {
    { WS_PLUGIN_CODEC, "g711.so", plugins_codecs_G711_plugin_version, plugins_codecs_G711_plugin_register, plugins_codecs_G711_plugin_describe },
    { WS_PLUGIN_CODEC, "g722.so", plugins_codecs_G722_plugin_version, plugins_codecs_G722_plugin_register, plugins_codecs_G722_plugin_describe },
    { WS_PLUGIN_CODEC, "g726.so", plugins_codecs_G726_plugin_version, plugins_codecs_G726_plugin_register, plugins_codecs_G726_plugin_describe },
    { WS_PLUGIN_CODEC, "g729.so", plugins_codecs_G729_plugin_version, plugins_codecs_G729_plugin_register, plugins_codecs_G729_plugin_describe },
    { WS_PLUGIN_CODEC, "amrnb.so", plugins_codecs_amrnb_plugin_version, plugins_codecs_amrnb_plugin_register, plugins_codecs_amrnb_plugin_describe },
    { WS_PLUGIN_CODEC, "amrwb.so", plugins_codecs_amrwb_plugin_version, plugins_codecs_amrwb_plugin_register, plugins_codecs_amrwb_plugin_describe },
    { WS_PLUGIN_CODEC, "ilbc.so", plugins_codecs_iLBC_plugin_version, plugins_codecs_iLBC_plugin_register, plugins_codecs_iLBC_plugin_describe },
    { WS_PLUGIN_CODEC, "l16mono.so", plugins_codecs_l16_mono_plugin_version, plugins_codecs_l16_mono_plugin_register, plugins_codecs_l16_mono_plugin_describe },
    { WS_PLUGIN_CODEC, "l24.so", plugins_codecs_l24_plugin_version, plugins_codecs_l24_plugin_register, plugins_codecs_l24_plugin_describe },
    { WS_PLUGIN_CODEC, "opus_dec.so", plugins_codecs_opus_dec_plugin_version, plugins_codecs_opus_dec_plugin_register, plugins_codecs_opus_dec_plugin_describe },
    { WS_PLUGIN_CODEC, "sbc.so", plugins_codecs_sbc_plugin_version, plugins_codecs_sbc_plugin_register, plugins_codecs_sbc_plugin_describe },
    { WS_PLUGIN_EPAN, "ipaddr.so", plugins_epan_dfilter_ipaddr_ipaddr_version, plugins_epan_dfilter_ipaddr_ipaddr_register, plugins_epan_dfilter_ipaddr_ipaddr_describe },
    { WS_PLUGIN_EPAN, "ethercat.so", plugins_epan_ethercat_plugin_version, plugins_epan_ethercat_plugin_register, plugins_epan_ethercat_plugin_describe },
    { WS_PLUGIN_EPAN, "gryphon.so", plugins_epan_gryphon_plugin_version, plugins_epan_gryphon_plugin_register, plugins_epan_gryphon_plugin_describe },
    { WS_PLUGIN_EPAN, "irda.so", plugins_epan_irda_plugin_version, plugins_epan_irda_plugin_register, plugins_epan_irda_plugin_describe },
    { WS_PLUGIN_EPAN, "mate.so", plugins_epan_mate_plugin_version, plugins_epan_mate_plugin_register, plugins_epan_mate_plugin_describe },
    { WS_PLUGIN_EPAN, "opcua.so", plugins_epan_opcua_plugin_version, plugins_epan_opcua_plugin_register, plugins_epan_opcua_plugin_describe },
    { WS_PLUGIN_EPAN, "profinet.so", plugins_epan_profinet_plugin_version, plugins_epan_profinet_plugin_register, plugins_epan_profinet_plugin_describe },
    { WS_PLUGIN_EPAN, "stats_tree.so", plugins_epan_stats_tree_plugin_version, plugins_epan_stats_tree_plugin_register, plugins_epan_stats_tree_plugin_describe },
    { WS_PLUGIN_EPAN, "transum.so", plugins_epan_transum_plugin_version, plugins_epan_transum_plugin_register, plugins_epan_transum_plugin_describe },
    { WS_PLUGIN_EPAN, "unistim.so", plugins_epan_unistim_plugin_version, plugins_epan_unistim_plugin_register, plugins_epan_unistim_plugin_describe },
    { WS_PLUGIN_EPAN, "wimax.so", plugins_epan_wimax_plugin_version, plugins_epan_wimax_plugin_register, plugins_epan_wimax_plugin_describe },
    { WS_PLUGIN_EPAN, "wimaxasncp.so", plugins_epan_wimaxasncp_plugin_version, plugins_epan_wimaxasncp_plugin_register, plugins_epan_wimaxasncp_plugin_describe },
    { WS_PLUGIN_EPAN, "wimaxmacphy.so", plugins_epan_wimaxmacphy_plugin_version, plugins_epan_wimaxmacphy_plugin_register, plugins_epan_wimaxmacphy_plugin_describe },
    { WS_PLUGIN_WIRETAP, "usbdump.so", plugins_wiretap_usbdump_plugin_version, plugins_wiretap_usbdump_plugin_register, plugins_wiretap_usbdump_plugin_describe },
};

typedef struct _plugin {
    GModule        *handle;       /* handle returned by g_module_open */
    char           *name;         /* plugin name */
    const char     *version;      /* plugin version */
    uint32_t        flags;        /* plugin flags */
} plugin;

#define TYPE_DIR_EPAN       "epan"
#define TYPE_DIR_WIRETAP    "wiretap"
#define TYPE_DIR_CODECS     "codecs"
#define TYPE_DIR_UI         "ui"

static GSList *plugins_module_list;


static inline const char *
type_to_dir(plugin_type_e type)
{
    switch (type) {
    case WS_PLUGIN_EPAN:
        return TYPE_DIR_EPAN;
    case WS_PLUGIN_WIRETAP:
        return TYPE_DIR_WIRETAP;
    case WS_PLUGIN_CODEC:
        return TYPE_DIR_CODECS;
    case WS_PLUGIN_UI:
        return TYPE_DIR_UI;
    default:
        ws_error("Unknown plugin type: %u. Aborting.", (unsigned) type);
        break;
    }
    ws_assert_not_reached();
}

static inline const char *
flags_to_str(uint32_t flags)
{
    /* XXX: Allow joining multiple types? Our plugins only implement a
     * single type but out in the wild this may not be true. */
    if (flags & WS_PLUGIN_DESC_DISSECTOR)
        return "dissector";
    else if (flags & WS_PLUGIN_DESC_FILE_TYPE)
        return "file type";
    else if (flags & WS_PLUGIN_DESC_CODEC)
        return "codec";
    else if (flags & WS_PLUGIN_DESC_EPAN)
        return "epan";
    else if (flags & WS_PLUGIN_DESC_TAP_LISTENER)
        return "tap listener";
    else if (flags & WS_PLUGIN_DESC_DFILTER)
        return "dfilter";
    else if (flags & WS_PLUGIN_DESC_UI)
        return "ui";
    else
        return "unknown";
}

static void
free_plugin(void * data)
{
    plugin *p = (plugin *)data;
    g_free(p->handle);
    g_free(p->name);
    g_free(p);
}

static int
compare_plugins(const void *a, const void *b)
{
    return g_strcmp0((*(plugin *const *)a)->name, (*(plugin *const *)b)->name);
}


// GLib and Qt allow ".dylib" and ".so" on macOS. Should we do the same?
#ifdef _WIN32
#define MODULE_SUFFIX ".dll"
#else
#define MODULE_SUFFIX ".so"
#endif

bool
is_plugin_filename(const char *filename) {
    // Should this be case-insensitive, at least on Windows?
    return g_str_has_suffix(filename, MODULE_SUFFIX);
}

static void
scan_plugins_dir(GHashTable *plugins_module, const char *dirpath, plugin_type_e type, bool append_type)
{
    char          *plugin_folder;
    plugin        *new_plug;

    if (append_type)
        plugin_folder = g_build_filename(dirpath, type_to_dir(type), (char *)NULL);
    else
        plugin_folder = g_strdup(dirpath);

    for (size_t i = 0; i < array_length(built_in); i++) {
        if (built_in[i].type != type || g_hash_table_lookup(plugins_module, built_in[i].name))
            continue;
        built_in[i].enroll();
        new_plug = g_new(plugin, 1);
        new_plug->handle = (GModule *)g_build_filename(plugin_folder, built_in[i].name, (char *)NULL);
        new_plug->name = g_strdup(built_in[i].name);
        new_plug->version = built_in[i].version;
        new_plug->flags = built_in[i].describe();
        g_hash_table_replace(plugins_module, new_plug->name, new_plug);
    }
    g_free(plugin_folder);
}

/*
 * Scan for plugins.
 */
plugins_t *
plugins_init(plugin_type_e type, const char* app_env_var_prefix)
{

    GHashTable *plugins_module = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, free_plugin);

    /*
     * Scan the global plugin directory.
     */
    scan_plugins_dir(plugins_module, get_plugins_dir_with_version(app_env_var_prefix), type, true);

    /*
     * If the program wasn't started with special privileges,
     * scan the users plugin directory.  (Even if we relinquish
     * them, plugins aren't safe unless we've *permanently*
     * relinquished them, and we can't do that in Wireshark as,
     * if we need privileges to start capturing, we'd need to
     * reclaim them before each time we start capturing.)
     */
    if (!started_with_special_privs() && !files_identical(get_plugins_dir_with_version(app_env_var_prefix), get_plugins_pers_dir_with_version(app_env_var_prefix))) {
        scan_plugins_dir(plugins_module, get_plugins_pers_dir_with_version(app_env_var_prefix), type, true);
    }

    plugins_module_list = g_slist_prepend(plugins_module_list, plugins_module);

    return plugins_module;
}

WS_DLL_PUBLIC void
plugins_get_descriptions(plugin_description_callback callback, void *callback_data)
{
    GPtrArray *plugins_array = g_ptr_array_new();
    GHashTableIter iter;
    void * value;

    for (GSList *l = plugins_module_list; l != NULL; l = l->next) {
        g_hash_table_iter_init (&iter, (GHashTable *)l->data);
        while (g_hash_table_iter_next (&iter, NULL, &value)) {
            g_ptr_array_add(plugins_array, value);
        }
    }

    g_ptr_array_sort(plugins_array, compare_plugins);

    for (unsigned i = 0; i < plugins_array->len; i++) {
        plugin *plug = (plugin *)plugins_array->pdata[i];
        callback(plug->name, plug->version, plug->flags, (const char *)plug->handle, callback_data);
    }

    g_ptr_array_free(plugins_array, true);
}

static void
print_plugin_description(const char *name, const char *version,
                         uint32_t flags, const char *filename,
                         void *user_data _U_)
{
    printf("%-16s\t%s\t%s\t%s\n", name, version, flags_to_str(flags), filename);
}

void
plugins_dump_all(void)
{
    plugins_get_descriptions(print_plugin_description, NULL);
}

int
plugins_get_count(void)
{
    unsigned count = 0;

    for (GSList *l = plugins_module_list; l != NULL; l = l->next) {
        count += g_hash_table_size((GHashTable *)l->data);
    }
    return count;
}

void
plugins_cleanup(plugins_t *plugins)
{
    if (!plugins)
        return;

    plugins_module_list = g_slist_remove(plugins_module_list, plugins);
    g_hash_table_destroy((GHashTable *)plugins);
}

bool
plugins_supported(void)
{
    return g_module_supported();
}

/*
 * Editor modelines
 *
 * Local Variables:
 * c-basic-offset: 4
 * tab-width: 8
 * indent-tabs-mode: nil
 * End:
 *
 * ex: set shiftwidth=4 tabstop=8 expandtab:
 * :indentSize=4:tabSize=8:noTabs=true:
 */
