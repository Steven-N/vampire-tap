. ~/Library/Caches/vampire-tap/env.sh; O=$VT_REF/cenv/overlay
awk '
BEGIN{ while((getline l < "'$O/plug2.lst'")>0) { u=l; sub(/\.c$/,"",u); gsub(/[^A-Za-z0-9]/,"_",u); split(l,p,"/"); kind[++n]=p[2]; name[n]=p[3]; unit[n]=u } }
/^#include "plugins.h"/ { print; print "#include \"wsutil/array.h\""; next }
/^typedef struct _plugin/ && !done { done=1
  print "/* port: the plugins are part of the program. */"
  for(i=1;i<=n;i++) printf "extern const char %s_version[]; extern void %s_register(void); extern uint32_t %s_describe(void);\n",unit[i],unit[i],unit[i]
  print "static const struct built_in {\n    plugin_type_e type;\n    const char *name;\n    const char *version;\n    plugin_register_func enroll;\n    plugin_describe_func describe;\n} built_in[] = {"
  for(i=1;i<=n;i++) { t=kind[i]=="epan"?"WS_PLUGIN_EPAN":kind[i]=="wiretap"?"WS_PLUGIN_WIRETAP":"WS_PLUGIN_CODEC"; nm=unit[i]~/ipaddr/?"ipaddr":tolower(name[i]); gsub(/_mono/,"mono",nm); printf "    { %s, \"%s.so\", %s_version, %s_register, %s_describe },\n",t,nm,unit[i],unit[i],unit[i] }
  print "};\n" }
{ print }' $VT_REF/src/wsutil/plugins.c > $O/plugins.c
perl -0pi -e 's/    GDir          \*dir;\n.*?    ws_dir_close\(dir\);\n/    char          *plugin_folder;\n    plugin        *new_plug;\n\n    if (append_type)\n        plugin_folder = g_build_filename(dirpath, type_to_dir(type), (char *)NULL);\n    else\n        plugin_folder = g_strdup(dirpath);\n\n    for (size_t i = 0; i < array_length(built_in); i++) {\n        if (built_in[i].type != type || g_hash_table_lookup(plugins_module, built_in[i].name))\n            continue;\n        built_in[i].enroll();\n        new_plug = g_new(plugin, 1);\n        new_plug->handle = (GModule *)g_build_filename(plugin_folder, built_in[i].name, (char *)NULL);\n        new_plug->name = g_strdup(built_in[i].name);\n        new_plug->version = built_in[i].version;\n        new_plug->flags = built_in[i].describe();\n        g_hash_table_replace(plugins_module, new_plug->name, new_plug);\n    }\n/s; s/g_module_close\(p->handle\)/g_free(p->handle)/; s/g_module_name\(plug->handle\)/(const char *)plug->handle/; s/static bool\npass_plugin_version_compatibility.*?\n\}\n//s; s/    if \(!g_module_supported\(\)\)\n        return NULL; [^\n]*\n//' $O/plugins.c
